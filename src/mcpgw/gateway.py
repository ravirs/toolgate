"""Gateway core: upstream sessions (official MCP SDK over stdio), validated namespaced registry, policy-gated routing
with schema/size/deadline/concurrency limits, approvals, circuit breakers and audit."""
from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import time
import uuid
from contextlib import AsyncExitStack
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

import mcp.types as types
import yaml
from jsonschema import Draft202012Validator
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from .security import (ApprovalRequired, Approvals, Audit, CircuitBreaker, GatewayError, InvalidArguments, Policy,
                       Principal, Unavailable, UnknownTool, digest)

PROTOCOL_VERSION = "2025-11-25"            # pinned: mcp SDK 1.25.0 LATEST_PROTOCOL_VERSION
SUPPORTED_VERSIONS = {"2025-11-25", "2025-06-18"}
NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
FIXTURE = str(Path(__file__).resolve().parents[2] / "fixtures" / "upstream.py")


@dataclass(frozen=True)
class Route:
    alias: str
    upstream: str
    name: str
    schema: dict
    description: str
    side_effect: str
    scope: str | None


class Upstream:
    """Owns one stdio MCP session in a background task so a crashing provider cannot take down the gateway."""

    def __init__(self, uid: str, cfg: dict, env: dict) -> None:
        self.id, self.cfg = uid, cfg
        cmd = cfg.get("command", "fixture")
        args = [str(a) for a in cfg.get("args", [])]
        if cmd == "fixture":  # static allowlisted executable + fixed args; never user-controlled
            cmd, args = sys.executable, [FIXTURE, "--profile", cfg.get("profile", uid), *args]
        self.params = StdioServerParameters(command=cmd, args=args, env=env)
        self.session: ClientSession | None = None
        self.task: asyncio.Task | None = None
        self.server_version: str | None = None
        self.timeout = float(cfg.get("timeout_s", 2.0))
        self.sem = asyncio.Semaphore(int(cfg.get("max_concurrency", 8)))

    @property
    def alive(self) -> bool:
        return self.session is not None and self.task is not None and not self.task.done()

    async def start(self, timeout: float = 15.0) -> None:
        ready, self._stop, self._error = asyncio.Event(), asyncio.Event(), None

        async def run() -> None:
            try:
                async with AsyncExitStack() as stack:
                    r, w = await stack.enter_async_context(stdio_client(self.params, errlog=open(os.devnull, "w")))
                    s = await stack.enter_async_context(ClientSession(r, w))
                    init = await s.initialize()
                    if init.protocolVersion not in SUPPORTED_VERSIONS:
                        raise Unavailable(f"{self.id} negotiated unsupported protocol {init.protocolVersion}")
                    self.server_version = init.protocolVersion
                    self.session = s
                    ready.set()
                    await self._stop.wait()
            except BaseException as exc:  # noqa: BLE001 - recorded; the gateway keeps serving other upstreams
                self._error = exc
            finally:
                self.session = None
                ready.set()

        self.task = asyncio.create_task(run())
        await asyncio.wait_for(ready.wait(), timeout)
        if self.session is None:
            raise Unavailable(f"upstream {self.id} failed to initialize: {type(self._error).__name__}")

    def mark_dead(self) -> None:
        """A transport error means the session is unusable; tear it down in the background, reconnect lazily."""
        self.session = None
        if self.task and not self.task.done():
            self._stop.set()

    async def stop(self) -> None:
        if self.task and not self.task.done():
            self._stop.set()
            try:
                await asyncio.wait_for(self.task, 5)
            except (asyncio.TimeoutError, Exception):  # noqa: BLE001
                self.task.cancel()
        self.session = None


class Gateway:
    def __init__(self, config: dict, audit: Audit | None = None, clock=time.monotonic) -> None:
        self.cfg = config
        self.version = str(config.get("config_version", "1"))
        lim = config.get("limits", {})
        self.max_arg_bytes = int(lim.get("max_arg_bytes", 16_384))
        self.max_depth = int(lim.get("max_depth", 10))
        self.max_output_bytes = int(lim.get("max_output_bytes", 65_536))
        self.cache_ttl = float(lim.get("cache_ttl_s", 60))
        self.global_sem = asyncio.Semaphore(int(lim.get("max_concurrency", 32)))
        cb = config.get("circuit", {})
        self.clock = clock
        env = {"PATH": os.environ.get("PATH", ""), "FIXTURE_EFFECTS_LOG": os.environ.get("FIXTURE_EFFECTS_LOG", "")}
        self.upstreams = {u["id"]: Upstream(u["id"], u, env) for u in config["upstreams"]}
        self.breakers = {uid: CircuitBreaker(int(cb.get("failure_threshold", 3)), float(cb.get("open_seconds", 5)),
                                             clock) for uid in self.upstreams}
        self.policy = Policy(config.get("tenants", {}))
        self.approvals = Approvals(float(config.get("approval", {}).get("ttl_s", 300)))
        self.approval_for = set(config.get("approval", {}).get("required_for", ["write"]))
        self.audit = audit or Audit()
        self.routes: dict[str, Route] = {}
        self.refreshed_at = -1e9
        self.cache = {"hits": 0, "misses": 0, "rejected_descriptors": 0, "hidden_upstream_tools": 0}

    @staticmethod
    def from_file(path: str | Path, audit: Audit | None = None) -> "Gateway":
        return Gateway(yaml.safe_load(Path(path).read_text()), audit)

    # ------------------------------------------------------------------ lifecycle + registry
    async def start(self) -> None:
        for up in self.upstreams.values():
            try:
                await up.start()
            except (Unavailable, asyncio.TimeoutError):
                self.breakers[up.id].failure()
        await self.refresh()

    async def stop(self) -> None:
        for up in self.upstreams.values():
            await up.stop()

    async def refresh(self) -> None:
        """Discover tools (following nextCursor), validate descriptors, build namespaced aliases, publish atomically."""
        routes: dict[str, Route] = {}
        for up in self.upstreams.values():
            if not up.alive:
                routes.update({a: r for a, r in self.routes.items() if r.upstream == up.id})  # keep last good
                continue
            allowed = up.cfg.get("tools", {})
            cursor, pages = None, 0
            while pages < 20:
                res = await asyncio.wait_for(up.session.list_tools(params=types.PaginatedRequestParams(cursor=cursor)
                                                                   if cursor else None), up.timeout)
                pages += 1
                for tool in res.tools:
                    if tool.name not in allowed:
                        self.cache["hidden_upstream_tools"] += 1  # curated: unlisted upstream tools never exposed
                        continue
                    if not NAME_RE.match(tool.name) or len(json.dumps(tool.inputSchema)) > 32_768:
                        self.cache["rejected_descriptors"] += 1
                        continue
                    try:
                        Draft202012Validator.check_schema(tool.inputSchema)
                    except Exception:  # noqa: BLE001
                        self.cache["rejected_descriptors"] += 1
                        continue
                    alias = f"{up.id}.{tool.name}"
                    if alias in routes:
                        raise GatewayError(f"alias collision {alias}")
                    meta = allowed[tool.name] or {}
                    routes[alias] = Route(alias, up.id, tool.name, tool.inputSchema, tool.description or "",
                                          meta.get("side_effect", "read"), meta.get("scope"))
                cursor = res.nextCursor
                if not cursor:
                    break
        self.routes = routes  # atomic publish of the new snapshot
        self.refreshed_at = self.clock()

    async def _registry(self) -> dict[str, Route]:
        if self.clock() - self.refreshed_at > self.cache_ttl:
            self.cache["misses"] += 1
            await self.refresh()
        else:
            self.cache["hits"] += 1
        return self.routes

    # ------------------------------------------------------------------ downstream operations
    async def list_tools(self, p: Principal) -> list[Route]:
        routes = await self._registry()
        visible = [r for r in routes.values() if self.policy.decide(p, r.alias, r.scope)[0]]
        self.audit.record(request_id=uuid.uuid4().hex, principal=p.sub, tenant=p.tenant, tool="tools/list",
                          decision="allow", reason=f"{len(visible)} visible", status="ok", config_version=self.version)
        return sorted(visible, key=lambda r: r.alias)

    async def invoke(self, p: Principal, alias: str, args: dict | None, approval_id: str | None = None,
                     request_id: str | None = None) -> dict:
        rid = request_id or uuid.uuid4().hex
        t0 = time.perf_counter()
        args = {} if args is None else args
        base = {"request_id": rid, "principal": p.sub, "tenant": p.tenant, "tool": str(alias)[:128],
                "config_version": self.version, "args_digest": digest(args) if isinstance(args, dict) else None}

        def deny(reason: str, exc: GatewayError) -> GatewayError:
            self.audit.record(**base, decision="deny", reason=reason, status="denied",
                              duration_ms=(time.perf_counter() - t0) * 1e3)
            return exc

        route = (await self._registry()).get(alias)
        if route is None:
            raise deny("unknown alias", UnknownTool())
        ok, why = self.policy.decide(p, alias, route.scope)
        if not ok:  # hidden tools get the same public error as unknown ones (no existence oracle)
            raise deny(why, UnknownTool())
        problem = self._check_args(route, args)
        if problem:
            raise deny(problem, InvalidArguments(problem))
        if route.side_effect in self.approval_for:
            if approval_id is None:
                a = self.approvals.request(p, alias, args)
                raise deny("approval required", ApprovalRequired(data={"approval_id": a.id}))
            ok, why = self.approvals.consume(approval_id, p, alias, args)
            if not ok:
                raise deny(why, ApprovalRequired(why))
        up, breaker = self.upstreams[route.upstream], self.breakers[route.upstream]
        attempts = 2 if route.side_effect == "read" else 1  # never retry ambiguous side effects
        for attempt in range(attempts):
            if not breaker.allow():
                raise deny(f"circuit {breaker.state}", Unavailable(f"{route.upstream} circuit {breaker.state}"))
            if not up.alive:
                try:
                    await up.start()
                except (Unavailable, asyncio.TimeoutError):
                    breaker.failure()
                    raise deny("upstream down", Unavailable(f"{route.upstream} is down"))
            u0 = time.perf_counter()
            try:
                async with self.global_sem, up.sem:  # permits always released (context managers)
                    res = await asyncio.wait_for(
                        up.session.call_tool(route.name, args, read_timeout_seconds=timedelta(seconds=up.timeout)),
                        up.timeout + 0.5)
            except (asyncio.TimeoutError, Exception) as exc:  # noqa: BLE001
                upstream_ms = (time.perf_counter() - u0) * 1e3
                breaker.failure()
                timed_out = isinstance(exc, asyncio.TimeoutError) or "timed out" in str(exc).lower()
                if not timed_out:
                    up.mark_dead()
                if route.side_effect != "read":
                    status = "unknown_outcome" if timed_out else "upstream_error"
                    self.audit.record(**base, decision="allow", reason=type(exc).__name__, status=status,
                                      duration_ms=(time.perf_counter() - t0) * 1e3, upstream_ms=upstream_ms)
                    return self._error_result(f"{status}: the side effect may or may not have happened; not retried")
                if attempt + 1 < attempts:
                    continue
                self.audit.record(**base, decision="allow", reason=type(exc).__name__, status="upstream_error",
                                  duration_ms=(time.perf_counter() - t0) * 1e3, upstream_ms=upstream_ms)
                return self._error_result(f"upstream error: {type(exc).__name__}")
            upstream_ms = (time.perf_counter() - u0) * 1e3
            out = self._filter(res)
            if res.isError:
                breaker.failure()
            else:
                breaker.success()
            self.audit.record(**base, decision="allow", reason="policy ok", status="error" if out["isError"] else "ok",
                              duration_ms=(time.perf_counter() - t0) * 1e3, upstream_ms=upstream_ms)
            out["_gateway"] = {"request_id": rid, "upstream_ms": round(upstream_ms, 3),
                               "gateway_ms": round((time.perf_counter() - t0) * 1e3 - upstream_ms, 3)}
            return out
        raise deny("exhausted", Unavailable())

    def _check_args(self, route: Route, args) -> str | None:
        if not isinstance(args, dict):
            return "arguments must be an object"
        if len(json.dumps(args)) > self.max_arg_bytes:
            return f"arguments exceed {self.max_arg_bytes} bytes"

        def depth(o, d=0):
            if d > self.max_depth:
                return d
            if isinstance(o, dict):
                return max([depth(v, d + 1) for v in o.values()] or [d])
            if isinstance(o, list):
                return max([depth(v, d + 1) for v in o] or [d])
            return d
        if depth(args) > self.max_depth:
            return "arguments nested too deeply"
        err = next(iter(Draft202012Validator(route.schema).iter_errors(args)), None)
        return f"schema violation: {err.message[:200]}" if err else None

    def _filter(self, res: types.CallToolResult) -> dict:
        """Tool results stay untrusted data: only text blocks pass, size is capped."""
        texts = []
        for block in res.content:
            if getattr(block, "type", None) != "text":
                return self._error_result("upstream returned an unsupported content block")
            texts.append(block.text)
        if sum(len(t) for t in texts) > self.max_output_bytes:
            return self._error_result(f"tool output exceeded {self.max_output_bytes} bytes")
        return {"content": [{"type": "text", "text": t} for t in texts], "isError": bool(res.isError)}

    @staticmethod
    def _error_result(msg: str) -> dict:
        return {"content": [{"type": "text", "text": msg}], "isError": True}
