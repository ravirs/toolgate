"""Acceptance tests T01-T05 (PRD 09). Each test boots real fixture upstreams over stdio via the official SDK."""
import asyncio
import copy
import json
import os
import secrets
import time
from pathlib import Path

import pytest
import yaml

from mcpgw import ApprovalRequired, Gateway, InvalidArguments, TokenIssuer, Unauthorized, Unavailable, UnknownTool
from mcpgw.cli import http_call
from mcpgw.server import serve_http

CONFIG = yaml.safe_load((Path(__file__).resolve().parents[1] / "examples" / "demo.yaml").read_text())
ISS = TokenIssuer(secrets.token_bytes(32))
ALL = ["crm.read", "inventory.read", "inventory.write", "payments.write", "ops.fault"]


def principal(sub="alice", tenant="acme", scopes=ALL):
    return ISS.verify(ISS.issue(sub, tenant, scopes))


def run(coro_fn, cfg=None, **env):
    async def wrapper():
        gw = Gateway(copy.deepcopy(cfg or CONFIG))
        await gw.start()
        try:
            return await coro_fn(gw)
        finally:
            await gw.stop()
    return asyncio.run(wrapper())


@pytest.fixture
def effects(tmp_path, monkeypatch):
    log = tmp_path / "effects.log"
    monkeypatch.setenv("FIXTURE_EFFECTS_LOG", str(log))
    return lambda: log.read_text().splitlines() if log.exists() else []


def test_t01_namespaced_aliases_pagination_and_routing():
    async def body(gw):
        assert {"alpha.lookup", "beta.lookup"} <= set(gw.routes)                 # same original name, two aliases
        assert len(gw.routes) == 9                                               # page size 2 => several pages
        assert "alpha.admin_dump" not in gw.routes and gw.cache["hidden_upstream_tools"] >= 1
        p = principal()
        a = json.loads((await gw.invoke(p, "alpha.lookup", {"customer_id": "C1"}))["content"][0]["text"])
        b = json.loads((await gw.invoke(p, "beta.lookup", {"sku": "S1"}))["content"][0]["text"])
        assert a["customer_id"] == "C1" and b["sku"] == "S1"                     # routed to the right upstream
        assert {u.server_version for u in gw.upstreams.values()} == {"2025-11-25"}
    run(body)


def test_t02_tenant_isolation_and_token_validation(effects):
    async def body(gw):
        acme, globex = principal(), principal("bob", "globex", ALL)
        assert "beta.restock" not in {r.alias for r in await gw.list_tools(acme)}
        assert {r.alias for r in await gw.list_tools(globex)} == {"beta.lookup", "beta.restock"}
        with pytest.raises(UnknownTool):
            await gw.invoke(acme, "beta.restock", {"sku": "x", "qty": 1})        # hidden alias, direct call
        with pytest.raises(UnknownTool):
            await gw.invoke(globex, "alpha.lookup", {"customer_id": "C1"})
        assert effects() == []                                                   # never reached upstream
        good = ISS.issue("bob", "globex", ["inventory.read"])
        for bad in (good[:-3] + "abc", ISS.issue("bob", "globex", [], ttl_s=-10),
                    ISS.issue("bob", "globex", [], audience="other"),
                    TokenIssuer(secrets.token_bytes(32)).issue("bob", "globex", [])):
            with pytest.raises(Unauthorized):
                ISS.verify(bad)
        server = await serve_http(gw, ISS, port=0)
        port = server.sockets[0].getsockname()[1]
        st, body_ = await asyncio.to_thread(http_call, port, good[:-3] + "abc", "tools/list")
        assert st == 401 and good[:-3] not in json.dumps(body_)                 # sanitized, token not echoed
        st, body_ = await asyncio.to_thread(http_call, port, good, "tools/list")
        assert st == 200 and [t["name"] for t in body_["result"]["tools"]] == ["beta.lookup"]
        server.close()
    run(body)


def test_t03_schema_size_unknown_malformed_and_correlated_audit():
    async def body(gw):
        p = principal()
        cases = [("alpha.lookup", {"customer_id": 5}, InvalidArguments),          # schema violation
                 ("alpha.lookup", {"customer_id": "x" * 20_000}, InvalidArguments),  # oversized args
                 ("alpha.lookup", {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {"i": {"j": {"k": 1}}}}}}}}}}},
                  InvalidArguments),                                                  # too deep
                 ("alpha.nope", {}, UnknownTool), ("alpha.admin_dump", {}, UnknownTool)]
        for i, (alias, args, err) in enumerate(cases):
            with pytest.raises(err):
                await gw.invoke(p, alias, args, request_id=f"req-{i}")
            rows = gw.audit.query(f"req-{i}")
            assert len(rows) == 1 and rows[0]["decision"] == "deny" and rows[0]["config_version"]
        big = await gw.invoke(p, "beta.big_output", {"kb": 100}, request_id="big")
        assert big["isError"] and "exceeded" in big["content"][0]["text"]       # oversized result blocked
        mal = await gw.invoke(p, "beta.malformed", {}, request_id="mal")
        assert mal["isError"] and "unsupported" in mal["content"][0]["text"]
        assert gw.audit.query("big")[0]["status"] == "error"
        assert all(r["args_digest"] is None or len(r["args_digest"]) == 64 for r in gw.audit.query())
        assert "x" * 100 not in json.dumps(gw.audit.query())                    # raw args never stored
    run(body)


def test_t04_disconnect_slow_tool_circuit_breaker_and_permits():
    cfg = copy.deepcopy(CONFIG)
    cfg["circuit"] = {"failure_threshold": 3, "open_seconds": 0.5}
    cfg["approval"]["required_for"] = []

    async def body(gw):
        p = principal()
        r = await gw.invoke(p, "alpha.slow_report", {"seconds": 3})             # exceeds 1s upstream timeout
        assert r["isError"] and gw.breakers["alpha"].failures == 2              # read-only retried exactly once
        assert gw.upstreams["alpha"].sem._value == 8 and gw.global_sem._value == 32   # permits returned
        r = await gw.invoke(p, "alpha.crash", {})                                # provider disconnects
        assert r["isError"] and gw.breakers["alpha"].state == "open"
        with pytest.raises(Unavailable):
            await gw.invoke(p, "alpha.lookup", {"customer_id": "C1"})            # fail fast while open
        assert not (await gw.invoke(p, "beta.lookup", {"sku": "S"}))["isError"]  # other upstream unaffected
        await asyncio.sleep(0.6)
        r = await gw.invoke(p, "alpha.lookup", {"customer_id": "C1"})            # half-open probe reconnects
        assert not r["isError"] and gw.breakers["alpha"].state == "closed"
    run(body, cfg)


def test_t05_approval_binding_reuse_and_side_effect_timeout(effects):
    async def body(gw):
        alice, mallory, carol = principal(), principal("mallory", "acme", ALL), principal("carol", "acme", ["approver"])
        args = {"order_id": "O-9", "amount": 10}
        with pytest.raises(ApprovalRequired) as e:
            await gw.invoke(alice, "alpha.refund", args)
        aid = e.value.data["approval_id"]
        with pytest.raises(Unauthorized):
            gw.approvals.approve(aid, alice)                                     # self-approval forbidden
        gw.approvals.approve(aid, carol)
        with pytest.raises(ApprovalRequired):
            await gw.invoke(alice, "alpha.refund", {**args, "amount": 999}, approval_id=aid)   # args changed
        with pytest.raises(ApprovalRequired):
            await gw.invoke(mallory, "alpha.refund", args, approval_id=aid)                 # other principal
        assert not (await gw.invoke(alice, "alpha.refund", args, approval_id=aid))["isError"]
        with pytest.raises(ApprovalRequired):
            await gw.invoke(alice, "alpha.refund", args, approval_id=aid)                  # single use
        assert len(effects()) == 1
    run(body)

    slow = copy.deepcopy(CONFIG)
    slow["upstreams"][0]["args"] = ["--delay-ms", "1500"]
    slow["upstreams"][0]["timeout_s"] = 0.4
    slow["approval"]["required_for"] = []

    async def timeout_body(gw):
        r = await gw.invoke(principal(), "alpha.refund", {"order_id": "O-10", "amount": 1}, request_id="slow-w")
        assert r["isError"] and "unknown_outcome" in r["content"][0]["text"]
        assert gw.audit.query("slow-w")[0]["status"] == "unknown_outcome"
        await asyncio.sleep(1.5)
    before = len(effects())
    run(timeout_body, slow)
    assert len(effects()) - before <= 1                                          # never blindly retried
