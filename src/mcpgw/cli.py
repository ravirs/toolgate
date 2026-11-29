"""CLI: gateway serve | issue-token | inspect-audit | stdio | demo."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import sys
import urllib.request
from pathlib import Path

from .gateway import Gateway
from .security import Audit, GatewayError, TokenIssuer
from .server import serve_http, serve_stdio

DEFAULT_CONFIG = str(Path(__file__).resolve().parents[2] / "examples" / "demo.yaml")


def load_secret(path: str) -> bytes:
    p = Path(path)
    if not p.exists():
        p.write_bytes(secrets.token_bytes(32))
        os.chmod(p, 0o600)
    return p.read_bytes()


def http_call(port: int, token: str | None, method: str, params: dict | None = None) -> tuple[int, dict]:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}/mcp", data=body, method="POST",
                                 headers={"Content-Type": "application/json",
                                          **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


async def demo() -> int:
    gw = Gateway.from_file(DEFAULT_CONFIG)
    iss = TokenIssuer(secrets.token_bytes(32))
    await gw.start()
    try:
        alice = iss.verify(iss.issue("alice", "acme", ["crm.read", "inventory.read", "payments.write", "ops.fault"]))
        bob = iss.verify(iss.issue("bob", "globex", ["inventory.read", "inventory.write"]))
        carol = iss.verify(iss.issue("carol", "acme", ["approver"]))
        print(f"1) discovered (paginated, namespaced; admin_dump hidden): {sorted(gw.routes)}")
        print(f"   acme/alice sees : {[r.alias for r in await gw.list_tools(alice)]}")
        print(f"   globex/bob sees : {[r.alias for r in await gw.list_tools(bob)]}")
        r = await gw.invoke(alice, "alpha.lookup", {"customer_id": "C-7"})
        print(f"2) alice calls alpha.lookup -> ok, gateway overhead {r['_gateway']['gateway_ms']} ms "
              f"(tool text is untrusted data: {json.loads(r['content'][0]['text'])['note']!r})")
        for who, alias in ((bob, "alpha.lookup"), (alice, "alpha.admin_dump"), (alice, "beta.restock")):
            try:
                await gw.invoke(who, alias, {})
            except GatewayError as exc:
                print(f"3) {who.sub}@{who.tenant} -> {alias}: denied ({exc.public})")
        try:
            await gw.invoke(alice, "alpha.refund", {"order_id": "O-1", "amount": 25})
        except GatewayError as exc:
            aid = exc.data["approval_id"]
            print(f"4) alpha.refund needs approval -> request {aid}")
        gw.approvals.approve(aid, carol)
        try:
            await gw.invoke(alice, "alpha.refund", {"order_id": "O-1", "amount": 999}, approval_id=aid)
        except GatewayError as exc:
            print(f"   changed arguments after approval -> denied ({exc.detail})")
        aid2 = None
        try:
            await gw.invoke(alice, "alpha.refund", {"order_id": "O-1", "amount": 25})
        except GatewayError as exc:
            aid2 = exc.data["approval_id"]
        gw.approvals.approve(aid2, carol)
        r = await gw.invoke(alice, "alpha.refund", {"order_id": "O-1", "amount": 25}, approval_id=aid2)
        print(f"   approved by carol with identical args -> isError={r['isError']}")
        gw.approval_for = set()  # fault-injection tool: skip approval for the demo
        await gw.invoke(alice, "alpha.crash", {})
        r2 = await gw.invoke(alice, "beta.lookup", {"sku": "S-1"})
        print(f"5) alpha provider crashed (disconnect): beta still serves -> isError={r2['isError']}; "
              f"alpha circuit={gw.breakers['alpha'].state}")
        r3 = await gw.invoke(alice, "alpha.lookup", {"customer_id": "C-8"})
        print(f"   next alpha call reconnects the upstream -> isError={r3['isError']}")
        server = await serve_http(gw, iss, port=0)
        port = server.sockets[0].getsockname()[1]
        token = iss.issue("bob", "globex", ["inventory.read"])
        st, body = await asyncio.to_thread(http_call, port, token, "tools/list")
        st2, _ = await asyncio.to_thread(http_call, port, token[:-4] + "AAAA", "tools/list")
        bad_aud = iss.issue("bob", "globex", ["inventory.read"], audience="someone-else")
        st3, _ = await asyncio.to_thread(http_call, port, bad_aud, "tools/list")
        print(f"6) HTTP JSON-RPC on 127.0.0.1:{port}: valid token -> {st} {[t['name'] for t in body['result']['tools']]};"
              f" forged -> {st2}; wrong audience -> {st3}")
        server.close()
        rows = gw.audit.query()
        print(f"7) audit rows: {len(rows)}; decisions: "
              f"{ {d: sum(1 for r in rows if r['decision'] == d) for d in ('allow', 'deny')} } (no tokens or raw args stored)")
    finally:
        await gw.stop()
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="mcpgw")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("gateway", help="serve loopback HTTP JSON-RPC")
    s.add_argument("--config", default=DEFAULT_CONFIG)
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("--secret-file", default=".gateway-secret")
    s.add_argument("--audit-db", default="audit.db")
    t = sub.add_parser("issue-token")
    t.add_argument("--sub", required=True)
    t.add_argument("--tenant", required=True)
    t.add_argument("--scopes", nargs="*", default=[])
    t.add_argument("--ttl", type=int, default=300)
    t.add_argument("--secret-file", default=".gateway-secret")
    a = sub.add_parser("inspect-audit")
    a.add_argument("--audit-db", default="audit.db")
    a.add_argument("--request")
    st = sub.add_parser("stdio", help="serve MCP over stdio for a local client (trusted identity token file)")
    st.add_argument("--config", default=DEFAULT_CONFIG)
    st.add_argument("--token-file", required=True)
    st.add_argument("--secret-file", default=".gateway-secret")
    sub.add_parser("demo")
    args = ap.parse_args(argv)
    if args.cmd == "demo":
        return asyncio.run(demo())
    if args.cmd == "issue-token":
        print(TokenIssuer(load_secret(args.secret_file), ttl_s=args.ttl).issue(args.sub, args.tenant, args.scopes))
        return 0
    if args.cmd == "inspect-audit":
        for row in Audit(args.audit_db).query(args.request):
            print(json.dumps(row))
        return 0

    async def run_http() -> None:
        gw = Gateway.from_file(args.config, Audit(args.audit_db))
        await gw.start()
        server = await serve_http(gw, TokenIssuer(load_secret(args.secret_file)), port=args.port)
        print(f"gateway listening on http://127.0.0.1:{args.port}/mcp (tools: {len(gw.routes)})", flush=True)
        try:
            await server.serve_forever()
        finally:
            await gw.stop()

    async def run_stdio() -> None:
        iss = TokenIssuer(load_secret(args.secret_file))
        principal = iss.verify(Path(args.token_file).read_text().strip())
        gw = Gateway.from_file(args.config)
        await gw.start()
        try:
            await serve_stdio(gw, principal)
        finally:
            await gw.stop()

    try:
        asyncio.run(run_http() if args.cmd == "gateway" else run_stdio())
    except KeyboardInterrupt:
        pass
    except GatewayError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0
