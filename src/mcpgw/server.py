"""Downstream transports: loopback HTTP JSON-RPC with Bearer tokens, and stdio MCP with a trusted identity adapter."""
from __future__ import annotations

import asyncio
import json

import mcp.types as types

from .gateway import PROTOCOL_VERSION, Gateway
from .security import GatewayError, Principal, TokenIssuer, Unauthorized

MAX_BODY = 1 << 20


async def handle_rpc(gw: Gateway, p: Principal, msg: dict) -> dict | None:
    """One JSON-RPC 2.0 request -> response (None for notifications). Protocol errors use `error`; tool failures
    are successful responses whose result has isError=true."""
    rid = msg.get("id")
    method = msg.get("method")
    if msg.get("jsonrpc") != "2.0" or not isinstance(method, str):
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32600, "message": "invalid request"}}
    if rid is None:  # notification (e.g. notifications/initialized)
        return None
    params = msg.get("params") or {}
    try:
        if method == "initialize":
            result = {"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {"listChanged": False}},
                      "serverInfo": {"name": "mini-mcp-gateway", "version": "0.1.0"}}
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": [{"name": r.alias, "description": r.description, "inputSchema": r.schema}
                                for r in await gw.list_tools(p)]}
        elif method == "tools/call":
            res = await gw.invoke(p, params.get("name"), params.get("arguments"),
                                  (params.get("_meta") or {}).get("approval_id"), request_id=str(rid))
            res.pop("_gateway", None)
            result = res
        else:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}}
    except GatewayError as exc:
        err = {"code": exc.code, "message": exc.public}
        if exc.data:
            err["data"] = exc.data
        return {"jsonrpc": "2.0", "id": rid, "error": err}
    return {"jsonrpc": "2.0", "id": rid, "result": result}


async def serve_http(gw: Gateway, issuer: TokenIssuer, host: str = "127.0.0.1", port: int = 8765):
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("loopback only")

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        status, body = 400, {"error": "bad request"}
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
            if len(head) > 8192:
                raise ValueError("headers too large")
            lines = head.decode("latin-1").split("\r\n")
            method, path, _ = lines[0].split(" ", 2)
            headers = {k.strip().lower(): v.strip() for k, v in (ln.split(":", 1) for ln in lines[1:] if ":" in ln)}
            length = int(headers.get("content-length", "0"))
            if method != "POST" or path != "/mcp" or not 0 < length <= MAX_BODY:
                raise ValueError("POST /mcp with a JSON body required")
            raw = await asyncio.wait_for(reader.readexactly(length), 10)
            auth = headers.get("authorization", "")
            try:
                principal = issuer.verify(auth[7:] if auth.lower().startswith("bearer ") else None)
            except Unauthorized as exc:
                status, body = 401, {"jsonrpc": "2.0", "id": None, "error": {"code": exc.code, "message": exc.public}}
            else:
                try:
                    msg = json.loads(raw)
                except ValueError:
                    msg = None
                if not isinstance(msg, dict):
                    status, body = 200, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
                else:
                    resp = await handle_rpc(gw, principal, msg)
                    status, body = (202, None) if resp is None else (200, resp)
        except (ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            pass
        data = b"" if body is None else json.dumps(body).encode()
        writer.write(f"HTTP/1.1 {status} {'OK' if status < 400 else 'ERR'}\r\nContent-Type: application/json\r\n"
                     f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n".encode() + data)
        await writer.drain()
        writer.close()

    return await asyncio.start_server(handle, host, port, limit=16384)


async def serve_stdio(gw: Gateway, principal: Principal) -> None:
    """Expose the gateway to a local MCP client over stdio; identity comes from a trusted local token at startup."""
    import mcp.server.stdio  # noqa: PLC0415
    from mcp.server.lowlevel import NotificationOptions, Server  # noqa: PLC0415
    from mcp.server.models import InitializationOptions  # noqa: PLC0415

    srv = Server("mini-mcp-gateway")

    @srv.list_tools()
    async def _list() -> list[types.Tool]:
        return [types.Tool(name=r.alias.replace(".", "__"), description=r.description, inputSchema=r.schema)
                for r in await gw.list_tools(principal)]

    @srv.call_tool(validate_input=False)
    async def _call(name: str, arguments: dict):
        try:
            res = await gw.invoke(principal, name.replace("__", "."), arguments)
        except GatewayError as exc:
            return types.CallToolResult(content=[types.TextContent(type="text", text=exc.public)], isError=True)
        return types.CallToolResult(content=[types.TextContent(type="text", text=c["text"]) for c in res["content"]],
                                    isError=res["isError"])

    async with mcp.server.stdio.stdio_server() as (r, w):
        await srv.run(r, w, InitializationOptions(server_name="mini-mcp-gateway", server_version="0.1.0",
                                                  capabilities=srv.get_capabilities(NotificationOptions(), {})))
