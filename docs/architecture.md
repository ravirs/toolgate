# Architecture — Mini MCP Gateway

```
client ─(HTTP POST /mcp + Bearer JWT | stdio + trusted token)─► identity verifier (PyJWT HS256: iss/aud/exp/iat)
      ─► JSON-RPC adapter (initialize, ping, tools/list, tools/call)
      ─► registry snapshot (alias = <upstream>.<tool>, TTL cache) ─► policy (tenant allowlist ∧ scope) — deny by default
      ─► arg gate (size, depth, JSON Schema) ─► approval gate (writes: principal+tenant+alias+args digest, single use)
      ─► circuit breaker ─► semaphores (global + per upstream) ─► upstream ClientSession.call_tool (deadline)
      ─► response filter (text only, size cap) ─► audit (every allow/deny, config version, args digest only)
```
* **Upstreams**: each stdio session (official `mcp` SDK 1.25, protocol `2025-11-25`) lives in its own background task;
  transport errors mark it dead and the next call reconnects (subject to the breaker). Executables come only from the
  operator config (`command: fixture` → fixed script + args) — never from requests.
* **Discovery**: follows `nextCursor` (≤ 20 pages), drops tools not curated in config (e.g. `admin_dump`) and invalid
  descriptors, checks alias collisions, publishes the new route map atomically.
* **Errors**: protocol errors (unknown tool, invalid params, unauthorized, approval required, unavailable) are JSON-RPC
  errors; tool failures are results with `isError: true`. Hidden and unknown tools return the same public error.
* **Side effects**: never retried; timeouts return `unknown_outcome`. Read-only calls get one bounded retry.
