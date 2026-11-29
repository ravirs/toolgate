# 09 · Mini MCP Gateway

A local **Model Context Protocol gateway** that presents a curated, namespaced set of upstream tools behind one
downstream session, verifies signed identities, filters discovery and invocation by tenant + scope, validates
arguments, enforces deadlines / size / concurrency limits, requires approval for side effects, isolates failing
providers with circuit breakers, and audits every decision. Built on the **official MCP Python SDK 1.25.0**
(protocol revision `2025-11-25`), with fixture upstreams only. PRD: `claudeprojects/09_mini_mcp_gateway.pdf`.

## Quickstart
```bash
cd projects/09-mcp-gateway
PYTHONPATH=src python -m mcpgw demo
PYTHONPATH=src python -m mcpgw gateway --config examples/demo.yaml --port 8765 &      # loopback HTTP JSON-RPC
TOKEN=$(PYTHONPATH=src python -m mcpgw issue-token --sub alice --tenant acme --scopes crm.read inventory.read)
curl -s localhost:8765/mcp -H "Authorization: Bearer $TOKEN" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
PYTHONPATH=src python -m mcpgw inspect-audit --audit-db audit.db
python -m pytest -q && python benchmarks/bench.py --quick
```

## Requirement status
| Req | Pri | Status | Evidence |
|---|---|---|---|
| FR-01 SDK stdio upstreams, pinned protocol, disconnect handling | P0 | ✅ pass | T01, T04 |
| FR-02 paginated discovery, namespacing, validated TTL cache | P0 | ✅ pass | T01, T03 |
| FR-03 signed tokens, tenant + scope filtering | P0 | ✅ pass | T02 |
| FR-04 routing, limits, structured errors, audit | P0 | ✅ pass | T03, T04 |
| FR-05 approvals, cache refresh, circuit breaker | P1 | ✅ pass | T05, T04 |
| Trusted upstream credential resolver | P1 opt | ⛔ not implemented | fixtures need none |

## Benchmark
`benchmarks/bench.py`: 2 upstreams × 10 synthetic tools, 5 ms delay, 10% failures, 1/10/50 concurrent clients, warm
vs cold registry. Reports gateway-only p50/p95 (upstream time measured separately), calls/s, cache hit rate,
negative-auth denials, circuit states and audit completeness.

## Limitations
Not a general MCP proxy, OAuth server or conformance implementation; tools only. Loopback only; synthetic tokens.
See [docs/architecture.md](docs/architecture.md).
