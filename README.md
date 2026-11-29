<!-- standalone:begin -->
# Toolgate

**Model Context Protocol gateway: curated tools, signed identity, tenant policy, approvals, audit.**

[![ci](https://github.com/ravirs/toolgate/actions/workflows/ci.yml/badge.svg)](https://github.com/ravirs/toolgate/actions/workflows/ci.yml) [![page](https://img.shields.io/badge/page-toolgate-2a78d6)](https://ravirs.github.io/toolgate/) [![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Enterprise agents need one place to discover, authorize and audit tools across many providers. This Model Context Protocol gateway, built on the official MCP SDK, exposes a curated namespaced tool set behind signed identities and tenant policies.

**Highlights**

- Hidden and cross-tenant tools return exactly the same error as non-existent ones, so tool names cannot be probed.
- Approvals bind principal + tenant + tool + argument digest and are single-use; changing one argument after approval is denied.
- Gateway overhead was 0.07 ms p95 at 10 concurrent clients, and 50/50 negative-auth calls were denied and audited.

Project page: https://ravirs.github.io/toolgate/ · by [Ravindra Sawant](https://www.linkedin.com/in/ravindra-sawant-7164193/) · [all my work](https://ravirs.github.io/)
<!-- standalone:end -->

## Overview
A local **Model Context Protocol gateway** that presents a curated, namespaced set of upstream tools behind one
downstream session, verifies signed identities, filters discovery and invocation by tenant + scope, validates
arguments, enforces deadlines / size / concurrency limits, requires approval for side effects, isolates failing
providers with circuit breakers, and audits every decision. Built on the **official MCP Python SDK 1.25.0**
(protocol revision `2025-11-25`), with fixture upstreams only. Built to a four-page product spec (requirements below).

## Quickstart
```bash
pip install -r requirements.txt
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

<!-- series:begin -->
## More systems I've built from scratch

| Area | Projects |
|---|---|
| Storage & data systems | [Strata](https://github.com/ravirs/strata) · [Tidelog](https://github.com/ravirs/tidelog) · [Floe](https://github.com/ravirs/floe) · [Flint](https://github.com/ravirs/flint) · [Watermark](https://github.com/ravirs/watermark) · [Warden](https://github.com/ravirs/warden) · [SnapshotDB](https://github.com/ravirs/snapshotdb) |
| AI infrastructure | [Nearline](https://github.com/ravirs/nearline) · [KVPager](https://github.com/ravirs/kvpager) · [Batchwise](https://github.com/ravirs/batchwise) · [Steadyhand](https://github.com/ravirs/steadyhand) |
| Distributed systems | [Quorum](https://github.com/ravirs/quorum) · [Tandem](https://github.com/ravirs/tandem) · [Burrow](https://github.com/ravirs/burrow) |

Everything else I build (iOS apps, ML/AI tools): **https://ravirs.github.io/**

*Built with [Claude Code](https://claude.com/claude-code) as an AI pair programmer from a written spec, then reviewed and verified with the acceptance tests and benchmarks above.*
<!-- series:end -->
