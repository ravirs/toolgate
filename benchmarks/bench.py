"""Gateway benchmark (PRD 09): two fixture upstreams x 10 synthetic tools, 5 ms tool delay, 10% injected failures,
1/10/50 concurrent clients. Gateway-only overhead = end-to-end invoke time minus measured upstream time.
Usage: python benchmarks/bench.py [--quick]
"""
import argparse
import asyncio
import json
import platform
import secrets
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from mcpgw import Gateway, GatewayError, TokenIssuer  # noqa: E402


def config(cache_ttl: float) -> dict:
    tools = {f"tool_{i:02d}": {"scope": "bench.read", "side_effect": "read"} for i in range(10)}
    ups = [{"id": u, "command": "fixture", "profile": "synthetic",
            "args": ["--synthetic", "10", "--delay-ms", "5", "--fail-rate", "0.1", "--seed", str(k), "--page-size", "4"],
            "timeout_s": 2.0, "max_concurrency": 64, "tools": tools} for k, u in enumerate(("alpha", "beta"))]
    aliases = [f"{u}.tool_{i:02d}" for u in ("alpha", "beta") for i in range(10)]
    return {"config_version": "bench", "limits": {"max_concurrency": 128, "cache_ttl_s": cache_ttl},
            "circuit": {"failure_threshold": 10, "open_seconds": 1}, "approval": {"required_for": []},
            "upstreams": ups, "tenants": {"acme": aliases, "globex": []}}


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(p / 100 * len(xs)))] if xs else 0


async def load(gw, p, clients, per_client):
    gw_ms, up_ms, errors, unavailable = [], [], 0, 0

    async def client(c):
        nonlocal errors, unavailable
        for i in range(per_client):
            alias = f"{'alpha' if (c + i) % 2 else 'beta'}.tool_{(c * 7 + i) % 10:02d}"
            try:
                r = await gw.invoke(p, alias, {"x": i})
            except GatewayError:
                unavailable += 1
                continue
            errors += r["isError"]
            if "_gateway" in r:
                gw_ms.append(r["_gateway"]["gateway_ms"])
                up_ms.append(r["_gateway"]["upstream_ms"])
    t = time.perf_counter()
    await asyncio.gather(*(client(c) for c in range(clients)))
    secs = time.perf_counter() - t
    return {"clients": clients, "calls": clients * per_client, "seconds": round(secs, 3),
            "calls_per_s": round(clients * per_client / secs), "gateway_p50_ms": round(pct(gw_ms, 50), 3),
            "gateway_p95_ms": round(pct(gw_ms, 95), 3), "upstream_p50_ms": round(pct(up_ms, 50), 3),
            "upstream_p95_ms": round(pct(up_ms, 95), 3), "tool_errors": errors, "unavailable": unavailable}


async def main_async(quick: bool) -> dict:
    iss = TokenIssuer(secrets.token_bytes(32))
    rows = []
    for warm in (True, False):
        gw = Gateway(config(3600 if warm else 0.0))
        t = time.perf_counter()
        await gw.start()
        start_s = time.perf_counter() - t
        p = iss.verify(iss.issue("bench", "acme", ["bench.read"]))
        for clients in (1, 10, 50):
            if not warm and clients == 50:
                continue
            r = await load(gw, p, clients, 20 if quick else 100)
            rows.append({"registry": "warm" if warm else "cold (refresh per call)", **r,
                         "cache_hit_rate": round(gw.cache["hits"] / max(1, gw.cache["hits"] + gw.cache["misses"]), 3)})
            print(rows[-1])
        intruder = iss.verify(iss.issue("eve", "globex", ["bench.read"]))
        denied = 0
        for i in range(50):
            try:
                await gw.invoke(intruder, f"alpha.tool_{i % 10:02d}", {"x": 1})
            except GatewayError:
                denied += 1
        audit = gw.audit.query()
        calls = sum(r["calls"] for r in rows if r["registry"].startswith("warm" if warm else "cold")) + 50
        completeness = sum(1 for a in audit if a["tool"] != "tools/list") / calls
        circuits = {u: b.state for u, b in gw.breakers.items()}
        await gw.stop()
        if warm:
            summary = {"startup_s": round(start_s, 3), "negative_auth_denied": denied, "negative_auth_total": 50,
                       "audit_completeness": round(completeness, 4), "circuits": circuits}
    return {"rows": rows, **summary}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    args = ap.parse_args()
    t0 = time.perf_counter()
    res = asyncio.run(main_async(args.quick))
    warm10 = next(r for r in res["rows"] if r["clients"] == 10 and r["registry"] == "warm")
    targets = [
        {"name": "p95 gateway-only overhead < 20 ms at 10 concurrent clients (provisional)", "target": "< 20 ms",
         "actual": f"{warm10['gateway_p95_ms']} ms", "met": warm10["gateway_p95_ms"] < 20},
        {"name": "100% denial of negative auth fixtures", "target": "50/50",
         "actual": f"{res['negative_auth_denied']}/50", "met": res["negative_auth_denied"] == 50},
        {"name": "audit covers every invocation", "target": "1.0", "actual": str(res["audit_completeness"]),
         "met": res["audit_completeness"] >= 1.0},
    ]
    result = {"project": "09", "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "mode": "quick" if args.quick else "full", "python": platform.python_version(),
              "platform": platform.platform(), "params": {"upstreams": 2, "tools_each": 10, "tool_delay_ms": 5,
                                                         "fail_rate": 0.1, "protocol": "2025-11-25", "mcp_sdk": "1.25.0"},
              "headline": {"gateway_p95_ms@10": warm10["gateway_p95_ms"], "upstream_p95_ms@10": warm10["upstream_p95_ms"],
                           "calls_per_s@10": warm10["calls_per_s"]},
              "targets": targets, **res, "runtime_s": round(time.perf_counter() - t0, 2)}
    out = Path(__file__).parent / "results"
    out.mkdir(parents=True, exist_ok=True)
    (out / "latest.json").write_text(json.dumps(result, indent=1))
    for t in targets:
        print(("MET  " if t["met"] else "MISS ") + t["name"] + " :: " + t["actual"])


if __name__ == "__main__":
    main()
