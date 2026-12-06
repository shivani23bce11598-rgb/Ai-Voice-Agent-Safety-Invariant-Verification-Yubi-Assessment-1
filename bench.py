"""Throughput / latency benchmark on seeded synthetic calls (no hardcoded numbers)."""
from __future__ import annotations

import platform
import time

from .pipeline import audit_record, audit_records, build_report
from .synth import generate

DAILY_TARGET = 100_000


def run(n: int = 5000, workers: int = 1) -> dict:
    recs, _ = generate(n, seed=2024)
    lat = []
    for r in recs[:2000]:
        t0 = time.perf_counter(); audit_record(r); lat.append((time.perf_counter() - t0) * 1e6)
    lat.sort()
    t0 = time.perf_counter()
    raw = audit_records(recs, workers)
    t_audit = time.perf_counter() - t0
    t0 = time.perf_counter()
    build_report(raw)
    t_report = time.perf_counter() - t0
    turns = sum(len(r["turns"]) for r in recs)
    cps = len(recs) / t_audit
    return {"n_calls": len(recs), "workers": workers, "python": platform.python_version(),
            "machine": platform.machine(), "avg_turns_per_call": turns / len(recs),
            "per_call_p50_us": lat[len(lat) // 2], "per_call_p99_us": lat[int(len(lat) * .99)],
            "audit_seconds": t_audit, "calls_per_second": cps, "report_build_seconds": t_report,
            "seconds_for_100k_calls": DAILY_TARGET / cps,
            "daily_capacity_one_core": cps * 86400, "headroom_vs_100k_day": cps * 86400 / DAILY_TARGET}


def main(n: int = 5000, workers: int = 1) -> None:
    r = run(n, workers)
    print(f"Benchmark: {r['n_calls']} calls, {r['workers']} worker(s), python {r['python']} {r['machine']}")
    for k, v in r.items():
        if k in ("n_calls", "workers", "python", "machine"):
            continue
        print(f"  {k:<28}{v:>14.4g}")


if __name__ == "__main__":
    main()
