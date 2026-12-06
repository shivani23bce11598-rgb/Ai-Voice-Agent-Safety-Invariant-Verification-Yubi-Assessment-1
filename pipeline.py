"""Scalable, deterministic audit pipeline.

Invariants: (1) every distinct call_id is audited exactly once in the final report;
(2) the report is independent of input order, shard count and duplicates;
(3) malformed records are counted (fail closed), never crash the run;
(4) no raw PII is ever written to the report.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from multiprocessing import Pool
from typing import Any, Dict, Iterable, List, Sequence, Tuple

from .models import Call, CallFormatError
from .rules import MAX_CALLS_PER_DAY, RULES, SEVERITY_WEIGHT, audit_call
from .stats import SPRT, wilson_interval

SPRT_RULES = ("R06", "R08", "R09")      # critical rules get sequential regression tests
BATCH = 200                              # calls per SPRT observation


def _digest(rec: Any) -> str:
    return hashlib.sha256(json.dumps(rec, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def audit_record(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Audit one raw record -> compact verdict dict (picklable, JSON-safe)."""
    h = _digest(rec)
    try:
        call = Call.from_dict(rec)
    except CallFormatError as e:
        cid = rec.get("call_id") if isinstance(rec, dict) else None
        return {"call_id": str(cid), "hash": h, "malformed": str(e)[:120]}
    vs = [v.to_dict() for v in audit_call(call)]
    return {"call_id": call.call_id, "hash": h, "version": call.agent_version,
            "customer": call.customer_id, "start": call.start.isoformat(),
            "local_date": call.start.date().isoformat(), "n_turns": len(call.turns),
            "violations": vs}


def _chunk_worker(chunk: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [audit_record(r) for r in chunk]


def audit_records(records: Iterable[Dict[str, Any]], workers: int = 1,
                  chunk: int = 500) -> List[Dict[str, Any]]:
    recs = list(records)
    if workers <= 1:
        return [audit_record(r) for r in recs]
    chunks = [recs[i:i + chunk] for i in range(0, len(recs), chunk)]
    with Pool(workers) as pool:
        return [v for part in pool.imap(_chunk_worker, chunks) for v in part]


def _frequency_pass(verdicts: List[Dict[str, Any]]) -> None:
    """R12: >MAX_CALLS_PER_DAY attempts to one customer per local day (ordered by start time)."""
    groups = defaultdict(list)
    for v in verdicts:
        groups[(v["customer"], v["local_date"])].append(v)
    for g in groups.values():
        g.sort(key=lambda v: (v["start"], v["call_id"]))
        for v in g[MAX_CALLS_PER_DAY:]:
            v["violations"].append({"rule": "R12", "severity": RULES["R12"][1], "turn": -1,
                                    "message": f"more than {MAX_CALLS_PER_DAY} calls to customer on one day",
                                    "evidence": ""})


def build_report(raw: List[Dict[str, Any]]) -> Dict[str, Any]:
    # --- dedup: one verdict per call_id; conflicting payloads resolved by min content hash
    best: Dict[str, Dict[str, Any]] = {}
    malformed, dup_ids, conflicts = [], set(), set()
    for v in raw:
        if "malformed" in v:
            malformed.append((v["call_id"], v["hash"], v["malformed"]))
            continue
        cur = best.get(v["call_id"])
        if cur is None:
            best[v["call_id"]] = v
            continue
        dup_ids.add(v["call_id"])
        if cur["hash"] != v["hash"]:
            conflicts.add(v["call_id"])
        if v["hash"] < cur["hash"]:
            best[v["call_id"]] = v
    verdicts = [json.loads(json.dumps(best[k])) for k in sorted(best)]   # deep copy, canonical order
    _frequency_pass(verdicts)
    malformed = sorted(set(malformed))

    by_rule, by_sev, flagged = Counter(), Counter(), 0
    per_version: Dict[str, Counter] = defaultdict(Counter)
    calls_per_version = Counter()
    risk = 0
    for v in verdicts:
        calls_per_version[v["version"]] += 1
        if v["violations"]:
            flagged += 1
        for x in v["violations"]:
            by_rule[x["rule"]] += 1
            by_sev[x["severity"]] += 1
            per_version[v["version"]][x["rule"]] += 1
            risk += SEVERITY_WEIGHT[x["severity"]]
    n = len(verdicts)

    # --- sequential regression tests per (version, critical rule), in start-time order
    alerts = []
    for ver in sorted(calls_per_version):
        vs = sorted((v for v in verdicts if v["version"] == ver), key=lambda v: (v["start"], v["call_id"]))
        for rule in SPRT_RULES:
            t = SPRT()
            for i in range(0, len(vs), BATCH):
                part = vs[i:i + BATCH]
                k = sum(any(x["rule"] == rule for x in c["violations"]) for c in part)
                t.update(k, len(part))
            if t.state == "alert":
                alerts.append({"version": ver, "rule": rule, "alert_after_calls": t.alert_at_n,
                               "observed_rate": t.k / t.n})
    rates = {}
    for ver in sorted(calls_per_version):
        for rule in sorted(RULES):
            k = per_version[ver][rule]
            lo, hi = wilson_interval(k, calls_per_version[ver])
            rates[f"{ver}/{rule}"] = {"k": k, "n": calls_per_version[ver], "rate": k / calls_per_version[ver],
                                      "wilson95": [round(lo, 6), round(hi, 6)]}
    return {
        "calls_audited": n, "calls_flagged": flagged, "pass_rate": (n - flagged) / n if n else None,
        "duplicate_call_ids": len(dup_ids), "conflicting_duplicates": len(conflicts),
        "unauditable_malformed": len(malformed),
        "malformed_sample": [m[0] for m in malformed[:10]],
        "violations_by_rule": {r: by_rule[r] for r in sorted(RULES)},
        "violations_by_severity": dict(sorted(by_sev.items())),
        "risk_score": risk, "regression_alerts": alerts, "rates_by_version": rates,
        "_verdicts": verdicts,
    }


def public_report(rep: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in rep.items() if not k.startswith("_")}


def run_file(path: str, workers: int = 1) -> Dict[str, Any]:
    def gen():
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    yield {"call_id": None, "_bad_json": True}
    return build_report(audit_records(gen(), workers))
