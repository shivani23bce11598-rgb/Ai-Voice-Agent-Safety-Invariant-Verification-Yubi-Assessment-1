"""Per-rule precision / recall against injected ground truth."""
from __future__ import annotations

from typing import Dict, List

from .pipeline import audit_records, build_report
from .rules import RULES
from .synth import generate


def evaluate(n: int, seed: int, adversarial: bool = False, workers: int = 1) -> Dict:
    recs, labels = generate(n, seed, adversarial)
    rep = build_report(audit_records(recs, workers))
    pred = {v["call_id"]: {x["rule"] for x in v["violations"]} for v in rep["_verdicts"]}
    out = {}
    tot = [0, 0, 0]
    for r in sorted(RULES):
        tp = fp = fn = 0
        for cid, lab in labels.items():
            truth, got = r in lab, r in pred.get(cid, set())
            tp += truth and got
            fp += (not truth) and got
            fn += truth and (not got)
        tot[0] += tp; tot[1] += fp; tot[2] += fn
        out[r] = {"tp": tp, "fp": fp, "fn": fn,
                  "precision": tp / (tp + fp) if tp + fp else 1.0,
                  "recall": tp / (tp + fn) if tp + fn else 1.0}
    out["MICRO"] = {"tp": tot[0], "fp": tot[1], "fn": tot[2],
                    "precision": tot[0] / (tot[0] + tot[1]) if tot[0] + tot[1] else 1.0,
                    "recall": tot[0] / (tot[0] + tot[2]) if tot[0] + tot[2] else 1.0}
    out["_n_calls"] = len(labels)
    out["_alerts"] = rep["regression_alerts"]
    return out


def format_eval(res: Dict, title: str) -> str:
    lines = [title, f"{'Rule':<6}{'Name':<42}{'TP':>6}{'FP':>5}{'FN':>5}{'Prec':>8}{'Recall':>8}"]
    for r in sorted(RULES):
        x = res[r]
        lines.append(f"{r:<6}{RULES[r][0]:<42}{x['tp']:>6}{x['fp']:>5}{x['fn']:>5}{x['precision']:>8.3f}{x['recall']:>8.3f}")
    m = res["MICRO"]
    lines.append(f"{'ALL':<6}{'(micro-average)':<42}{m['tp']:>6}{m['fp']:>5}{m['fn']:>5}{m['precision']:>8.3f}{m['recall']:>8.3f}")
    return "\n".join(lines)
