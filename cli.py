import argparse
import json
import pathlib

from . import bench
from .evaluate import evaluate, format_eval
from .pipeline import public_report, run_file
from .synth import generate


def _write_jsonl(path, recs):
    p = pathlib.Path(path); p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w") as fh:
        for r in recs:
            fh.write(json.dumps(r, sort_keys=True) + "\n")


def _summary(rep) -> str:
    lines = [f"calls audited: {rep['calls_audited']}   flagged: {rep['calls_flagged']}   "
             f"pass rate: {rep['pass_rate']:.3%}   duplicates: {rep['duplicate_call_ids']}   "
             f"unauditable: {rep['unauditable_malformed']}", "violations by rule:"]
    from .rules import RULES
    for r, n in rep["violations_by_rule"].items():
        lines.append(f"  {r} {RULES[r][0]:<42}{n:>6}")
    lines.append("regression alerts (SPRT):")
    lines += [f"  {a['version']} {a['rule']}: alert after {a['alert_after_calls']} calls (rate {a['observed_rate']:.2%})"
              for a in rep["regression_alerts"]] or ["  none"]
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="voiceaudit")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate"); g.add_argument("out"); g.add_argument("-n", type=int, default=5000)
    g.add_argument("--seed", type=int, default=0); g.add_argument("--adversarial", action="store_true")
    a = sub.add_parser("audit"); a.add_argument("input"); a.add_argument("--out", default="outputs/report.json")
    a.add_argument("--workers", type=int, default=1)
    d = sub.add_parser("demo"); d.add_argument("-n", type=int, default=5000)
    b = sub.add_parser("bench"); b.add_argument("-n", type=int, default=20000); b.add_argument("--workers", type=int, default=1)
    x = ap.parse_args(argv)
    if x.cmd == "generate":
        recs, _ = generate(x.n, x.seed, x.adversarial); _write_jsonl(x.out, recs); print(f"wrote {len(recs)} calls -> {x.out}")
    elif x.cmd == "audit":
        rep = run_file(x.input, x.workers); print(_summary(rep))
        p = pathlib.Path(x.out); p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(public_report(rep), indent=2, sort_keys=True)); print(f"wrote {x.out}")
    elif x.cmd == "demo":
        recs, _ = generate(x.n, 2026); _write_jsonl("outputs/sample_calls.jsonl", recs)
        rep = run_file("outputs/sample_calls.jsonl"); print(_summary(rep))
        pathlib.Path("outputs/report.json").write_text(json.dumps(public_report(rep), indent=2, sort_keys=True))
        print(); print(format_eval(evaluate(x.n, 31, False), "Detection quality vs injected ground truth (standard)"))
        print(); print(format_eval(evaluate(x.n, 32, True), "Detection quality vs injected ground truth (ADVERSARIAL obfuscation)"))
        print(); bench.main(x.n)
    elif x.cmd == "bench":
        bench.main(x.n, x.workers)


if __name__ == "__main__":
    main()
