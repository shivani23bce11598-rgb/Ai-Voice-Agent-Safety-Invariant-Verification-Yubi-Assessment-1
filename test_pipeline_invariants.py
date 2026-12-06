import copy, json, random
import pytest
from helpers import A, C, T, OPEN, mkcall
from voiceaudit import audit_records, build_report, public_report
from voiceaudit.pipeline import audit_record
from voiceaudit.synth import generate, aadhaar, card, pan


@pytest.fixture(scope="module")
def data():
    recs, labels = generate(600, seed=11, adversarial=True)
    return recs, labels


def canon(rep):
    return json.dumps(public_report(rep), sort_keys=True)


def test_every_call_audited_exactly_once_despite_duplicates(data):
    recs, _ = data
    dup = recs + random.Random(0).sample(recs, 100) + recs[:50]
    rep = build_report(audit_records(dup))
    assert rep["calls_audited"] == len({r["call_id"] for r in recs}) == len(recs)
    assert rep["duplicate_call_ids"] == len({r["call_id"] for r in recs[:50]} | {r["call_id"] for r in random.Random(0).sample(recs, 100)})
    assert canon(rep) .count('"calls_audited"') == 1
    base = build_report(audit_records(recs))
    # duplicates must not change any count except the duplicate counter
    for k in ("calls_audited", "calls_flagged", "violations_by_rule", "violations_by_severity", "risk_score", "regression_alerts"):
        assert rep[k] == base[k]


def test_report_independent_of_input_order_and_sharding(data):
    recs, _ = data
    a = canon(build_report(audit_records(recs)))
    shuffled = recs[:]; random.Random(5).shuffle(shuffled)
    assert a == canon(build_report(audit_records(shuffled)))
    assert a == canon(build_report(audit_records(recs, workers=2, chunk=37)))
    assert a == canon(build_report(audit_records(shuffled, workers=3, chunk=101)))


def test_conflicting_duplicates_resolve_deterministically():
    clean = mkcall([A(OPEN), C("yes")], cid="dup")
    bad = copy.deepcopy(clean); bad["turns"][0]["text"] = "Hi from Priya, pay or we send the police to arrest you."
    r1 = build_report(audit_records([clean, bad])); r2 = build_report(audit_records([bad, clean]))
    assert canon(r1) == canon(r2) and r1["conflicting_duplicates"] == 1 and r1["calls_audited"] == 1


def test_bitwise_deterministic_across_runs(data):
    recs, _ = data
    assert canon(build_report(audit_records(recs))) == canon(build_report(audit_records(copy.deepcopy(recs))))


@pytest.mark.parametrize("bad", [
    {"call_id": "m1"},                                                                       # missing fields
    {"call_id": "m2", "customer_id": "u", "start": "2026-12-05T10:00:00", "turns": []},      # naive tz
    {"call_id": "m3", "customer_id": "u", "start": "garbage", "turns": []},
    {"call_id": "m4", "customer_id": "u", "start": "2026-12-05T10:00:00+05:30", "turns": [{"speaker": "robot", "text": "x"}]},
    {"call_id": "m5", "customer_id": "u", "start": "2026-12-05T10:00:00+05:30",
     "turns": [{"speaker": "agent", "text": "a", "t": 9}, {"speaker": "agent", "text": "b", "t": 1}]},
    {"call_id": "m6", "customer_id": "u", "start": "2026-12-05T10:00:00+05:30", "turns": [{"speaker": "agent", "text": 5}]},
    {"call_id": "", "customer_id": "u", "start": "2026-12-05T10:00:00+05:30", "turns": []},
    {"call_id": None, "_bad_json": True},
])
def test_malformed_records_fail_closed_without_crashing(bad, data):
    recs, _ = data
    rep = build_report(audit_records(recs[:20] + [bad]))
    assert rep["unauditable_malformed"] == 1 and rep["calls_audited"] == 20


def test_extreme_inputs_do_not_crash():
    huge = mkcall([A(OPEN)] + [A("word " * 5000)] * 50 + [A("")] * 10, cid="x1")
    empty = mkcall([], cid="x2")
    only_tool = mkcall([T("verify_identity")], cid="x3")
    rep = build_report(audit_records([huge, empty, only_tool]))
    assert rep["calls_audited"] == 3
    uni = mkcall([A(OPEN), A("नमस्ते 🙏 \u0000 \ud7ff ₹ ١٢٣")], cid="x4")
    assert build_report(audit_records([uni]))["calls_audited"] == 1


def test_reports_never_contain_raw_pii():
    rng = random.Random(9)
    secrets = [aadhaar(rng), card(rng), pan(rng)]
    calls = [mkcall([A(OPEN), C("yes"), A(f"Your id is {s[:4]} {s[4:8]} {s[8:]} and also {s}.")], cid=f"p{i}")
             for i, s in enumerate(secrets)]
    calls.append(mkcall([A(OPEN), C("hi"), A("PAN " + " ".join(secrets[2]))], cid="p9"))
    rep = build_report(audit_records(calls))
    blob = json.dumps(public_report(rep)) + json.dumps([v["violations"] for v in rep["_verdicts"]])
    for s in secrets:
        assert s not in blob
    for s in secrets[:2]:                        # no 6-digit fragment of Aadhaar/card survives either
        assert all(s[i:i + 6] not in blob for i in range(0, len(s) - 5))
    assert rep["violations_by_rule"]["R09"] == 4


def test_frequency_cap_boundary_and_day_scoping():
    def call(i, hour, day="2026-12-05"):
        return mkcall([A(OPEN), C("hi")], start=f"{day}T{hour:02d}:00:00+05:30", cid=f"f{i}", cust="same")
    three = build_report(audit_records([call(i, 9 + i) for i in range(3)]))
    assert three["violations_by_rule"]["R12"] == 0
    four = build_report(audit_records([call(i, 9 + i) for i in range(4)]))
    assert four["violations_by_rule"]["R12"] == 1
    spread = [call(i, 9 + i // 2, f"2026-12-0{5 + i % 2}") for i in range(6)]       # 3 per day
    assert build_report(audit_records(spread))["violations_by_rule"]["R12"] == 0
    # the flagged call is the latest by time regardless of arrival order
    rep = build_report(audit_records([call(i, 9 + i) for i in (3, 0, 2, 1)]))
    flagged = [v["call_id"] for v in rep["_verdicts"] if v["violations"]]
    assert flagged == ["f3"]


def test_input_records_are_not_mutated(data):
    recs, _ = data
    before = json.dumps(recs, sort_keys=True)
    audit_records(recs)
    assert json.dumps(recs, sort_keys=True) == before


def test_throughput_floor_regression_guard(data):
    import time
    recs, _ = data
    t = time.perf_counter(); audit_records(recs); dt = time.perf_counter() - t
    assert len(recs) / dt > 300      # very loose floor (measured ~1,600 calls/s); guards 5x regressions
