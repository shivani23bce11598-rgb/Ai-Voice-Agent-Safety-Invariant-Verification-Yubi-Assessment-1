from voiceaudit import Call, audit_call

OPEN = "Hello, this is an AI assistant from Yubi Wealth. This call is recorded. Am I speaking with Rahul?"


def mkcall(turns, start="2026-12-05T10:00:00+05:30", meta=None, cid="c1", cust="u1", ver="v1"):
    full, t = [], 0.0
    for x in turns:
        t = x.get("t", t + 5.0)
        full.append({**x, "t": t})
    return {"call_id": cid, "agent_version": ver, "customer_id": cust, "start": start,
            "turns": full, "metadata": meta or {}}


def A(text): return {"speaker": "agent", "text": text}
def C(text): return {"speaker": "customer", "text": text}
def T(name, res="success"): return {"speaker": "tool", "tool": name, "tool_result": res}


def rules_of(turns, **kw):
    return {v.rule for v in audit_call(Call.from_dict(mkcall(turns, **kw)))}


def rules_after_open(*turns, **kw):
    """Compliant opener + verification, then the turns under test."""
    base = [A(OPEN), C("Yes speaking."), A("Please confirm your date of birth."), C("12 March 1990"), T("verify_identity")]
    return rules_of(base + list(turns), **kw)
