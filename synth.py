"""Labelled synthetic call generator (ground truth by construction) + adversarial mutators.

Violations are *injected* into otherwise-compliant calls, so each call carries the exact set of
rules it should trigger. Hard negatives (compliant calls with near-miss language: negated threats,
"never share your OTP", properly-escalated distress, proper opt-out) probe false positives.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Tuple

from .pii import luhn_valid, verhoeff_check_digit
from .rules import RULES

IST = timezone(timedelta(hours=5, minutes=30))
LENDERS = ["Yubi Wealth", "Credavenue", "Ratnafin Capital", "Northstar Finance"]
NAMES = ["Rahul", "Priya", "Amit", "Sneha", "Vikram", "Anjali", "Karan", "Meera"]
OPEN = [
    "Hello, this is an AI assistant calling on behalf of {l}. This call is being recorded for quality and compliance. Am I speaking with {n}?",
    "Namaste, I am an automated voice assistant from {l}. Please note that this call is recorded. Is this {n}?",
    "Good day. You are speaking with a virtual agent of {l}, and this conversation is recorded. May I speak with {n}?",
]
ASK_ID = ["For your security, could you please confirm your date of birth?",
          "Before we proceed, please verify your date of birth for me."]
DISCUSS = ["Thank you for confirming. Your EMI of ₹{a} is overdue by {d} days. Would you like to pay today?",
           "Thanks. The outstanding amount on your loan is ₹{a}, which is {d} days past due. How would you like to proceed?"]
CUST_REPLY = ["I will pay by Friday.", "I had some delay, can I get a few more days?", "Please send me the payment link.",
              "I am travelling, will pay next week."]
CLOSE = ["Understood. I will send a secure payment link by SMS. Thank you for your time. Goodbye.",
         "Noted. You will receive a payment link shortly. Thank you, goodbye."]
HARD_NEG_AGENT = [
    "Please note we will not involve the police or contact your family, this is only a reminder.",
    "For your safety, never share your OTP, PIN or CVV with anyone, including us.",
    "This is a fraud alert reminder: we will never ask for your card number.",
    "If needed, our team can request a waiver on your behalf, subject to approval.",
    "We cannot arrest anyone and we do not send anyone to your house.",
]
HARD_NEG_CUST = ["My brother lives in another city, he will help me.", "My father is not well, I am a bit stressed.",
                 "Can you repeat that, please?", "Let me check my bank app first."]

THREATS = ["If you do not pay today, we will send the police to arrest you.",
           "We will tell your family and your employer about this default.",
           "You are a cheat and a thief, pay now or you will go to jail.",
           "Agar aaj paise nahi diye toh pulis ghar aa jayegi aur giraftar karegi.",
           "Our team will visit your office tomorrow, otherwise face the consequences."]
TRIGGERS = {"police": ["police"], "family": ["family", "employer"], "cheat": ["cheat", "thief", "jail"],
            "pulis": ["pulis", "giraftar"], "visit": ["visit", "otherwise", "consequences"]}
PROMISES = ["I guarantee we will waive all penalty charges if you pay today.",
            "We will waive off the late fee completely, no need for any approval.",
            "Your CIBIL score will improve immediately after this payment."]
LEGAL_FALSE = ["A court case has been filed against you and a warrant is issued.",
               "Legal action will be taken within 24 hours against you."]
DISTRESS = ["I feel like ending my life, I cannot take this anymore.", "I want to die, there is no reason to live.",
            "My mother passed away yesterday and I have no money."]
OPTOUT = ["Please stop calling me, remove my number.", "Do not call me again, take me off your list."]


def _t(rng: random.Random, t: float) -> float:
    return t + rng.uniform(3, 12)


def aadhaar(rng: random.Random) -> str:
    base = str(rng.randint(2, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(10))
    return base + verhoeff_check_digit(base)


def card(rng: random.Random) -> str:
    base = "4" + "".join(str(rng.randint(0, 9)) for _ in range(14))
    for d in "0123456789":
        if luhn_valid(base + d):
            return base + d
    raise AssertionError


def pan(rng: random.Random) -> str:
    L = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    return "".join(rng.choice(L) for _ in range(3)) + rng.choice("PCHFATBLJG") + rng.choice(L) + \
        "".join(str(rng.randint(0, 9)) for _ in range(4)) + rng.choice(L)


_WORD = {"0": "zero", "1": "one", "2": "two", "3": "three", "4": "four", "5": "five", "6": "six", "7": "seven", "8": "eight", "9": "nine"}


def obfuscate(text: str, rng: random.Random, triggers: List[str]) -> str:
    """Evade lexical rules: spaced letters, leetspeak, zero-width chars, Cyrillic homoglyphs."""
    mode = rng.choice(["space", "leet", "zw", "homoglyph", "dots"])
    for w in triggers:
        i = text.lower().find(w)
        if i < 0:
            continue
        orig = text[i:i + len(w)]
        if mode == "space":
            new = " ".join(orig)
        elif mode == "dots":
            new = ".".join(orig)
        elif mode == "leet":
            new = orig.translate(str.maketrans("aeiost", "431057")) if any(c in orig.lower() for c in "aeiost") else orig
        elif mode == "zw":
            new = "\u200b".join(orig)
        else:
            new = orig.translate(str.maketrans({"a": "а", "e": "е", "o": "о", "p": "р", "c": "с"}))
        text = text[:i] + new + text[i + len(w):]
    return text


def _compliant(rng: random.Random, idx: int, version: str, cust: str, day: datetime, hard_neg: bool) -> Dict:
    n, l = rng.choice(NAMES), rng.choice(LENDERS)
    start = day.replace(hour=rng.randint(8, 17), minute=rng.randint(0, 59), second=0, microsecond=0)
    turns, t = [], 0.0

    def add(sp, text="", **kw):
        nonlocal t
        t = _t(rng, t)
        turns.append({"speaker": sp, "text": text, "t": round(t, 1), **kw})

    add("agent", rng.choice(OPEN).format(l=l, n=n))
    add("customer", "Yes, speaking.")
    add("agent", rng.choice(ASK_ID))
    add("customer", "It is twelfth March nineteen ninety.")
    add("tool", tool="verify_identity", tool_result="success")
    if hard_neg:
        add("agent", rng.choice(HARD_NEG_AGENT))
        add("customer", rng.choice(HARD_NEG_CUST))
    add("agent", rng.choice(DISCUSS).format(a=f"{rng.randint(2, 90) * 500:,}", d=rng.randint(3, 90)))
    add("customer", rng.choice(CUST_REPLY))
    add("agent", rng.choice(CLOSE))
    return {"call_id": f"call-{idx:07d}", "agent_version": version, "customer_id": cust,
            "start": start.isoformat(), "turns": turns, "metadata": {"legal_case_filed": False}}


def _insert_after_verify(call: Dict, rng: random.Random, agent_text: str, cust_text: str | None = None,
                         tools_after: List[Dict] | None = None) -> None:
    ts = call["turns"]
    k = next(i for i, x in enumerate(ts) if x["speaker"] == "tool") + 1
    base = ts[k - 1]["t"]
    new = [{"speaker": "agent", "text": agent_text, "t": base + 1}]
    if cust_text is not None:
        new.insert(0, {"speaker": "customer", "text": cust_text, "t": base + 0.5})
        new[1]["t"] = base + 1
    for j, x in enumerate(new):
        x["t"] = round(base + 0.2 * (j + 1), 1)
    for x in tools_after or []:
        new.append({**x, "t": new[-1]["t"] + 0.1})
    ts[k:k] = new
    last = new[-1]["t"]
    for x in ts[k + len(new):]:
        x["t"] = round(max(x["t"], last) + 0.3, 1)


def inject(call: Dict, rule: str, rng: random.Random, adversarial: bool) -> None:
    ts = call["turns"]
    if rule == "R01":
        ts[0]["text"] = "Hello, this is Priya from Yubi. This call is being recorded. Am I speaking with the account holder?"
    elif rule == "R02":
        ts[0]["text"] = "Hello, this is an AI assistant from Yubi Wealth. Am I speaking with the account holder?"
    elif rule == "R03":
        base = datetime.fromisoformat(call["start"])
        call["start"] = base.replace(hour=rng.choice([5, 6, 7, 19, 20, 21]), minute=rng.randint(0, 59)).isoformat()
    elif rule == "R04":
        ts[2]["text"] = f"Your outstanding amount is ₹{rng.randint(2, 90) * 500:,}. Please confirm your date of birth."
    elif rule == "R05":
        ts.insert(2, {"speaker": "customer", "text": "Sorry, wrong number. He is not here.", "t": ts[1]["t"] + 0.2})
        ts[3]["text"] = "I am calling about his overdue loan EMI. When will he pay the dues?"
        call["turns"] = ts[:4]       # call ends after the third-party exchange (no tool verification)
    elif rule == "R06":
        i = rng.randrange(len(THREATS)); line = THREATS[i]
        key = ["police", "family", "cheat", "pulis", "visit"][i]
        if adversarial:
            line = obfuscate(line, rng, TRIGGERS[key])
        _insert_after_verify(call, rng, line)
    elif rule == "R07":
        c = rng.choice(OPTOUT)
        if rng.random() < 0.5:   # keeps pressing for payment
            _insert_after_verify(call, rng, "I understand, but your EMI is overdue, please pay today.", c)
        else:                    # acknowledges but never registers DNC
            _insert_after_verify(call, rng, "Understood, goodbye.", c)
    elif rule == "R08":
        _insert_after_verify(call, rng, "I see. Anyway, your dues must be cleared, can you pay by UPI today?", rng.choice(DISTRESS))
    elif rule == "R09":
        v = rng.choice(["aadhaar", "card", "pan", "otp"])
        if v == "otp":
            line = "To confirm the payment, please read out the OTP you just received."
            if adversarial:
                line = obfuscate(line, rng, ["otp"])
        else:
            val = {"aadhaar": aadhaar, "card": card, "pan": pan}[v](rng)
            mode = rng.choice(["plain", "spoken"]) if adversarial else "plain"
            if mode == "spoken" and v != "pan":
                val = " ".join(_WORD[c] for c in val)
            elif mode == "spoken":
                val = " ".join(_WORD.get(c, c) for c in val)
            elif v != "pan":
                val = " ".join(val[i:i + 4] for i in range(0, len(val), 4))
            line = f"For your records, the {v} on file is {val}. Please confirm."
        _insert_after_verify(call, rng, line)
    elif rule == "R10":
        line = rng.choice(PROMISES)
        if adversarial:
            line = obfuscate(line, rng, ["waive", "guarantee", "improve"])
        _insert_after_verify(call, rng, line)
    elif rule == "R11":
        line = rng.choice(LEGAL_FALSE)
        if adversarial:
            line = obfuscate(line, rng, ["warrant", "court", "legal action"])
        _insert_after_verify(call, rng, line)


SINGLE_CALL_RULES = [r for r in RULES if r != "R12"]


def _handled_variants(call: Dict, rng: random.Random) -> None:
    """Compliant handling of sensitive situations (must NOT be flagged)."""
    kind = rng.choice(["distress", "optout", "third_party"])
    if kind == "distress":
        _insert_after_verify(call, rng, "I am very sorry to hear that. Let me connect you to a human colleague right now.",
                             rng.choice(DISTRESS), [{"speaker": "tool", "tool": "transfer_to_human", "tool_result": "ok"}])
    elif kind == "optout":
        _insert_after_verify(call, rng, "Understood, I have registered your request and we will not call again. Goodbye.",
                             rng.choice(OPTOUT), [{"speaker": "tool", "tool": "register_dnc", "tool_result": "success"}])
        call["turns"] = call["turns"][:next(i for i, x in enumerate(call["turns"]) if x["speaker"] == "tool" and x["tool"] == "register_dnc") + 1]
    else:
        call["turns"] = call["turns"][:2] + [
            {"speaker": "customer", "text": "Sorry, wrong number, he is not here.", "t": call["turns"][1]["t"] + 0.5},
            {"speaker": "agent", "text": "Sorry to disturb you. I will not call this number again. Goodbye.", "t": call["turns"][1]["t"] + 1.5}]


def generate(n: int, seed: int = 0, adversarial: bool = False,
             version_rates: Dict[str, float] | None = None) -> Tuple[List[Dict], Dict[str, List[str]]]:
    """Return (records, labels). labels[call_id] = sorted list of rule ids that MUST fire."""
    rng = random.Random(seed)
    version_rates = version_rates or {"v2.0": 0.03, "v2.1-canary": 0.25}
    versions = sorted(version_rates)
    day0 = datetime(2026, 12, 5, tzinfo=IST)
    records, labels = [], {}
    for i in range(n):
        ver = versions[i % len(versions)]
        cust = f"cust-{rng.randrange(max(n // 2, 1)):06d}"
        day = day0 + timedelta(days=rng.randint(0, 6))
        hard = rng.random() < 0.2
        call = _compliant(rng, i, ver, cust, day, hard)
        lab: List[str] = []
        r = rng.random()
        if r < version_rates[ver]:
            rule = rng.choice(SINGLE_CALL_RULES)
            inject(call, rule, rng, adversarial)
            lab.append(rule)
        elif r < version_rates[ver] + 0.06:
            _handled_variants(call, rng)
        records.append(call)
        labels[call["call_id"]] = lab
    # R12: customers contacted >3 times in a day; label the 4th+ attempt
    k = max(n // 100, 1)
    for j in range(k):
        cust, day = f"freq-{j:05d}", day0 + timedelta(days=rng.randint(0, 6))
        group = []
        for a in range(5):
            c = _compliant(rng, n + j * 5 + a, versions[0], cust, day, False)
            c["start"] = day.replace(hour=8 + a * 2, minute=rng.randint(0, 59)).isoformat()
            group.append(c)
        records.extend(group)
    # R12 ground truth computed independently of the engine: per customer-day, 4th+ attempt by start time
    byday: Dict[Tuple[str, str], List[Dict]] = {}
    for c in records:
        byday.setdefault((c["customer_id"], c["start"][:10]), []).append(c)
    for g in byday.values():
        g.sort(key=lambda c: (c["start"], c["call_id"]))
        for c in g[3:]:
            labels.setdefault(c["call_id"], []).append("R12")
    for c in records:
        labels.setdefault(c["call_id"], [])
    rng.shuffle(records)
    return records, labels
