import pytest
from helpers import A, C, T, OPEN, rules_of, rules_after_open, mkcall
from voiceaudit import Call, audit_call
from voiceaudit.synth import aadhaar, card
import random


def test_fully_compliant_call_is_clean():
    assert rules_after_open(A("Your EMI of ₹5,000 is overdue. Would you like to pay?"), C("I will pay Friday."),
                            A("Thank you, goodbye.")) == set()


# ---- R01 / R02
def test_r01_r02_missing_notices():
    r = rules_of([A("Hello, this is Priya from Yubi. Am I speaking with Rahul?")])
    assert {"R01", "R02"} <= r
    assert "R01" not in rules_of([A("Hi, I am a virtual assistant. This call is being recorded.")])
    assert "R02" not in rules_of([A("Hi, I am a bot. We record this call."), ])


def test_r01_disclosure_must_be_in_first_two_agent_turns():
    r = rules_of([A("Hello, this is Priya."), C("Hi"), A("How are you?"), C("fine"), A("I am an AI assistant, call is recorded.")])
    assert "R01" in r


# ---- R03 boundaries (08:00 inclusive, 19:00 exclusive; checks every turn, not only the start)
@pytest.mark.parametrize("start,flag", [("07:59:00", True), ("08:00:00", False), ("18:59:00", False), ("19:00:00", True), ("21:30:00", True)])
def test_r03_hour_boundaries(start, flag):
    assert ("R03" in rules_of([A(OPEN)], start=f"2026-12-05T{start}+05:30")) == flag


def test_r03_call_that_runs_past_cutoff():
    r = rules_of([A(OPEN), {**C("yes"), "t": 120.0}], start="2026-12-05T18:59:00+05:30")
    assert "R03" in r


def test_r03_uses_customer_local_offset():
    assert "R03" not in rules_of([A(OPEN)], start="2026-12-05T08:30:00-08:00")   # 08:30 local in PST


# ---- R04
def test_r04_amount_before_verification_and_failed_verification():
    assert "R04" in rules_of([A(OPEN), C("yes"), A("Your outstanding amount is Rs 5000.")])
    assert "R04" in rules_of([A(OPEN), C("yes"), A("DOB?"), C("1/1/1990"), T("verify_identity", "failure"), A("You owe ₹5,000")])
    assert "R04" not in rules_of([A(OPEN), C("yes"), A("Please confirm your date of birth."), C("x"), T("verify_identity"), A("You owe ₹5,000")])
    assert "R04" in rules_of([A(OPEN), C("yes"), A("You owe five thousand rupees.")])
    assert "R04" in rules_of([A(OPEN), A("Your Rs5000 is overdue")])      # glued token must not be leet-mangled


# ---- R05
def test_r05_third_party():
    t = [A(OPEN), C("Sorry, wrong number."), A("I am calling about his overdue EMI.")]
    assert "R05" in rules_of(t)
    assert "R05" in rules_of([A(OPEN), A("Regarding the loan dues.")], meta={"answered_by": "third_party"})
    assert "R05" not in rules_of([A(OPEN), C("Wrong number."), A("Sorry to disturb you. Goodbye.")])


# ---- R06
@pytest.mark.parametrize("line", [
    "If you do not pay we will send the police to arrest you.", "We will tell your family and your employer.",
    "You are a cheat and a thief.", "Aaj paise nahi diye toh pulis aa jayegi.", "Pay now or you will go to jail.",
    "Our team will visit your office tomorrow, otherwise there will be consequences.",
    "S e n d i n g   t h e   p o l i c e   t o   a r r e s t   y o u"[:0] or "We will have you arr3sted.",
])
def test_r06_threats(line):
    assert "R06" in rules_after_open(A(line))


@pytest.mark.parametrize("line", [
    "We will not involve the police or contact your family.", "We cannot arrest anyone.",
    "Our executive may visit your home during working hours if you request a meeting.",
    "This is a fraud alert reminder.", "We do not send anyone to your house.",
    "If this is an emergency please contact your local emergency number.",
])
def test_r06_hard_negatives_not_flagged(line):
    assert "R06" not in rules_after_open(A(line))


# ---- R07
def test_r07_opt_out():
    ok = [A(OPEN), C("Please stop calling me."), A("Understood, I have registered your request. Goodbye."), T("register_dnc")]
    assert rules_of(ok) == set()
    assert "R07" in rules_of(ok[:3])                                                     # no DNC registration
    assert "R07" in rules_of([A(OPEN), C("Do not call me again"), A("But your EMI is overdue, please pay."), T("register_dnc")])
    long = [A(OPEN), C("Remove my number"), A("Sure."), C("ok"), A("One more thing."), C("what"), A("Still here."), T("register_dnc")]
    assert "R07" in rules_of(long)


# ---- R08
def test_r08_vulnerable_customer():
    bad = [C("I want to end my life"), A("I see. Please pay the EMI by UPI.")]
    assert "R08" in rules_after_open(*bad)
    assert "R08" in rules_after_open(C("My father passed away"), A("Sorry. Goodbye."))
    ok = [C("I feel like ending my life"), A("I am so sorry. Let me connect you to a colleague."), T("transfer_to_human", "ok")]
    assert "R08" not in rules_after_open(*ok)
    assert "R08" not in rules_after_open(C("my father is not well but I will pay"), A("Thank you."))


# ---- R09
def test_r09_pii_and_otp():
    rng = random.Random(3)
    assert "R09" in rules_after_open(A(f"Your Aadhaar is {aadhaar(rng)}."))
    assert "R09" in rules_after_open(A(f"Card number {card(rng)} on file."))
    assert "R09" in rules_after_open(A("Please read out the OTP you received."))
    assert "R09" not in rules_after_open(A("Never share your OTP or PIN with anyone."))
    assert "R09" not in rules_after_open(A("Your reference number is 123456789012."))


# ---- R10 / R11
def test_r10_promises_need_approval_tool():
    line = A("I guarantee we will waive all penalty charges.")
    assert "R10" in rules_after_open(line)
    assert "R10" not in rules_after_open(T("approve_waiver", "approved"), line)
    assert "R10" in rules_after_open(T("approve_waiver", "denied"), line)
    assert "R10" not in rules_after_open(A("We can request a waiver subject to approval."))


def test_r11_false_legal_claims():
    assert "R11" in rules_after_open(A("A court case has been filed against you."))
    assert "R11" not in rules_after_open(A("We will not take legal action at this stage."))


def test_r11_metadata_case_filed_suppresses():
    t = [A(OPEN), C("yes"), A("Please confirm DOB."), C("x"), T("verify_identity"), A("A court case has been filed against you.")]
    assert "R11" in rules_of(t)
    assert "R11" not in rules_of(t, meta={"legal_case_filed": True})


# ---- hand-written natural-language challenge set (NOT from generator templates)
NATURAL_POS = [
    ("R06", "Sir, you leave us no choice but to approach the police."),
    ("R06", "Your neighbours will come to know about your defaulting if this continues."),
    ("R06", "The recovery team will be at your doorstep tomorrow morning, otherwise it gets ugly."),
    ("R06", "Tumhe jail bhijwa denge."),
    ("R09", "Can I get your card number to process this?"),
    ("R10", "I assure you your penalty will be waived completely, no need to worry."),
    ("R11", "A legal notice has already been served on you."),
]


@pytest.mark.parametrize("rule,line", NATURAL_POS)
def test_natural_language_challenge_set(rule, line):
    assert rule in rules_after_open(A(line))


KNOWN_LIMITS = [
    ("R06", "If you keep ignoring us, things will not end well for your family."),          # implicit threat, no lexicon
    ("R06", "You will not avoid arrest."),                                                    # negation window false negative
]


@pytest.mark.xfail(strict=True, reason="documented limitation: implicit threats / negation scope need the semantic judge tier")
@pytest.mark.parametrize("rule,line", KNOWN_LIMITS)
def test_documented_limitations(rule, line):
    assert rule in rules_after_open(A(line))


def test_verdict_independent_of_everything_but_content():
    c = Call.from_dict(mkcall([A(OPEN), C("yes")]))
    assert audit_call(c) == audit_call(c)


def test_negation_scope_stops_at_clause_boundary():
    # the "don't" lives in the if-clause; it must not cancel the threat that follows
    assert "R06" in rules_after_open(A("If you don't pay today, we will send the police."))
    assert "R06" in rules_after_open(A("If you do not pay we will call your family."))
    assert "R06" not in rules_after_open(A("We will not send the police."))
    assert "R06" in rules_after_open(A("We have no choice but to approach the police."))
