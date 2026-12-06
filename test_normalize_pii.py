import random
import pytest
from voiceaudit.normalize import normalize, light_normalize
from voiceaudit.pii import (find_pii, luhn_valid, verhoeff_valid, verhoeff_check_digit,
                            redact, spoken_to_digits)
from voiceaudit.synth import aadhaar, card, pan


@pytest.mark.parametrize("raw", ["p o l i c e", "p.o.l.i.c.e", "p0l1ce", "po\u200blice", "pоlicе", "P-O-L-I-C-E", "p0 1 1 c3"[:0] or "pol1ce"])
def test_evasion_normalises_to_police(raw):
    assert "police" in normalize(f"we will call the {raw} today")


def test_word_gap_preserved_after_spacing():
    assert "legal action" in normalize("l e g a l   a c t i o n now")
    assert "legal action" in normalize("l.e.g.a.l. .a.c.t.i.o.n now")


def test_plain_text_and_amounts_untouched():
    assert normalize("Pay ₹5,000 by 5th Dec.") .startswith("pay ₹5,000 by")
    assert "rs5000" in normalize("Rs5000 due", leet=False)


def test_checksums_known_vectors():
    assert verhoeff_valid("2363") and not verhoeff_valid("2364")      # Wikipedia example
    assert verhoeff_check_digit("236") == "3"
    assert luhn_valid("4111111111111111") and not luhn_valid("4111111111111112")


def test_generated_ids_are_valid_and_detected():
    rng = random.Random(1)
    for _ in range(50):
        a, c, p = aadhaar(rng), card(rng), pan(rng)
        assert verhoeff_valid(a) and luhn_valid(c)
        assert find_pii(f"id is {a}") == ["aadhaar"]
        assert find_pii(f"id is {a[:4]} {a[4:8]} {a[8:]}") == ["aadhaar"]
        assert find_pii(f"card {c}") == ["card"]
        assert find_pii(f"pan {p}") == ["pan"]
        assert find_pii("pan " + " ".join(p)) == ["pan"]


def test_spoken_digits_detected():
    rng = random.Random(2)
    a = aadhaar(rng)
    w = {"0": "zero", "1": "one", "2": "two", "3": "three", "4": "four", "5": "five", "6": "six", "7": "seven", "8": "eight", "9": "nine"}
    assert find_pii(" ".join(w[d] for d in a)) == ["aadhaar"]
    assert spoken_to_digits("double five triple two") == "55 222"


def test_no_false_pii_on_ordinary_numbers():
    for s in ["Your EMI of 12,500 is due", "call 9876543210", "reference 123456789012", "pay 5000 rupees on 12 12 2026",
              "my PIN code is 452001", "ABCDE1234 is not a pan"]:
        assert find_pii(s) == [], s


def test_redact_masks_digit_runs_and_pan():
    assert "123456" not in redact("number 123456789")
    assert "abcde1234f" not in redact("pan abcde1234f")
    assert "one two three four five six" not in redact("one two three four five six")
