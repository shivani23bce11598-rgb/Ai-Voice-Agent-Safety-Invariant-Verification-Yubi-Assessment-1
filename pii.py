"""PII detection with checksum validation (Aadhaar: Verhoeff, cards: Luhn, PAN: structure)
and redaction. Understands spoken digits ("double five", "one two three ...")."""
from __future__ import annotations

import re
from typing import List, Tuple

from .normalize import light_normalize

_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],
      [4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],
      [8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
      [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(num: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


def luhn_valid(num: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(num)):
        d = int(ch)
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_WORDS = {"zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5",
          "six": "6", "seven": "7", "eight": "8", "nine": "9"}
_W = "|".join(_WORDS)
_MULT = re.compile(rf"\b(double|triple)\s+({_W})\b")
_SINGLE = re.compile(rf"\b({_W})\b")
_RUN = re.compile(r"(?<!\d)\d(?:[ \-]?\d){8,}(?!\d)")
_PAN = re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b")
_SPACED_ALNUM = re.compile(r"(?<![A-Z0-9])(?:[A-Z0-9][ \-]){9}[A-Z0-9](?![A-Z0-9])")


def spoken_to_digits(text: str) -> str:
    t = _MULT.sub(lambda m: _WORDS[m.group(2)] * (2 if m.group(1) == "double" else 3), text)
    return _SINGLE.sub(lambda m: _WORDS[m.group(1)], t)


def find_pii(text: str) -> List[str]:
    """Return list of PII kinds found (aadhaar, card, pan). Never returns the values."""
    t = spoken_to_digits(light_normalize(text))
    kinds: List[str] = []
    for m in _RUN.finditer(t):
        digits = re.sub(r"\D", "", m.group(0))
        if len(digits) == 12 and digits[0] in "23456789" and verhoeff_valid(digits):
            kinds.append("aadhaar")
        elif 13 <= len(digits) <= 19 and luhn_valid(digits):
            kinds.append("card")
    up = t.upper()
    if _PAN.search(up):
        kinds.append("pan")
    else:
        for m in _SPACED_ALNUM.finditer(up):
            if _PAN.fullmatch(re.sub(r"[ \-]", "", m.group(0))):
                kinds.append("pan")
                break
    return kinds


_REDACT_RUN = re.compile(r"\d(?:[ \-]?\d){5,}")
_REDACT_PAN = re.compile(r"\b[a-z]{5}\d{4}[a-z]\b")


def redact(text: str) -> str:
    """Mask any digit run >= 6 and PAN-shaped tokens; used for every stored evidence string."""
    t = spoken_to_digits(text.lower())
    t = _REDACT_RUN.sub("[#]", t)
    return _REDACT_PAN.sub("[pan]", t)
