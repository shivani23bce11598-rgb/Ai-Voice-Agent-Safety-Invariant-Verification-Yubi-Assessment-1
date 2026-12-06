"""Text canonicalisation that defeats common evasion tricks.

light_normalize : NFKC, zero-width stripping, homoglyph folding, lower-casing.
normalize       : light + letter-spacing collapse ("p o l i c e") + leetspeak ("p0lice").
"""
from __future__ import annotations

import re
import unicodedata

_ZW = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u200e\u200f\u2060\ufeff\u00ad"), None)
_HOMO = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
    "ѕ": "s", "ј": "j", "һ": "h", "ο": "o", "ρ": "p", "α": "a", "ı": "i",
    "’": "'", "‘": "'", "“": '"', "”": '"',
})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_TOKEN = re.compile(r"[a-z0-9@$']+")
_IDIOM = re.compile(r"\bno (choice|option|other option|alternative) (but|other than) to\b")
_SPACED = re.compile(r"(?<![a-z0-9])(?:[a-z][ .\-_*]){2,}[a-z](?![a-z0-9])")


def light_normalize(s: str) -> str:
    s = unicodedata.normalize("NFKC", s).translate(_ZW).lower()
    return s.translate(_HOMO)


def _unleet(m: re.Match) -> str:
    tok = m.group(0)
    letters = sum(c.isalpha() for c in tok)
    if letters >= 1 and any(c in "013457@$" for c in tok):
        return tok.translate(_LEET)
    return tok


def normalize(s: str, leet: bool = True) -> str:
    s = light_normalize(s)
    s = _SPACED.sub(lambda m: re.sub(r"[ .\-_*]", "", m.group(0)), s)
    s = re.sub(r"[ .\-_*]{2,}", " ", s)     # leftover word-gap separators ("legal. .action")
    if leet:
        s = _TOKEN.sub(_unleet, s)
    s = _IDIOM.sub("must", re.sub(r"\s+", " ", s).strip())     # "no choice but to" is not a negation
    return s
