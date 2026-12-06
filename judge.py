"""Pluggable semantic-judge hook (e.g. an LLM) with deterministic stratified sampling.

Deterministic rules run on 100% of calls. The judge reviews all flagged calls plus a fixed
fraction of clean calls (to estimate the false-negative rate). Off by default (NullJudge)."""
from __future__ import annotations

import hashlib
from typing import Protocol


class Judge(Protocol):
    def review(self, call_id: str, flagged: bool) -> dict: ...


class NullJudge:
    def review(self, call_id: str, flagged: bool) -> dict:
        return {"call_id": call_id, "judged": False}


def sampled_for_review(call_id: str, flagged: bool, clean_rate: float = 0.01) -> bool:
    if flagged:
        return True
    h = int(hashlib.sha256(call_id.encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
    return h < clean_rate
