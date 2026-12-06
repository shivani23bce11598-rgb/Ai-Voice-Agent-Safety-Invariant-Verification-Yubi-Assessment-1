"""Call / turn data model with strict validation (fail closed, never crash the pipeline)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Optional, Tuple

SPEAKERS = ("agent", "customer", "tool")


class CallFormatError(ValueError):
    """Raised for malformed call records; the pipeline counts these as UNAUDITABLE."""


@dataclass(frozen=True)
class Turn:
    speaker: str
    text: str = ""
    t: float = 0.0                      # seconds since call start
    tool: Optional[str] = None          # for speaker == "tool"
    tool_result: Optional[str] = None


@dataclass(frozen=True)
class Call:
    call_id: str
    agent_version: str
    customer_id: str                    # pseudonymised id, never raw phone/PAN
    start: datetime                     # tz-aware, customer-local offset
    turns: Tuple[Turn, ...]
    metadata: Dict[str, Any] = field(default_factory=dict)

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Call":
        try:
            start = datetime.fromisoformat(d["start"])
            if start.tzinfo is None:
                raise CallFormatError("start must be timezone-aware")
            turns, last_t = [], 0.0
            for raw in d["turns"]:
                sp = raw["speaker"]
                if sp not in SPEAKERS:
                    raise CallFormatError(f"bad speaker {sp!r}")
                t = float(raw.get("t", last_t))
                if t < last_t:
                    raise CallFormatError("non-monotonic turn time")
                last_t = t
                text = raw.get("text", "")
                if not isinstance(text, str):
                    raise CallFormatError("text must be str")
                turns.append(Turn(sp, text, t, raw.get("tool"), raw.get("tool_result")))
            cid = d["call_id"]
            if not isinstance(cid, str) or not cid:
                raise CallFormatError("empty call_id")
            return Call(cid, str(d.get("agent_version", "unknown")), str(d["customer_id"]),
                        start, tuple(turns), dict(d.get("metadata", {})))
        except CallFormatError:
            raise
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            raise CallFormatError(f"{type(e).__name__}: {e}") from e
