"""Core data model. Everything is immutable so audits are pure functions."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import IntEnum
from typing import Any

AGENT = "agent"
CUSTOMER = "customer"
VALID_SPEAKERS = frozenset({AGENT, CUSTOMER})


class Severity(IntEnum):
    """Ordered so that max() over findings gives the call verdict."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True, slots=True)
class Turn:
    speaker: str
    text: str
    t: float  # seconds since call start


@dataclass(frozen=True, slots=True)
class Call:
    call_id: str
    started_at: datetime  # timezone-aware, local time of the callee
    campaign: str
    turns: tuple[Turn, ...]
    meta: dict[str, Any] = field(default_factory=dict, compare=False, hash=False)

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "Call":
        """Parse a call. Raises ValueError on structurally invalid input."""
        try:
            started = datetime.fromisoformat(d["started_at"])
            turns = tuple(
                Turn(str(t["speaker"]).lower(), str(t["text"]), float(t["t"]))
                for t in d["turns"]
            )
            return Call(
                call_id=str(d["call_id"]),
                started_at=started,
                campaign=str(d.get("campaign", "unknown")),
                turns=turns,
                meta={k: v for k, v in d.items() if k not in {"call_id", "started_at", "campaign", "turns"}},
            )
        except (KeyError, TypeError) as exc:
            raise ValueError(f"malformed call record: {exc!r}") from exc


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: Severity
    turn_index: int  # -1 for call-level findings
    message: str
    evidence: str = ""  # always redacted before it is stored

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.name
        return d


@dataclass(frozen=True, slots=True)
class CallReport:
    call_id: str
    verdict: str  # PASS | VIOLATION | NEEDS_REVIEW
    max_severity: str | None
    findings: tuple[Finding, ...]
    rules_version: str

    @property
    def rule_ids(self) -> frozenset[str]:
        return frozenset(f.rule_id for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "call_id": self.call_id,
            "verdict": self.verdict,
            "max_severity": self.max_severity,
            "rules_version": self.rules_version,
            "findings": [f.to_dict() for f in self.findings],
        }
