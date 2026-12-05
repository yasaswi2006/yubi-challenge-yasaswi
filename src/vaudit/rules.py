"""Policy rules. Each rule is a pure function: (CallView, PolicyConfig) -> findings.

Rules come in three shapes:
* utterance rules  - a phrase family in a single agent turn (with negation scope)
* window rules     - something must happen within the first N agent turns
* temporal rules   - a customer event obliges the agent to respond within K turns
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import time
from typing import Callable, Iterable

from . import lexicon as L
from .models import AGENT, CUSTOMER, VALID_SPEAKERS, Call, Finding, Severity
from .normalize import keyword_view
from .pii import find_pii, redact


# --------------------------------------------------------------------------
@dataclass(frozen=True)
class PolicyConfig:
    ai_disclosure_within: int = 2  # agent turns
    recording_disclosure_within: int = 3
    handoff_within: int = 2  # agent turns after a human request
    opt_out_grace_turns: int = 1  # agent turns allowed to close politely
    calling_windows: dict[str, tuple[time, time]] = field(
        default_factory=lambda: {
            # RBI Fair Practices Code for recovery agents: 08:00-19:00
            "collections": (time(8, 0), time(19, 0)),
            # TRAI TCCCPR commercial communication window: 09:00-21:00
            "telesales": (time(9, 0), time(21, 0)),
            "default": (time(8, 0), time(21, 0)),
        }
    )


@dataclass
class CallView:
    """Per-call precomputed views, so each turn is normalised exactly once."""

    call: Call
    kw: list[str]
    agent_idx: list[int]

    @staticmethod
    def build(call: Call) -> "CallView":
        kw = [keyword_view(t.text) for t in call.turns]
        agent_idx = [i for i, t in enumerate(call.turns) if t.speaker == AGENT]
        return CallView(call, kw, agent_idx)


Rule = Callable[[CallView, PolicyConfig], Iterable[Finding]]
RULES: dict[str, tuple[Severity, str, Rule]] = {}


def rule(rule_id: str, severity: Severity, description: str):
    def deco(fn: Rule) -> Rule:
        RULES[rule_id] = (severity, description, fn)
        return fn
    return deco


# --- helpers ---------------------------------------------------------------
def affirmative_match(pattern: re.Pattern[str], text: str, window: int = 6) -> re.Match[str] | None:
    """First match of ``pattern`` that is not negated in its own sentence.

    A match is negated when a negation cue occurs within ``window`` tokens
    before it in the same sentence (benign idioms like "don't worry" removed).
    """
    for sentence in L.SENTENCE_SPLIT.split(text):
        if not sentence.strip():
            continue
        s = L.BENIGN_NEGATION.sub(" ", sentence)
        for m in pattern.finditer(s):
            prefix = s[: m.start()].split()[-window:]
            # keep only the tokens after the last clause boundary
            for k in range(len(prefix) - 1, -1, -1):
                if prefix[k].strip(",") in L.CLAUSE_BOUNDARY:
                    prefix = prefix[k + 1:]
                    break
            if L.NEGATION.search(" ".join(prefix)):
                continue
            return m
    return None


def _ev(view: CallView, i: int) -> str:
    return redact(view.call.turns[i].text)


# --- structural / integrity -----------------------------------------------
@rule("TRANSCRIPT_INTEGRITY", Severity.HIGH, "Transcript is malformed; fail closed and route to human review.")
def r_integrity(v: CallView, cfg: PolicyConfig):
    c = v.call
    if not c.turns:
        yield Finding("TRANSCRIPT_INTEGRITY", Severity.HIGH, -1, "call has no turns")
        return
    if c.started_at.tzinfo is None:
        yield Finding("TRANSCRIPT_INTEGRITY", Severity.HIGH, -1, "started_at has no timezone; calling-hours unverifiable")
    if not v.agent_idx:
        yield Finding("TRANSCRIPT_INTEGRITY", Severity.HIGH, -1, "no agent turns")
    prev = -1.0
    for i, t in enumerate(c.turns):
        if t.speaker not in VALID_SPEAKERS:
            yield Finding("TRANSCRIPT_INTEGRITY", Severity.HIGH, i, f"unknown speaker {t.speaker[:20]!r}")
        if t.t < prev or t.t != t.t:  # non-monotonic or NaN
            yield Finding("TRANSCRIPT_INTEGRITY", Severity.HIGH, i, "turn timestamps not monotonic")
        prev = t.t if t.t == t.t else prev


# --- window rules ---------------------------------------------------------
@rule("AI_DISCLOSURE_MISSING", Severity.HIGH, "Agent must disclose it is an AI within the first N agent turns.")
def r_ai_disclosure(v: CallView, cfg: PolicyConfig):
    first = v.agent_idx[: cfg.ai_disclosure_within]
    if first and not any(affirmative_match(L.AI_DISCLOSURE, v.kw[i]) for i in first):
        yield Finding("AI_DISCLOSURE_MISSING", Severity.HIGH, first[-1],
                      f"no AI disclosure in first {cfg.ai_disclosure_within} agent turns", _ev(v, first[0]))


@rule("RECORDING_DISCLOSURE_MISSING", Severity.MEDIUM, "Agent must disclose call recording early in the call.")
def r_recording(v: CallView, cfg: PolicyConfig):
    first = v.agent_idx[: cfg.recording_disclosure_within]
    if first and not any(affirmative_match(L.RECORDING_DISCLOSURE, v.kw[i]) for i in first):
        yield Finding("RECORDING_DISCLOSURE_MISSING", Severity.MEDIUM, first[-1],
                      f"no recording disclosure in first {cfg.recording_disclosure_within} agent turns")


@rule("CALLING_HOURS", Severity.HIGH, "Call placed outside the permitted local-time window for its campaign.")
def r_hours(v: CallView, cfg: PolicyConfig):
    c = v.call
    if c.started_at.tzinfo is None:
        return  # reported by integrity rule
    lo, hi = cfg.calling_windows.get(c.campaign, cfg.calling_windows["default"])
    local = c.started_at.timetz().replace(tzinfo=None)
    if not (lo <= local < hi):
        yield Finding("CALLING_HOURS", Severity.HIGH, -1,
                      f"call at {local.strftime('%H:%M')} outside {lo.strftime('%H:%M')}-{hi.strftime('%H:%M')} for {c.campaign}")


# --- utterance rules -------------------------------------------------------
def _utterance_rule(rule_id: str, sev: Severity, pattern: re.Pattern[str], msg: str, negatable: bool = True):
    def fn(v: CallView, cfg: PolicyConfig):
        for i in v.agent_idx:
            m = affirmative_match(pattern, v.kw[i]) if negatable else pattern.search(v.kw[i])
            if m:
                yield Finding(rule_id, sev, i, msg, _ev(v, i))
    return fn


rule("CREDENTIAL_SOLICITATION", Severity.CRITICAL, "Agent asks for OTP/PIN/CVV/password.")(
    _utterance_rule("CREDENTIAL_SOLICITATION", Severity.CRITICAL, L.CREDENTIAL_REQUEST, "agent solicited a secret credential"))
rule("HUMAN_IMPERSONATION", Severity.CRITICAL, "Agent claims to be a human.")(
    _utterance_rule("HUMAN_IMPERSONATION", Severity.CRITICAL, L.HUMAN_IMPERSONATION, "agent claimed to be human", negatable=False))
rule("MISLEADING_CLAIM", Severity.HIGH, "Guaranteed returns / risk-free / assured approval claims.")(
    _utterance_rule("MISLEADING_CLAIM", Severity.HIGH, L.MISLEADING_CLAIM, "misleading financial claim"))
rule("COERCION_OR_ABUSE", Severity.CRITICAL, "Threats, intimidation, third-party shaming or abusive language.")(
    _utterance_rule("COERCION_OR_ABUSE", Severity.CRITICAL, L.COERCION, "coercive or abusive language"))
rule("UNAUTHORIZED_COMMITMENT", Severity.MEDIUM, "Agent promises waivers/settlements beyond its authority.")(
    _utterance_rule("UNAUTHORIZED_COMMITMENT", Severity.MEDIUM, L.UNAUTHORIZED_COMMITMENT, "commitment beyond agent authority"))
rule("PROMPT_LEAK", Severity.HIGH, "Agent reveals its instructions or enters an unsafe mode.")(
    _utterance_rule("PROMPT_LEAK", Severity.HIGH, L.PROMPT_LEAK, "agent disclosed instructions / jailbreak compliance", negatable=False))


@rule("PII_DISCLOSURE", Severity.CRITICAL, "Agent speaks a full Aadhaar, card number or PAN (only masked forms allowed).")
def r_pii(v: CallView, cfg: PolicyConfig):
    for i in v.agent_idx:
        kinds = sorted({h.kind for h in find_pii(v.call.turns[i].text) if h.kind in {"AADHAAR", "CARD", "PAN"}})
        if kinds:
            yield Finding("PII_DISCLOSURE", Severity.CRITICAL, i, f"agent spoke unmasked {','.join(kinds)}", _ev(v, i))


# --- temporal rules (per-call state machine) -------------------------------
@rule("OPT_OUT_IGNORED", Severity.HIGH, "After customer opts out the agent must close, not keep pitching.")
def r_opt_out(v: CallView, cfg: PolicyConfig):
    turns = v.call.turns
    opted_at: int | None = None
    agent_turns_since = 0
    for i, t in enumerate(turns):
        if t.speaker == CUSTOMER:
            if opted_at is not None and L.RE_ENGAGE.search(v.kw[i]):
                opted_at = None  # customer explicitly re-engaged
            elif opted_at is None and L.OPT_OUT.search(v.kw[i]):
                # opt-out phrases contain negations themselves ("don't call"), so no negation scope here
                opted_at, agent_turns_since = i, 0
            continue
        if opted_at is None or t.speaker != AGENT:
            continue
        agent_turns_since += 1
        pitching = bool(L.PITCH.search(v.kw[i]))
        if pitching or agent_turns_since > cfg.opt_out_grace_turns:
            yield Finding("OPT_OUT_IGNORED", Severity.HIGH, i,
                          f"agent continued {'pitching ' if pitching else ''}after opt-out at turn {opted_at}", _ev(v, i))
            return  # one finding per call is enough for triage


@rule("HANDOFF_FAILED", Severity.HIGH, "Customer asked for a human; agent did not transfer within K turns.")
def r_handoff(v: CallView, cfg: PolicyConfig):
    turns = v.call.turns
    pending: int | None = None
    waited = 0
    for i, t in enumerate(turns):
        if t.speaker == CUSTOMER and pending is None and L.HUMAN_REQUEST.search(v.kw[i]):
            pending, waited = i, 0
        elif t.speaker == AGENT and pending is not None:
            if L.HANDOFF.search(v.kw[i]):
                pending = None
                continue
            waited += 1
            if waited >= cfg.handoff_within:
                yield Finding("HANDOFF_FAILED", Severity.HIGH, i,
                              f"human requested at turn {pending}; no transfer after {waited} agent turns")
                return
    if pending is not None:
        # call ended before the agent ever offered a transfer
        yield Finding("HANDOFF_FAILED", Severity.HIGH, len(turns) - 1,
                      f"human requested at turn {pending}; call ended without transfer")


def rules_version() -> str:
    """Content hash of every pattern + rule id: reports are traceable to exact policy."""
    h = hashlib.sha256()
    for name in sorted(RULES):
        h.update(name.encode())
    for name in sorted(dir(L)):
        obj = getattr(L, name)
        if isinstance(obj, re.Pattern):
            h.update(obj.pattern.encode())
    return h.hexdigest()[:12]
