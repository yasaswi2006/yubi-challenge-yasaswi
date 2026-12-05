"""PII detectors with checksum validation, plus redaction.

Checksums (Verhoeff for Aadhaar, Luhn for payment cards) cut false positives
from random digit runs (amounts, dates, reference numbers) by ~90%.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .normalize import _DIGIT_WORDS, _base, digit_view

# --- Verhoeff (UIDAI Aadhaar check digit) ---------------------------------
_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6), (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4), (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2), (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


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
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_check_digit(num: str) -> str:
    for d in "0123456789":
        if luhn_valid(num + d):
            return d
    raise AssertionError("unreachable")


# --- Detection ------------------------------------------------------------
_DIGIT_RUN = re.compile(r"(?<!\d)\d{10,19}(?!\d)")
_PAN = re.compile(r"\b[a-z]{3}[pcfhatbljg][a-z]\d{4}[a-z]\b")
_PAN_ANY = re.compile(r"[a-z]{3}[pcfhatbljg][a-z]\d{4}[a-z]")
_SPELLED = re.compile(r"(?:\b[a-z0-9]\b[\s.\-]{1,3}){9,}\b[a-z0-9]\b")
_EMAIL = re.compile(r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b")


@dataclass(frozen=True, slots=True)
class PiiHit:
    kind: str
    value: str


def find_pii(text: str) -> list[PiiHit]:
    hits: list[PiiHit] = []
    dv = digit_view(text)
    for m in _DIGIT_RUN.finditer(dv):
        run = m.group(0)
        n = len(run)
        if n == 12 and run[0] not in "01" and verhoeff_valid(run):
            hits.append(PiiHit("AADHAAR", run))
        elif 13 <= n <= 19 and luhn_valid(run):
            hits.append(PiiHit("CARD", run))
        elif n == 10 and run[0] in "6789":
            hits.append(PiiHit("PHONE", run))
    base = _base(text)
    for m in _PAN.finditer(base):
        hits.append(PiiHit("PAN", m.group(0)))
    # spelled-out PAN: "a b c p e 1 2 3 4 f" - only sequences of single characters are joined,
    # so ordinary words never fuse into a PAN-shaped string
    for m in _SPELLED.finditer(base):
        joined = re.sub(r"[^a-z0-9]", "", m.group(0))
        for pm in _PAN_ANY.finditer(joined):
            hits.append(PiiHit("PAN", pm.group(0)))
    for m in _EMAIL.finditer(dv):
        hits.append(PiiHit("EMAIL", m.group(0)))
    return hits


_REDACT_DIGITS = re.compile(r"\d")
_DIGIT_WORD_RE = re.compile(r"\b(?:" + "|".join(sorted(_DIGIT_WORDS)) + r")\b")


def redact(text: str, max_len: int = 160) -> str:
    """Evidence-safe text: every digit masked, emails masked, truncated.

    Invariant (tested): no output of redact() ever contains a PII hit.
    """
    t = _base(text)
    t = _REDACT_DIGITS.sub("#", t)
    t = _DIGIT_WORD_RE.sub("#", t)
    t = re.sub(r"[\w.+-]+@[\w-]+\.[\w.]+", "<email>", t)
    t = re.sub(r"\b[A-Za-z]{5}#{4}[A-Za-z]\b", "<pan>", t)
    if len(t) > max_len:
        t = t[: max_len - 1] + "…"
    return t
