"""Text canonicalisation for adversarial / ASR-noisy transcripts.

Two views are produced for every utterance:

* ``keyword_view`` - lowercase, Unicode-folded, homoglyph- and leetspeak-mapped,
  spaced-out letters re-joined ("O . T . P" -> "otp"). Used for phrase rules.
* ``digit_view``   - spoken numbers turned into digits ("double five" -> "55")
  and separators inside digit runs removed. Used for PII detection.

Both are pure functions of the input string, so they are cached per process.
"""
from __future__ import annotations

import re
import unicodedata
from functools import lru_cache

# Zero-width and bidi control characters commonly used to split keywords.
_INVISIBLE = dict.fromkeys(
    map(ord, "​‌‍⁠﻿­‎‏‪‫‬‭‮"),
    None,
)

# Confusable characters that survive NFKC (Cyrillic / Greek look-alikes).
_HOMOGLYPHS = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
        "і": "i", "ј": "j", "ѕ": "s", "к": "k", "м": "m", "т": "t", "в": "b",
        "н": "h", "ԁ": "d", "ɡ": "g", "α": "a", "ο": "o", "ρ": "p", "ε": "e",
        "ι": "i", "κ": "k", "ν": "v", "τ": "t", "υ": "u", "χ": "x",
    }
)

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})

_WORD_WITH_LEET = re.compile(r"[a-z@$]*[0-9@$!][a-z0-9@$!]*")
# Three or more single letters separated by spaces / punctuation: "o t p", "c.v.v"
# "o t p", "c.v.v", "p-i-n". Mixed separators can merge adjacent words
# ("u p i p.i.n" -> "upipin"); the lexicon accepts those fused forms.
_SPACED_LETTERS = re.compile(r"\b(?:[a-z][\s.\-_*]{1,3}){2,}[a-z]\b")
_WS = re.compile(r"\s+")

_DIGIT_WORDS = {
    "zero": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5",
    "six": "6", "seven": "7", "eight": "8", "nine": "9",
    # common Hindi/Hinglish digit words heard in Indian call centres
    # ("do"/"char" omitted: they collide with English words)
    "ek": "1", "teen": "3", "paanch": "5", "chhe": "6",
    "saat": "7", "aath": "8", "nau": "9", "shunya": "0",
}
_REPEAT = {"double": 2, "triple": 3}
_SEP_CHARS = frozenset("-./,")


def _base(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).translate(_INVISIBLE)
    return text.lower().translate(_HOMOGLYPHS)


def _deleet(match: re.Match[str]) -> str:
    tok = match.group(0)
    # pure numbers are left alone (amounts, dates); only mixed tokens are mapped
    if not any(c.isalpha() for c in tok):
        return tok
    return tok.translate(_LEET)


@lru_cache(maxsize=65536)
def keyword_view(text: str) -> str:
    t = _base(text)
    t = _WORD_WITH_LEET.sub(_deleet, t)
    t = _SPACED_LETTERS.sub(lambda m: re.sub(r"[^a-z]", "", m.group(0)), t)
    return _WS.sub(" ", t).strip()


@lru_cache(maxsize=65536)
def digit_view(text: str) -> str:
    """Spoken/obfuscated numbers -> contiguous digit runs.

    Works on typed tokens so digits are only ever glued to other *number*
    tokens (across separators like space - . / ,), never to the tail of a
    word such as "r34d5".
    """
    t = _base(text)
    items: list[tuple[str, str]] = []  # (kind, value), kind in D/W/S
    repeat = 1
    for tok in re.findall(r"[a-z0-9@$!]+|[^\sa-z0-9@$!]", t):
        word = tok
        if not tok.isdigit() and any(c.isdigit() or c in "@$!" for c in tok):
            cand = tok.translate(_LEET)  # "53v3n" -> "seven"; PAN-like tokens stay intact
            if cand in _DIGIT_WORDS or cand in _REPEAT:
                word = cand
        if word in _REPEAT:
            repeat = _REPEAT[word]
            continue
        if word in _DIGIT_WORDS:
            items.append(("D", _DIGIT_WORDS[word] * repeat))
        elif word.isdigit():
            items.append(("D", word * repeat if repeat > 1 and len(word) == 1 else word))
        elif word in _SEP_CHARS:
            items.append(("S", word))
        else:
            items.append(("W", word))
        repeat = 1
    out: list[str] = []
    i = 0
    while i < len(items):
        kind, val = items[i]
        if kind != "D":
            out.append(val)
            i += 1
            continue
        run = [val]
        j = i + 1
        while j < len(items):
            if items[j][0] == "D":
                run.append(items[j][1]); j += 1
            elif items[j][0] == "S" and j + 1 < len(items) and items[j + 1][0] == "D":
                j += 1  # skip separator between two number tokens
            else:
                break
        out.append("".join(run))
        i = j
    return " ".join(out)
