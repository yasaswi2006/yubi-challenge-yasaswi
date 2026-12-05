import random

import pytest
from hypothesis import given, strategies as st

from vaudit.generator import make_aadhaar, make_card, make_pan, speak_digits, obfuscate
from vaudit.normalize import digit_view, keyword_view
from vaudit.pii import find_pii, luhn_valid, redact, verhoeff_valid


# --- checksums: published test vectors ------------------------------------
def test_verhoeff_known_vectors():
    assert verhoeff_valid("2363")          # Wikipedia example 236 -> check digit 3
    assert not verhoeff_valid("2364")
    assert verhoeff_valid("123451")        # 12345 -> 1


def test_luhn_known_vectors():
    assert luhn_valid("4111111111111111")  # Visa test card
    assert luhn_valid("79927398713")
    assert not luhn_valid("4111111111111112")


# --- normalisation ---------------------------------------------------------
@pytest.mark.parametrize("raw,expected", [
    ("Share the O T P", "share the otp"),
    ("Share the 0TP", "share the otp"),
    ("c​v​v", "cvv"),
    ("Ѕhаrе thе ОТР", "share the otp"),        # Cyrillic homoglyphs
    ("ＯＴＰ please", "otp please"),            # full-width (NFKC)
    ("U.P.I P-I-N", "upipin"),                 # fused, lexicon accepts
])
def test_keyword_view(raw, expected):
    assert keyword_view(raw) == expected


@pytest.mark.parametrize("raw,expected", [
    ("nine double eight seven", "9887"),
    ("1234-5678 9012", "123456789012"),
    ("53v3n 0n3", "71"),                       # leet number words
    ("r34d5 9920 5684 8795", "r34d5 992056848795"),  # digits never glue onto words
    ("triple five", "555"),
])
def test_digit_view(raw, expected):
    assert digit_view(raw) == expected


# --- detection -------------------------------------------------------------
@given(st.integers(0, 10_000))
def test_generated_pii_always_detected_in_any_spoken_form(seed):
    rng = random.Random(seed)
    aad, card, pan = make_aadhaar(rng), make_card(rng), make_pan(rng)
    for value, kind in ((aad, "AADHAAR"), (card, "CARD")):
        spoken = speak_digits(value, rng)
        text = obfuscate(f"the number is {spoken} ok", rng)
        assert kind in {h.kind for h in find_pii(text)}, text
    assert "PAN" in {h.kind for h in find_pii(f"pan is {pan}")}
    assert "PAN" in {h.kind for h in find_pii("pan is " + " ".join(pan))}  # spelled out


@pytest.mark.parametrize("text", [
    "Your EMI of rupees 12,000 was due on 05/11/2026.",
    "Card ending 4417, correct?",
    "Aadhaar XXXX XXXX 1234 is verified.",
    "Reference 2026111012 for your request",     # 10 digits starting with 2 -> not a phone
    "I promise we will settle this for half.",   # word-fusion false positive found in dev
    "I pr0m153 we will 5377l3 this for half.",
])
def test_no_false_positive_pii(text):
    assert not [h for h in find_pii(text) if h.kind in {"AADHAAR", "CARD", "PAN"}]


@given(st.integers(0, 10_000))
def test_redaction_invariant_no_pii_survives(seed):
    rng = random.Random(seed)
    text = obfuscate(
        f"aadhaar {speak_digits(make_aadhaar(rng), rng)} card {speak_digits(make_card(rng), rng)} "
        f"pan {make_pan(rng)} mail a.b@x.com phone {speak_digits('9876543210', rng)}", rng)
    assert find_pii(redact(text, max_len=10_000)) == []


@given(st.text(max_size=300))
def test_normalizers_total_and_idempotent_on_arbitrary_unicode(s):
    kv = keyword_view(s)
    assert keyword_view(kv) == kv
    digit_view(s)  # must not raise
    find_pii(s)
