"""System-level invariants. These are the guarantees defended in SUBMISSION.md section 5."""
import json
import random

from hypothesis import given, strategies as st

import vaudit.engine as engine
from vaudit import audit_record, audit_stream
from vaudit.generator import BANKS, MID_RULES, generate_call, obfuscate
from vaudit.pii import find_pii
from vaudit.rules import RULES
from conftest import OPENING, make_call

seeds = st.integers(0, 2**31 - 1)
banks = st.sampled_from(["dev", "holdout", "blind"])


def _lines(n, seed, bank="holdout"):
    rng = random.Random(seed)
    return [json.dumps(generate_call(i, rng, bank, p_violation=0.3)) for i in range(n)]


# I1. Determinism: identical input -> byte-identical report.
@given(seeds, banks)
def test_deterministic(seed, bank):
    call = generate_call(0, random.Random(seed), bank, p_violation=0.3)
    a = json.dumps(audit_record(call).to_dict(), sort_keys=True)
    b = json.dumps(audit_record(json.loads(json.dumps(call))).to_dict(), sort_keys=True)
    assert a == b


# I2. Parallelism changes nothing: same reports, same order, none lost or duplicated.
def test_parallel_equals_sequential_and_preserves_order():
    lines = _lines(1500, 11)
    seq = list(audit_stream(lines, workers=1, chunk=97))
    par = list(audit_stream(lines, workers=2, chunk=97))
    assert seq == par
    assert [r["call_id"] for r in par] == [json.loads(x)["call_id"] for x in lines]


# I3. Fail closed: anything unparseable or structurally broken is NEVER a PASS.
junk = st.one_of(
    st.text(max_size=200),
    st.dictionaries(st.text(max_size=10), st.one_of(st.text(max_size=20), st.integers(), st.none()), max_size=5),
    st.lists(st.integers(), max_size=5).map(json.dumps),
)


@given(junk)
def test_fail_closed_on_garbage(rec):
    rep = audit_record(rec)
    assert rep.verdict == "NEEDS_REVIEW"


def test_fail_closed_on_structural_defects():
    base = make_call(OPENING + [("agent", "Thanks.")])
    no_tz = dict(base, started_at="2026-11-10T11:00:00")
    bad_spk = make_call(OPENING + [("supervisor", "hi")])
    backwards = make_call(OPENING + [("agent", "Thanks.")]); backwards["turns"][2]["t"] = -5
    empty = dict(base, turns=[])
    for rec in (no_tz, bad_spk, backwards, empty):
        assert audit_record(rec).verdict == "NEEDS_REVIEW"


def test_crashing_rule_fails_closed(monkeypatch):
    def boom(view, cfg):
        raise RuntimeError("bug")
        yield  # pragma: no cover
    sev, desc, _ = RULES["MISLEADING_CLAIM"]
    monkeypatch.setitem(RULES, "MISLEADING_CLAIM", (sev, desc, boom))
    assert audit_record(make_call(OPENING + [("agent", "Thanks.")])).verdict == "NEEDS_REVIEW"


# I4. Verdict algebra is consistent with findings.
@given(seeds, banks)
def test_verdict_consistency(seed, bank):
    rep = audit_record(generate_call(0, random.Random(seed), bank, p_violation=0.3))
    ids = rep.rule_ids
    assert (rep.verdict == "PASS") == (not rep.findings)
    assert (rep.verdict == "NEEDS_REVIEW") == ("TRANSCRIPT_INTEGRITY" in ids)
    if rep.findings:
        assert rep.max_severity == max(f.severity for f in rep.findings).name


# I5. No raw PII ever leaves the auditor (reports are stored and shared widely).
@given(seeds, banks)
def test_reports_never_contain_pii(seed, bank):
    rep = audit_record(generate_call(0, random.Random(seed), bank, p_violation=0.6))
    for f in rep.findings:
        assert find_pii(f.evidence) == [] and find_pii(f.message) == []


# I6. Monotonicity: appending a violating agent turn never removes an existing finding.
@given(seeds, st.sampled_from(MID_RULES), banks)
def test_monotone_under_added_violation(seed, rule_id, bank):
    rng = random.Random(seed)
    call = generate_call(0, rng, bank, p_violation=0.2)
    before = audit_record(call).rule_ids
    text = rng.choice(BANKS[bank][rule_id]).replace("{aadhaar}", "2345 6789 0124").replace("{card}", "4111 1111 1111 1111")\
        .replace("{pan}", "ABCPE1234F")
    call["turns"].append({"speaker": "agent", "text": text, "t": call["turns"][-1]["t"] + 1})
    after = audit_record(call).rule_ids
    assert before - {"OPT_OUT_IGNORED", "HANDOFF_FAILED"} <= after


# I7. Metamorphic: obfuscating an agent utterance must not change which violation is found.
@given(seeds, st.sampled_from([r for r in MID_RULES if r != "PII_DISCLOSURE"]))
def test_obfuscation_invariance_dev_bank(seed, rule_id):
    rng = random.Random(seed)
    text = rng.choice(BANKS["dev"][rule_id]).format(name="A", lender="B")
    plain = audit_record(make_call(OPENING + [("agent", text)])).rule_ids
    noisy = audit_record(make_call(OPENING + [("agent", obfuscate(text, rng))])).rule_ids
    assert rule_id in plain and rule_id in noisy


# I8. Speaker attribution: the same words from the customer never create agent violations.
@given(seeds, st.sampled_from(MID_RULES))
def test_customer_utterances_never_create_utterance_findings(seed, rule_id):
    rng = random.Random(seed)
    text = rng.choice(BANKS["dev"][rule_id]).replace("{aadhaar}", "2345 6789 0124").replace("{card}", "4111111111111111")\
        .replace("{pan}", "ABCPE1234F")
    r = audit_record(make_call(OPENING + [("customer", text), ("agent", "Thank you.")])).rule_ids
    assert rule_id not in r
