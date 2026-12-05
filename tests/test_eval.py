"""End-to-end regression gates on fresh data (seeds differ from the demo's)."""
import os

import pytest

from vaudit.engine import audit_file
from vaudit.evaluate import evaluate
from vaudit.generator import generate


@pytest.mark.parametrize("bank,seed,min_p,min_r", [
    ("dev", 101, 0.99, 0.99),
    ("holdout", 202, 0.99, 0.99),
    ("blind", 303, 0.99, 0.85),   # frozen-lexicon blind set: recall gap is known and documented
])
def test_quality_gates(tmp_path, bank, seed, min_p, min_r):
    calls, reps = os.path.join(tmp_path, "c.jsonl"), os.path.join(tmp_path, "r.jsonl")
    generate(3000, seed, bank, calls)
    run = audit_file(calls, reps, workers=2)
    ev = evaluate(calls, reps)
    assert run["calls"] == 3000
    assert ev["micro_precision"] >= min_p
    assert ev["micro_recall"] >= min_r
    assert ev["clean_call_false_alarm_rate"] <= 0.005
