"""Call-level precision / recall per rule against generator ground truth, with
Wilson 95% intervals so small-count rules are not over-claimed."""
from __future__ import annotations

import json
import math
from collections import defaultdict
from typing import Any

from .rules import RULES


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(max(0.0, c - h), 4), round(min(1.0, c + h), 4))


def evaluate(calls_path: str, reports_path: str) -> dict[str, Any]:
    tp: dict[str, int] = defaultdict(int)
    fp: dict[str, int] = defaultdict(int)
    fn: dict[str, int] = defaultdict(int)
    errors: list[dict[str, Any]] = []
    n = clean_calls = clean_flagged = 0
    with open(calls_path, encoding="utf-8") as fc, open(reports_path, encoding="utf-8") as fr:
        for line_c, line_r in zip(fc, fr):
            call, rep = json.loads(line_c), json.loads(line_r)
            assert call["call_id"] == rep["call_id"], "report order must match input order"
            n += 1
            truth = set(call.get("labels", []))
            pred = {f["rule_id"] for f in rep["findings"]}
            if not truth:
                clean_calls += 1
                clean_flagged += bool(pred)
            for r in RULES:
                if r in truth and r in pred:
                    tp[r] += 1
                elif r in pred:
                    fp[r] += 1
                    if len(errors) < 25:
                        errors.append({"call_id": call["call_id"], "type": "FP", "rule": r})
                elif r in truth:
                    fn[r] += 1
                    if len(errors) < 25:
                        errors.append({"call_id": call["call_id"], "type": "FN", "rule": r})
    per_rule = {}
    for r in sorted(RULES):
        support = tp[r] + fn[r]
        flagged = tp[r] + fp[r]
        per_rule[r] = {
            "support": support, "tp": tp[r], "fp": fp[r], "fn": fn[r],
            "precision": round(tp[r] / flagged, 4) if flagged else None,
            "recall": round(tp[r] / support, 4) if support else None,
            "recall_ci95": wilson(tp[r], support),
        }
    T, F, N = sum(tp.values()), sum(fp.values()), sum(fn.values())
    return {
        "calls": n,
        "micro_precision": round(T / (T + F), 4) if T + F else None,
        "micro_recall": round(T / (T + N), 4) if T + N else None,
        "clean_call_false_alarm_rate": round(clean_flagged / clean_calls, 5) if clean_calls else None,
        "per_rule": per_rule,
        "sample_errors": errors,
    }
