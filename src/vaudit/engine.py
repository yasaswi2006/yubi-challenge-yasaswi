"""Audit engine: pure per-call evaluation + order-preserving parallel batch runner."""
from __future__ import annotations

import json
import os
import time
from concurrent.futures import ProcessPoolExecutor
from typing import Any, Iterable, Iterator

from .models import Call, CallReport, Finding, Severity
from .rules import RULES, CallView, PolicyConfig, rules_version

_VERSION = rules_version()
_DEFAULT_CFG = PolicyConfig()


def _sort_key(f: Finding):
    return (f.turn_index, f.rule_id, f.message)


def audit_call(call: Call, cfg: PolicyConfig = _DEFAULT_CFG) -> CallReport:
    view = CallView.build(call)
    findings: list[Finding] = []
    for rule_id in sorted(RULES):  # fixed order -> deterministic output
        _, _, fn = RULES[rule_id]
        try:
            findings.extend(fn(view, cfg))
        except Exception as exc:  # a crashing rule must never yield a silent PASS
            findings.append(Finding("TRANSCRIPT_INTEGRITY", Severity.HIGH, -1,
                                    f"rule {rule_id} crashed: {type(exc).__name__}"))
    findings.sort(key=_sort_key)
    return _report(call.call_id, findings)


def _report(call_id: str, findings: list[Finding]) -> CallReport:
    if any(f.rule_id == "TRANSCRIPT_INTEGRITY" for f in findings):
        verdict = "NEEDS_REVIEW"
    elif findings:
        verdict = "VIOLATION"
    else:
        verdict = "PASS"
    max_sev = max((f.severity for f in findings), default=None)
    return CallReport(call_id, verdict, max_sev.name if max_sev else None, tuple(findings), _VERSION)


def audit_record(record: dict[str, Any] | str, cfg: PolicyConfig = _DEFAULT_CFG) -> CallReport:
    """Audit a raw record (dict or JSON line). Unparseable input fails closed."""
    d: Any = None
    try:
        d = json.loads(record) if isinstance(record, str) else record
        if not isinstance(d, dict):
            raise ValueError("record is not a JSON object")
        call = Call.from_dict(d)
    except (ValueError, json.JSONDecodeError) as exc:
        cid = d.get("call_id", "<unknown>") if isinstance(d, dict) else "<unparseable>"
        return _report(str(cid), [Finding("TRANSCRIPT_INTEGRITY", Severity.HIGH, -1, f"parse error: {str(exc)[:80]}")])
    return audit_call(call, cfg)


def _audit_chunk(lines: list[str]) -> list[dict[str, Any]]:
    return [audit_record(line).to_dict() for line in lines]


def _chunks(lines: Iterable[str], size: int) -> Iterator[list[str]]:
    buf: list[str] = []
    for line in lines:
        if line.strip():
            buf.append(line)
            if len(buf) == size:
                yield buf
                buf = []
    if buf:
        yield buf


def audit_stream(lines: Iterable[str], workers: int = 0, chunk: int = 500) -> Iterator[dict[str, Any]]:
    """Order-preserving streaming audit. workers=0 -> all CPUs, 1 -> in-process."""
    workers = workers or os.cpu_count() or 1
    if workers == 1:
        for c in _chunks(lines, chunk):
            yield from _audit_chunk(c)
        return
    with ProcessPoolExecutor(max_workers=workers) as ex:
        # map() preserves input order, so output line N always answers input line N
        for result in ex.map(_audit_chunk, _chunks(lines, chunk)):
            yield from result


def audit_file(in_path: str, out_path: str, workers: int = 0) -> dict[str, Any]:
    t0 = time.perf_counter()
    counts = {"PASS": 0, "VIOLATION": 0, "NEEDS_REVIEW": 0}
    by_rule: dict[str, int] = {}
    n = 0
    with open(in_path, encoding="utf-8") as fin, open(out_path, "w", encoding="utf-8") as fout:
        for rep in audit_stream(fin, workers=workers):
            n += 1
            counts[rep["verdict"]] += 1
            for rid in {f["rule_id"] for f in rep["findings"]}:
                by_rule[rid] = by_rule.get(rid, 0) + 1
            fout.write(json.dumps(rep, sort_keys=True) + "\n")
    dt = time.perf_counter() - t0
    return {"calls": n, "seconds": round(dt, 3), "calls_per_sec": round(n / dt, 1) if dt else None,
            "verdicts": counts, "calls_by_rule": dict(sorted(by_rule.items())), "rules_version": _VERSION,
            "workers": workers or os.cpu_count()}
