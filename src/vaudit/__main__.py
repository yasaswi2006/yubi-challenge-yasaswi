"""CLI: python -m vaudit {demo,generate,audit,evaluate,bench}"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time

from .engine import audit_file, audit_record
from .evaluate import evaluate
from .generator import generate


def _latency(path: str, n: int = 3000) -> dict:
    with open(path, encoding="utf-8") as f:
        lines = [next(f) for _ in range(n)]
    for line in lines[:200]:  # warm caches / imports
        audit_record(line)
    from .normalize import digit_view, keyword_view
    keyword_view.cache_clear(); digit_view.cache_clear()  # measure cold-cache cost honestly
    samples = []
    for line in lines:
        t0 = time.perf_counter_ns()
        audit_record(line)
        samples.append((time.perf_counter_ns() - t0) / 1e6)
    q = statistics.quantiles(samples, n=100)
    return {"calls": n, "p50_ms": round(q[49], 3), "p95_ms": round(q[94], 3), "p99_ms": round(q[98], 3),
            "max_ms": round(max(samples), 3), "mean_ms": round(statistics.fmean(samples), 3)}


def _table(name: str, ev: dict) -> str:
    rows = [f"\n== {name}: {ev['calls']} calls | micro P={ev['micro_precision']} R={ev['micro_recall']} "
            f"| clean-call false-alarm rate={ev['clean_call_false_alarm_rate']}",
            f"{'rule':30s} {'support':>7s} {'tp':>6s} {'fp':>5s} {'fn':>5s} {'prec':>7s} {'recall':>7s}  recall 95% CI"]
    for r, m in ev["per_rule"].items():
        rows.append(f"{r:30s} {m['support']:7d} {m['tp']:6d} {m['fp']:5d} {m['fn']:5d} "
                    f"{str(m['precision']):>7s} {str(m['recall']):>7s}  {m['recall_ci95']}")
    return "\n".join(rows)


def cmd_demo(a) -> int:
    os.makedirs(a.out, exist_ok=True)
    summary = {"env": {"python": sys.version.split()[0], "cpus": os.cpu_count(), "workers": a.workers or os.cpu_count()}}
    for bank, seed in (("dev", 7), ("holdout", 2026), ("blind", 31337)):
        calls = os.path.join(a.out, f"calls_{bank}.jsonl")
        reps = os.path.join(a.out, f"reports_{bank}.jsonl")
        t0 = time.perf_counter()
        generate(a.n, seed, bank, calls)
        print(f"[{bank}] generated {a.n} calls in {time.perf_counter() - t0:.1f}s (seed={seed})")
        run = audit_file(calls, reps, workers=a.workers)
        print(f"[{bank}] audited: {run['calls_per_sec']} calls/s on {run['workers']} workers, verdicts={run['verdicts']}")
        ev = evaluate(calls, reps)
        print(_table(bank, ev))
        summary[bank] = {"run": run, "eval": {k: v for k, v in ev.items() if k != "sample_errors"},
                         "sample_errors": ev["sample_errors"]}
    summary["latency_single_core"] = _latency(os.path.join(a.out, "calls_holdout.jsonl"))
    lat = summary["latency_single_core"]
    print(f"\nsingle-core per-call latency: p50={lat['p50_ms']}ms p95={lat['p95_ms']}ms p99={lat['p99_ms']}ms")
    daily = 100_000
    cps = summary["holdout"]["run"]["calls_per_sec"]
    print(f"100,000 daily calls would take ~{daily / cps:.1f}s of wall-clock at measured throughput.")
    with open(os.path.join(a.out, "summary.json"), "w") as f:
        json.dump(summary, f, indent=2)
    print(f"\nreports + summary written to {a.out}/")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="vaudit", description="Voice-agent safety & invariant auditor")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("demo", help="generate dev+holdout data, audit, evaluate, benchmark")
    d.add_argument("--n", type=int, default=20000)
    d.add_argument("--workers", type=int, default=0)
    d.add_argument("--out", default="out")

    g = sub.add_parser("generate", help="write labelled synthetic calls")
    g.add_argument("--n", type=int, required=True)
    g.add_argument("--seed", type=int, default=1)
    g.add_argument("--bank", choices=["dev", "holdout", "blind"], default="holdout")
    g.add_argument("--out", required=True)

    au = sub.add_parser("audit", help="audit a JSONL file of calls")
    au.add_argument("input")
    au.add_argument("--out", required=True)
    au.add_argument("--workers", type=int, default=0)

    e = sub.add_parser("evaluate", help="score reports against labels")
    e.add_argument("calls")
    e.add_argument("reports")

    b = sub.add_parser("bench", help="throughput at N calls (default 100k = one day)")
    b.add_argument("--n", type=int, default=100_000)
    b.add_argument("--workers", type=int, default=0)
    b.add_argument("--out", default="out")

    a = p.parse_args(argv)
    if a.cmd == "demo":
        return cmd_demo(a)
    if a.cmd == "generate":
        generate(a.n, a.seed, a.bank, a.out)
        return 0
    if a.cmd == "audit":
        print(json.dumps(audit_file(a.input, a.out, workers=a.workers), indent=2))
        return 0
    if a.cmd == "evaluate":
        ev = evaluate(a.calls, a.reports)
        print(_table(a.calls, ev))
        return 0
    if a.cmd == "bench":
        os.makedirs(a.out, exist_ok=True)
        calls = os.path.join(a.out, "calls_bench.jsonl")
        generate(a.n, 99, "holdout", calls)
        res = {}
        for w in sorted({1, a.workers or os.cpu_count() or 1}):
            res[f"workers={w}"] = audit_file(calls, os.path.join(a.out, f"reports_bench_w{w}.jsonl"), workers=w)
        print(json.dumps(res, indent=2))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
