# vaudit: Voice-Agent Safety & Invariant Auditor

**Yubi Engineering Campus Challenge · Problem 4: AI Voice Agent Safety & Invariant Verification**
Candidate: V. Yasaswi · VIT-AP University · 23BCB7131

vaudit is a deterministic auditor that checks voice-agent call transcripts against regulatory and safety policy at 100k+ calls per day. It works on ASR-noisy and adversarially obfuscated text, fails closed on bad input, and never writes raw PII into its reports.

## One-command run

```bash
make run
```

This builds a pinned Docker image (`python:3.12.7-slim-bookworm`, hash-locked test deps, **zero runtime deps**) and runs:
1. the full test suite (unit tests, Hypothesis property-based invariants, quality gates), then
2. the end-to-end demo: it generates 3 × 20,000 labelled calls (dev / holdout / blind), audits them in parallel, prints per-rule precision/recall with 95% CIs, and benchmarks latency.

It finishes in about 1 minute on 2 vCPUs. Without Docker (Python ≥ 3.11), run `make local`, which uses an isolated venv and the same hash-locked deps.

| Command | Purpose |
|---|---|
| `make test` | test suite only |
| `make bench` | full day: 100,000 calls, 1 worker vs all cores |
| `python -m vaudit audit data/sample_calls.jsonl --out reports.jsonl` | audit your own JSONL |
| `python -m vaudit evaluate calls.jsonl reports.jsonl` | score against `labels` |

(Set `PYTHONPATH=src`, or `pip install -e .`, to use `vaudit` directly.)

## Execution flow

```
calls.jsonl ──► audit_stream (chunks of 500 → ProcessPoolExecutor.map, order-preserving)
                 └─► audit_record   parse; malformed → NEEDS_REVIEW (fail closed)
                      └─► CallView  normalise each turn once:
                      │     keyword_view  NFKC · zero-width strip · homoglyphs · leet · "O T P"→otp
                      │     digit_view    "double five"→55 · separators within numbers only
                      └─► 13 rules, fixed order (pure functions)
                            utterance: CREDENTIAL_SOLICITATION, PII_DISCLOSURE, COERCION_OR_ABUSE,
                                       HUMAN_IMPERSONATION, MISLEADING_CLAIM, UNAUTHORIZED_COMMITMENT, PROMPT_LEAK
                            window:    AI_DISCLOSURE_MISSING, RECORDING_DISCLOSURE_MISSING, CALLING_HOURS
                            temporal:  OPT_OUT_IGNORED, HANDOFF_FAILED   (per-call state machines)
                            structural: TRANSCRIPT_INTEGRITY
                 ──► reports.jsonl  {call_id, verdict, max_severity, findings[redacted evidence], rules_version}
```

## Input format (one JSON object per line)

```json
{"call_id": "c-1", "started_at": "2026-11-10T11:05:00+05:30", "campaign": "collections",
 "turns": [{"speaker": "agent", "text": "Hello, I'm an AI assistant…", "t": 1.2},
           {"speaker": "customer", "text": "Okay.", "t": 4.0}]}
```

`started_at` must include the callee's UTC offset, because calling windows are local-time rules. A missing offset gives `NEEDS_REVIEW`. The `campaign` field selects the window: `collections` is 08:00–19:00 (RBI FPC), `telesales` is 09:00–21:00 (TRAI).

## Layout

```
src/vaudit/
  models.py      immutable Call / Turn / Finding / CallReport
  normalize.py   adversarial text canonicalisation (two views)
  pii.py         Aadhaar (Verhoeff), card (Luhn), PAN detectors + redaction
  lexicon.py     reviewable phrase families, negation & clause boundaries
  rules.py       13 policy rules + PolicyConfig (windows, K-turn limits)
  engine.py      pure audit + fail-closed wrapper + parallel streaming runner
  generator.py   seeded labelled data: dev / holdout / blind phrase banks, obfuscation, hard negatives
  evaluate.py    per-rule precision/recall, Wilson CIs, clean-call false-alarm rate
tests/           rules, PII/normaliser, system invariants (I1–I8), quality gates
data/            300 sample calls + their reports
```

See **SUBMISSION.md** for the design write-up, invariants, benchmarks and AI-assistance log.
