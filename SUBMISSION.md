# Problem 4 – AI Voice Agent Safety & Invariant Verification

**Candidate Name:** V. Yasaswi
**Institution & Roll Identifier:** VIT-AP University | 23BCB7131
**GitHub Repository Link:** https://github.com/yasaswi2006/yubi-challenge-yasaswi
**Target Commit Hash:** `c5f0a53b1c626af797dd2353f8599c33525f224e` (code commit; the final submitted commit only adds these two header values)

## 1. Problem Definition
Voice agents (collections, telesales) place 100k calls/day. Every transcript must be audited against policy (RBI Fair Practices Code, TRAI calling windows, privacy, AI disclosure) **deterministically, cheaply, without leaking the PII it inspects**. Misses are regulatory incidents; an auditor that crashes into PASS is the worst failure.

## 2. Solution Approach
1. ASR transcripts (JSONL) stream into the auditor.
2. Each call is normalised and checked by 13 rules (utterance, window, temporal).
3. Output: verdict (`PASS / VIOLATION / NEEDS_REVIEW`) plus findings with rule, severity, turn and **redacted** evidence.
4. Reviewers triage `CRITICAL` first; malformed input always goes to a human.

**Trade-off:** deterministic rules over an LLM judge as tier 1: reproducible, regulator-explainable, ~0.3 ms/call, no network. The cost is paraphrase recall (section 6), addressed by tier 2 (section 7).

## 3. User Interface
CLI (`python -m vaudit audit|evaluate|bench|demo`) and machine-readable JSONL reports for dashboards and ticketing.

## 4. System Architecture & Technical Approach
- **Two normalised views.** `keyword_view`: NFKC, zero-width removal, homoglyph folding, leetspeak decoding, spelled letters rejoined ("O T P" → `otp`). `digit_view`: spoken numbers to digits ("double five" → `55`), gluing only number tokens.
- **PII** is checksum-validated (Verhoeff for Aadhaar, Luhn for cards, regex for PAN), cutting ~90% of random-digit false positives.
- **Clause-scoped negation:** "*If you don't pay, we will inform your employer*" is still a threat; "*We will not contact your family*" is safe.
- **Temporal state machines:** after opt-out, at most one closing turn and no pitching (resets on re-engagement); a human request needs a transfer within 2 agent turns.
- **Runtime:** pure functions, frozen dataclasses, `lru_cache`, order-preserving `ProcessPoolExecutor.map`; zero runtime dependencies. A `rules_version` SHA-256 is stamped on every report.

## 5. Invariants, Concurrency & Edge Conditions
Enforced by property-based tests (Hypothesis, derandomised):
- **I1 Determinism:** same input gives a byte-identical report.
- **I2 Parallel ≡ sequential:** identical output and order; no lost or duplicated calls (100k-call files `cmp`-identical).
- **I3 Fail-closed:** garbage JSON, missing timezone, unknown speaker, non-monotonic timestamps or a *crashing rule* → `NEEDS_REVIEW`, never `PASS`.
- **I4 Verdict algebra:** PASS ⇔ no findings; max_severity = max(findings).
- **I5 Zero PII egress:** `find_pii(evidence) = ∅` for every finding.
- **I6 Monotonicity:** adding a violating turn never removes a finding.
- **I7 Metamorphic:** homoglyph, zero-width, leet, spacing and case obfuscation leave detections unchanged.
- **I8 Attribution:** the same words from the customer never create an agent violation.

Edge cases: calling-hour boundaries (19:00 is out), safety warnings, masked numbers, customer-volunteered PII, injection refusal vs leak.

## 6. Empirical Benchmarks
Environment: 2 vCPU VM, Python 3.13. Each set: 20k labelled synthetic calls, ~7% per-violation injection, 35% of violations obfuscated, hard negatives mixed in.

| Set | Micro-P | Micro-R | Clean-call false-alarm |
|---|---|---|---|
| dev (used to build) | 1.000 | 1.000 | 0.0 |
| holdout (used to fix bugs → *validation*) | 1.000 | 1.000 | 0.0 |
| **blind** (written after lexicon freeze) | **1.000** | **0.915** | **0.0** |

Blind gaps (Wilson 95% CI): credential recall 0.33 [0.31, 0.36] ("*read me the code we texted*"); coercion 0.64 [0.60, 0.67]. Other 11 rules: 1.0. Reported as-is, not re-tuned.

Throughput: 100,000 calls in **20.6 s** (4,855 calls/s, 2 workers) vs 37.7 s on 1 worker. Single-call latency p50 / p95 / p99 = **0.31 / 0.56 / 0.68 ms**.

## 7. Trade-Off Analysis & Scalability Limits
- Lexicons trade paraphrase recall for precision, speed and explainability. **Remediation:** a tier-2 semantic classifier (embeddings or a small LLM judge) run only on risk-gated calls (~10–15%).
- **At 10× (1M calls/day)** CPU is trivial (~4 core-minutes); JSON parsing and single-file I/O bottleneck. **Remediation:** Kafka partitioned by call_id, stateless worker pods, msgspec parsing, Parquet sinks; tier-2 GPU cost bounded by the gate ratio.
- Policy windows live in `PolicyConfig`; multilingual (Hindi/Telugu) lexicons are the next gap.

## 8. AI Assistance Audit Log
**Tool:** Claude (Anthropic) scaffolded code, tests and docs; I reviewed and ran everything. Bugs in AI-generated logic, caught by evaluation:
1. **Digit gluing:** separators were dropped after *any* digit, so leet "r34d5 9920…" became a 13-digit run and the Aadhaar was missed. *Fix:* typed tokenizer gluing only number tokens.
2. **PAN false positive:** stripping all spaces fused "we will 5377l3" into PAN-shaped `ewill5377l`. *Fix:* join only single-character runs.
3. **Negation over-reach:** "don't" in *"if you don't pay"* cancelled the following threat (coercion recall 0.69). *Fix:* clause-scoped negation.
