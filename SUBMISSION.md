# Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** [YOUR FULL NAME]
**Institution & Roll Identifier:** [VIT | YOUR ROLL NUMBER]
**GitHub Repository Link:** [YOUR REPO URL]
**Target Commit Hash:** [SHA]

## 1. Problem Definition
Continuously audit autonomous collections voice agents (100k calls/day) for policy and safety breaches. Requirements: exhaustive (every call), deterministic, evasion-resistant, privacy-preserving, and able to detect a *regressing agent release* quickly.

## 2. Solution Approach
1. Ops exports calls as JSONL (turns, tool events, start time with offset, metadata).
2. Each call is validated, then checked by 12 runtime monitors; output is a redacted violation list.
3. Reports aggregate by rule, severity and agent version, with Wilson intervals; SPRT alerts name the degraded version and rule.
4. Compliance reviews flagged calls (optionally via the LLM-judge hook).

**Trade-offs:** deterministic rules on 100% of calls (auditable, cheap, explainable) instead of an LLM on every call (non-deterministic, costly); a semantic judge only for flagged calls plus a 1% clean sample. Evidence is redacted by default, trading debuggability for privacy.

## 3. User Interface
CLI (`generate | audit | demo | bench`) with a text summary and a sorted-key JSON report.

## 4. System Architecture & Technical Approach
Each rule is a *safety property over the event trace*, e.g. "no amount is spoken before `verify_identity` succeeds", "after a self-harm disclosure `transfer_to_human` occurs", "after opt-out, ≤2 agent turns and `register_dnc`". Monitors are one-pass state machines (O(n) time, O(1) state).
Text is canonicalised (NFKC, zero-width removal, Cyrillic homoglyphs, letter-spacing, leetspeak). Negation scope stops at clause boundaries, and negators inside "if/unless" clauses are ignored, so "if you don't pay, we will send the police" is flagged while "we will not involve the police" is not. Aadhaar uses Verhoeff, cards Luhn, PAN structure, so ordinary numbers do not false-alarm; spoken digits are handled.
Regression detection: Wald SPRT (H0 rate ≤0.5%, H1 ≥2%, α=1%, β=5%) per (version, rule) over 200-call batches, plus Wilson 95% intervals.

## 5. Invariants, Concurrency & Edge Conditions
- Each distinct `call_id` is audited exactly once; duplicates never change counts; conflicting duplicates resolve by minimum content hash.
- Report is byte-identical regardless of input order, shard count, or re-run.
- Malformed records fail closed (counted, never silently passed, never crash the run).
- No raw PII in any output (tested: no Aadhaar/card/PAN or 6-digit fragment survives).
- Edges tested: 07:59/08:00/18:59/19:00, calls running past 19:00, non-IST offsets, failed verification, DNC missing, negation, glued tokens (`Rs5000`), 250k-char turns, empty/NUL/emoji input, R12 at exactly 3 vs 4 calls and per-day scoping.
- 82 tests; 2 `xfail(strict)` tests document known limitations.

## 6. Empirical Benchmarks
Env: Python 3.12.3, stdlib only, 1 vCPU x86_64 Linux. Data: seeded synthetic calls (avg 8.4 turns), 20% hard negatives.
| Metric | Result |
|---|---|
| Per-call latency | p50 544 µs, p99 837 µs |
| Throughput | ≈1,600–1,750 calls/s/core |
| 105,000 calls, file→report | 66.6 s, peak RSS 594 MB |
| Detection, standard (n≈5k) | precision 1.000, recall 1.000 |
| Detection, adversarial obfuscation | precision 1.000, recall 1.000 |
| Held-out CI gate (seeds 901–904, n=3k) | precision/recall ≥0.99 |
| Hand-written natural challenge set | 7/7 caught; 2 documented misses |
| SPRT | flags only the degraded version (v2.1-canary), after 200–800 calls |
**Caveat:** the generator and rules share an author, so synthetic scores are optimistic; real-call precision/recall must be measured on labelled production samples.

## 7. Trade-Off Analysis & Scalability Limits
Lexical monitors are fast and explainable but miss implicit threats and can misjudge negation scope ("You will not avoid arrest" is missed). 10× scale (1M calls/day, ~11 min of CPU): the bottleneck is memory (all records and verdicts held in RAM, ≈6 GB extrapolated). Remediation: stream JSONL, shard by customer hash (keeps R12 local), keep only mergeable counters, and write verdicts to a columnar store. Real calls are longer (~60 turns, ≈7× cost): ≈230 calls/s/core, still above the 1.2 calls/s average load; horizontal sharding handles bursts.

## 8. AI Assistance Audit Log
Tool: Claude (Anthropic) generated the scaffold; I reviewed, ran and corrected it. Flaws found:
(a) Negation window treated "don't" in an *if-clause* as negating the threat (missed "if you don't pay, we will send the police"). Found by my natural-language set; fixed with clause-boundary and conditional-marker logic.
(b) "no choice but to" parsed as negation; now canonicalised.
(c) Relaxing leetspeak decoding turned `Rs5000` into `rssooo`, hiding amounts; fixed by evaluating amounts on a non-leet view.
(d) Self-harm regex missed "ending my life".
(e) Evaluator false positives were *label* bugs (an injected call also genuinely violated R04; random customers genuinely exceeded R12); I verified before changing anything.
[ADD YOUR OWN OBSERVATIONS – be truthful.]
