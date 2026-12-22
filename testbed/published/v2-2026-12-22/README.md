# v2 — DVWA A + Juice Shop detection run (2026-12-22)

Pre-registered measurement of the A2 v2 rule changes (F3, D2, A2.1, A2.4, A2.2 SQLite)
against the same targets as the v1 baseline. Pre-registration:
[`testbed/docs/v2-preregistration.md`](../../docs/v2-preregistration.md), tag
`a2-v2-prereg-2026-12`. Comparison with the predictions:
[`results-vs-prereg.md`](results-vs-prereg.md).

- **Scanner:** tag `active-rules-v6` (commit `82d3f75`) — sergak-active 0.13.0
  (active-rules-v6), core rules-v2.4.
- **Targets:** DVWA A — `ghcr.io/digininja/dvwa:502ac15`, `DISABLE_AUTHENTICATION=true`,
  `DEFAULT_SECURITY_LEVEL=low`; OWASP Juice Shop `v20.4.0` (reports `20.4.0-SNAPSHOT`).
  Image digests in `metadata.json`, identical to v1.
- **Ground truth:** 1.2.0, sha256 `685b7da0c171708acf91d49bcd2d03104fe6ea02c38498039ef371810ee8a157`.
- **Command (prereg §9, as in v1):** `python testbed/run_experiment.py --groups
  juice-shop,dvwa-noauth --repeat 3 --timeout 30 --budget 500 --evaluate`
- **Experiment ID:** exp-20261222T053203Z-7a8140. 30 scans (10 × 3 repetitions), all
  `complete`, no errors, outcomes identical across the three repetitions. The official
  measurement was run once; no re-run was needed.

## Headline numbers (ground truth: 8 positive cases, 3 negative)

Primary metric (prereg §8): **seeded, high+medium**.

| Mode | Threshold | Recall | TP | FN | FP | TN | Precision | Precision (strict) |
|---|---|---|---|---|---|---|---|---|
| seeded | **high+medium** | **0.875** (detection-on-tested) | 7 / 8 | 1 | 0 | 3 | **1.00** | 1.00 |
| seeded | high | 0.750 | 6 / 8 | 2 | 0 | 3 | 1.00 | 1.00 |
| seeded | any | 0.875 | 7 / 8 | 1 | 0 | 3 | 1.00 | 1.00 |
| direct | all three | 0.125 (end-to-end) | 1 / 8 | 7 | 0 | 1 | 1.00 | 1.00 |

v1 under the same ground truth (prereg §3): seeded recall 0.625, precision 0.714. Every
case matched its pre-registered expected outcome; no unlisted findings. 95% Wilson
intervals (n = 8) are wide — see `results-vs-prereg.md` §f.

### Per-case (seeded, identical in all 3 repetitions)

| Case | Outcome | Note |
|---|---|---|
| SQLi `id` | DISCOVERED_AND_DETECTED (high) | error + time (AND condition, ~0.5 s margin) |
| blind SQLi `id` | DISCOVERED_AND_DETECTED (high) | boolean + time |
| reflected XSS `name` | DISCOVERED_AND_DETECTED (high) | raw `<` in a text node |
| open redirect `redirect` | DISCOVERED_AND_DETECTED (high) | unchanged from v1 |
| brute `username` (SQLi) | DISCOVERED_AND_DETECTED (high) | error + time (~0.5 s margin) |
| file inclusion `page` | DISCOVERED_AND_DETECTED (high) | v1 FN-1 fixed: depth-8 variant, `passwd` signature |
| Juice search `q` (SQLi) | detected at **medium** (FN at high) | v1 FN-2 fixed: SQLite error signature |
| Juice `redirect?to` | DISCOVERED_BUT_NOT_DETECTED | FN-3, by design (allow-list substring) |
| `brute?password`, `fi?page` (XSS), Juice `redirect?to` (XSS) | TRUE_NEGATIVE | v1 FP-1 and FP-2 are now escaped → no signal |

## Known state

At `82d3f75` the core test suite fails on Python 3.10 and 3.11 because
`ssl.OP_LEGACY_SERVER_CONNECT` exists only from Python 3.12 (CI job "sergak (yadro)"
3.10/3.11). This measurement ran on Python 3.14 and over plain HTTP on loopback; the
legacy-TLS path is not reached, so the result is unaffected. The fix is commit
`f55b324` on branch `fix/legacy-tls-py310`, not yet merged.

## Files

| File | Content |
|---|---|
| `README.md` | This file |
| `results-vs-prereg.md` | Result vs pre-registered prediction, journal evidence for uncertain cases, deviations, limits |
| `summary.md` | Evaluator summary |
| `evaluation.json` | Full evaluator output (schema sergak-testbed-evaluation/3) |
| `metadata.json` | Versions, image digests, config hashes, host resolution |
| `ground_truth.json`, `seeds.json` | Snapshot used for this run |
| `scans.tar.gz` | Raw `sergak active --json` output (30 scans) |
| `synthetic-regression/` | Secondary regression on the synthetic group (exp-20261222T055020Z-c5e199): `evaluation.json`, `summary.md`, `metadata.json`, `scans.tar.gz` (39 scans). Not part of the A2 metric |

## Scope and limits

- The v2 fixes were derived from the v1 FN/FP analysis on **this** testbed and measured
  on it, so the result is **optimistic**. A holdout target is not yet available.
- 8 positive cases + 3 negatives — too small to generalise; report with confidence
  intervals, not as a headline accuracy.
- Not fixed in v2 (v3 candidates): D12–D15 in `docs/active-scanner/discrepancies.md`.
- `--active-vuln` was set; all targets are local, intentionally vulnerable training apps
  on loopback. No external systems were involved.
