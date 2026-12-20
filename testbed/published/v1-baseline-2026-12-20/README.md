# v1 baseline — DVWA A + Juice Shop detection run (2026-12-20)

First live A2 detection run of the scanner against the testbed application targets.
This is the **v1 baseline**: it measures the scanner as it is today, before any rule
fix suggested by the post-hoc analysis.

- **Scanner:** sergak-active 0.12.0 (active-rules-v5), core rules-v2.3.1.
- **Targets:** DVWA A — `ghcr.io/digininja/dvwa:502ac15`, `DISABLE_AUTHENTICATION=true`,
  `DEFAULT_SECURITY_LEVEL=low`; OWASP Juice Shop `v20.4.0` (reports `20.4.0-SNAPSHOT`).
  Image digests in `metadata.json`.
- **Command:** `python testbed/run_experiment.py --groups juice-shop,dvwa-noauth
  --repeat 3 --timeout 30 --budget 500 --evaluate`
- **Experiment ID:** exp-20261220T075830Z-221a35. 30 scans (10 × 3 repetitions), all
  `complete`, zero timeouts, outcomes identical across the three repetitions.

## Headline numbers (ground truth: 8 positive cases, 1 negative)

| Mode | Primary recall | TP | FN (discovery / detection) | TN | Precision | Precision (strict) |
|---|---|---|---|---|---|---|
| direct | 0.00 (end-to-end) | 0 / 8 | 8 (7 / 1) | 0 | — | 0.00 |
| seeded | **0.625** (detection-on-tested) | 5 / 8 | 3 (0 / 3) | 1 | **1.00** | **0.714** |

Precision is reported two ways (see `post-hoc.md` §1): `precision` excludes the two
unlisted A2.1 findings; `precision_strict` counts them as false positives (5 TP / 7).

### By confidence level (seeded)

`high`, `high+medium` and `any` give the **same** numbers: recall 0.625, precision 1.00,
precision_strict 0.714. Every true detection was reported at **high** confidence — but
so were both false positives, so confidence thresholding does not separate them here.

### Per-case (seeded, identical in all 3 repetitions)

| Case | Outcome | Note |
|---|---|---|
| SQLi `id` | DISCOVERED_AND_DETECTED (high) | error + boolean |
| blind SQLi `id` | DISCOVERED_AND_DETECTED (high) | boolean |
| reflected XSS `name` | DISCOVERED_AND_DETECTED (high) | html_text |
| open redirect `redirect` | DISCOVERED_AND_DETECTED (high) | 3xx to probe host |
| brute `username` (SQLi) | DISCOVERED_AND_DETECTED (high) | see timeout note |
| file inclusion `page` | DISCOVERED_BUT_NOT_DETECTED | FN-1 (A2.4 depth 4<5, no absolute path) |
| Juice search `q` (SQLi) | DISCOVERED_BUT_NOT_DETECTED | FN-2 (SQLite signature too narrow) |
| Juice `redirect?to` | DISCOVERED_BUT_NOT_DETECTED | FN-3 (by design, allow-list substring) |

## Files

| File | Content |
|---|---|
| `README.md` | This file |
| `post-hoc.md` | Per-FN cause and per-FP escape check (manual, after the run) |
| `timeout-comparison.md` | `--timeout 10` vs `--timeout 30` |
| `summary.md` | Evaluator summary |
| `evaluation.json` | Full evaluator output (schema sergak-testbed-evaluation/3) |
| `metadata.json` | Versions, image digests, config hashes, host resolution |
| `ground_truth.json`, `seeds.json` | Snapshot used for this run |
| `scans.tar.gz` | Raw `sergak active --json` output (30 scans) |

## Scope and limits

- One experiment, 8 positive cases + 1 negative — too small to generalise; report with
  confidence intervals, not as a headline accuracy.
- DVWA A is the controlled detection baseline (auth disabled). The authenticated DVWA B
  measures only reachability, not detection (the scanner does not log in).
- The two unlisted A2.1 findings are **false positives** (HTML-escaped reflection),
  confirmed by the inert-marker check in `post-hoc.md`; they are not yet in the ground
  truth.
- `--active-vuln` was set; all targets are local, intentionally vulnerable training apps
  on loopback. No external systems were involved.
