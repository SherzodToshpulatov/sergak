# Holdout — OWASP VulnerableApp detection run (2026-12-22)

Pre-registered holdout measurement of `active-rules-v6` on an application that was not used
to choose the scanner rules. Pre-registration:
[`testbed/docs/holdout-preregistration.md`](../../docs/holdout-preregistration.md), tag
`a2-holdout-prereg-2026-12` (commit `3187ade`). Comparison with the predictions:
[`results-vs-prereg.md`](results-vs-prereg.md).

- **Scanner:** tag `active-rules-v6` (commit `82d3f75`) — sergak-active 0.13.0
  (active-rules-v6), core rules-v2.4. Same code as the v2 run.
- **Target:** OWASP VulnerableApp built from source commit `e57ee31` —
  `sergak-testbed/vulnerableapp:e57ee31`, image id `sha256:bc4e2976…7f507`; application on an
  internal Docker network only, nginx seed proxy on `127.0.0.1:9100-9173`.
- **Ground truth:** `holdout-vulnerableapp-1.0.0`, sha256
  `b8f6bef55dcfe33b8e45521db7da5c056486cc7a5a0efb06f4f8e475a3869f36` — 46 positives, 27
  declared negatives, 20 exclusions; five positives form the pre-registered sensitivity list.
- **Command (prereg §9):** `PYTHONPATH=$PWD/sergak-active .venv/bin/python
  testbed/run_experiment.py --ground-truth testbed/holdout/vulnerableapp/ground_truth.json
  --groups vulnerableapp --repeat 3 --timeout 30 --budget 500 --rate 2 --sergak
  "$PWD/.venv/bin/sergak" --evaluate`
- **Experiment ID:** exp-20261222T114256Z-2bc99a (11:42–13:34 UTC). 222 scans (74 × 3
  repetitions). 219 are `complete`. The three repetitions of the `redirect-l11` seed stopped
  with `blocked` (see below). No scan errors. Outcomes were identical across the three
  repetitions for all 73 cases. The official measurement was run once; no re-run. Not
  re-running the three `complete = False` scans is recorded as a **protocol deviation**
  (prereg §8 does not settle a target-caused stop; `results-vs-prereg.md` §g.1).

## Headline numbers

Primary metric (prereg §4): **seeded, high+medium**. Recall denominator = all 46 positives
(untested counts as not found).

| Mode | Threshold | Recall | TP / positives | v2 recall (same code; not pooled) | FP | Negatives tested | Precision | Precision (strict) | Macro recall |
|---|---|---|---|---|---|---|---|---|---|
| seeded | **high+medium** | **0.239** | 11 / 46 | 0.875 (7 / 8) | 0 | 26 / 27 | **1.00** (11/11) | **0.69** (11/16) | 0.329 |
| seeded | high | 0.130 | 6 / 46 | 0.750 (6 / 8) | 0 | 26 / 27 | 1.00 (6/6) | 1.00 (6/6) | 0.129 |
| seeded | any | 0.239 | 11 / 46 | 0.875 (7 / 8) | 0 | 26 / 27 | 1.00 (11/11) | 0.69 (11/16) | 0.329 |
| seeded, sensitivity (41) | high+medium | 0.268 | 11 / 41 | — | — | — | — | — | — |
| direct | all three | 0.000 | 0 / 46 | 0.125 (1 / 8) | 0 | 0 / 27 | — | — | 0.000 |

Holdout recall is `recall_lower_bound` (all 46 positives); v2 recall is the v2 primary
`recall_detection_on_tested` (direct: `recall_end_to_end`). In seeded mode every holdout
positive was tested, so the two definitions coincide for the holdout column.

The primary numbers equal the pre-registered **expected** scenario (11/46, precision 1.00;
`precision_strict` 0.69 — unlisted findings were predicted to be 0). 26 of 27 declared
negatives were tested.
72 of 73 cases matched their prediction at all three thresholds. The exception is the negative
`redirect-l11`: it was predicted TN and ended NOT_TESTED. The application answers 403 to
non-key values, and the scanner's five-consecutive-403 rule stopped the scan as `blocked`.
There are five unlisted A2.2 signals on the command-injection endpoints (L1–L5). They come
from the `postgres` error signature matching a POSIX shell quote error. They were triaged by
hand as a wrong class and count only in `precision_strict`.

The levels are **not independent** (one controller shares code, endpoint shape and response
type across its levels). The 95% Wilson intervals in `results-vs-prereg.md` are therefore too
narrow and are descriptive only.

### Per class (seeded, high+medium)

| Class | Positives | TP | Recall | Main FN cause |
|---|---|---|---|---|
| A2.1 reflected XSS | 10 | 0 | 0.00 | `Accept: */*` gets `text/plain` (D16); two levels answer JSON |
| A2.2 SQL injection | 10 | 2 | 0.20 | H2: no H2 error signature or time payload; numeric contexts |
| A2.3 open redirect | 9 | 4 | 0.44 | prefix validators; Location bound to the request authority |
| A2.4 path traversal | 12 | 0 | 0.00 | only classpath resources are read; no passwd/win.ini signature |
| A2.5 command injection | 5 | 5 | 1.00 | — (medium only, time margin ≈ 0.5 s) |

### Comparison with v2

v2 (DVWA A + Juice Shop, same code): seeded high+medium recall 7/8 = 0.875
(`recall_detection_on_tested`), precision 7/7, precision (strict) 7/7. Holdout: recall 11/46 = 0.239, precision 11/11, precision (strict) 11/16 = 0.69. The two recalls are **not pooled**. The v2 fixes
were derived from and measured on the v2 testbed, and the holdout's case mix (every UNSECURE
level, H2, content negotiation, classpath-only traversal) differs. The drop was predicted in the
pre-registration (§7.4).

## Known state

- v3 candidates recorded from this run: D17 (non-2xx root → complete, exit 0), D18 (`postgres`
  signature matches a shell quote error), D19 (5×403 block rule stops the scan on a protected
  endpoint), in `docs/active-scanner/discrepancies.md`. Code unchanged.
- Direct mode: the origin root `/` returns 404. The scanner reports `complete = True` and exits
  0 after two requests, with every A2 check `not_applicable`. This is v3 candidate **D17**
  (`docs/active-scanner/discrepancies.md`). The evaluator labels the cases `NOT_TESTED`
  ("A2 checks were not enabled"); the pre-registration said `NOT_DISCOVERED`. Both count as not
  found.
- At `82d3f75` the core suite fails on Python 3.10/3.11 (`ssl.OP_LEGACY_SERVER_CONNECT`). This
  run used Python 3.14 over plain HTTP on loopback, so it is unaffected. The fix is on branch
  `fix/legacy-tls-py310`, not merged.

## Files

| File | Content |
|---|---|
| `README.md` | This file |
| `results-vs-prereg.md` | (a) primary metric, (b) secondary metrics, (c) all 73 cases with 3 repetitions, (d) FN causes, (e) FP/unlisted triage, (f) v2 side by side, (g) deviations, limits, AD-7 check |
| `summary.md` | Evaluator summary |
| `evaluation.json` | Full evaluator output |
| `metadata.json` | Versions, images, config hashes, scan configuration |
| `ground_truth.json`, `seeds.json` | Snapshot used for this run (ground truth identical to `testbed/holdout/vulnerableapp/ground_truth.json`) |
| `scans.tar.gz` | Raw `sergak active --json` output and stderr (222 scans), no response bodies (AD-7) |

## Scope and limits

- White-box predictions: written from the scanner code and the application source. A matching
  prediction shows that the prediction method works on this application, not that the scanner
  is generally accurate.
- One application (Java/Spring, H2); A2.2 results depend strongly on the database.
- `--active-vuln` was set. The target is a local, intentionally vulnerable training application
  on an internal Docker network, reachable only through `127.0.0.1`. No external systems were
  involved.
