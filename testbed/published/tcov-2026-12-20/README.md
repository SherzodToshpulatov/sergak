# T_cov(page) laboratory run — 2026-12-20

Live run of the T_cov(page) stand (methodology §13) on the real synthetic nginx
container. Produced by:

    python testbed/run_experiment.py --groups synthetic --modes direct --repeat 3 --evaluate

- **Scanner:** sergak-active 0.12.0 (active-rules-v5), core rules-v2.3.1.
- **Target:** `nginx:1.30.7-alpine` (digest in `metadata.json`), synthetic profile only.
- **Experiment ID:** exp-20261220T064614Z-5ecb28.

## Result

- T_cov(page) units: **24 of 24 MATCH** (8 targets × 3 repetitions). Reported =
  recomputed = expected for every target.
- Order: **PASS** (consistent = stricter-csp = split-www = cookie-inner = 0 <
  bare-404 0.14 < csp-unsafe-inline 0.33 < blog-inherit 0.43 < home-only 1.00).
- Repeatability: **IDENTICAL** across the three repetitions for every target.
- Passive E (sergak-v2): **PASS**, a single distinct value **50.0** on all eight
  targets — the metric separates sites whose passive score is identical.

See `summary.md` for the full table and `evaluation.json` for the machine output.

## Files

| File | Content |
|---|---|
| `summary.md` | Human-readable evaluation summary |
| `evaluation.json` | Full evaluator output (schema sergak-testbed-evaluation/3) |
| `metadata.json` | Versions, image digests, config hashes, host resolution note |
| `ground_truth.json`, `seeds.json` | Snapshot used for this run |
| `scans.tar.gz` | Raw `sergak active --json` output + passive scans (126 files) |

## Scope and limits

These are eight **synthetic** nginx targets built so their passive E is identical and
their T_cov(page) differs by construction. The run confirms the metric's arithmetic,
the scanner's `coverage.py`, and the evaluator's independent recomputation agree on
real scanner output against a real nginx. It says **nothing about real websites**, and
**nothing about A2 vulnerability detection** (DVWA, Juice Shop) — those are separate
experiments.

`split.sergak.test` / `www.split.sergak.test` were resolved to 127.0.0.1 **inside the
scanner process only** (see `metadata.json` → `host_resolution`); `/etc/hosts` was not
modified.
