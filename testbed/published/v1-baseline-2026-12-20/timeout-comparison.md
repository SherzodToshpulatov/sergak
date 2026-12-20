# `--timeout 10` vs `--timeout 30`

Two runs of the same plan (DVWA A + Juice Shop, seeded + direct), differing only in
`--timeout`. The baseline above uses `--timeout 30`.

| | `--timeout 10` (exp-...071417Z-dcc8c1, 1 rep) | `--timeout 30` (exp-...075830Z-221a35, 3 reps) |
|---|---|---|
| Scans not `complete` (exit 4) | 3 — `sqli`, `sqli-blind`, `brute` | 0 |
| brute `username` (seeded) | INCONCLUSIVE at `high`; detected only at `medium` | **DISCOVERED_AND_DETECTED at `high`** |
| seeded recall at `high` | 0.571 (4 TP, 1 inconclusive) | **0.625 (5 TP, 0 inconclusive)** |
| seeded recall at `any` | 0.625 | 0.625 |

**Why.** DVWA's `users` table has five rows, so the A2.2 time payload `' OR SLEEP(3)-- -`
can sleep per row (~15 s), exceeding a 10 s timeout. At `--timeout 10` the time-stage
request on the brute/SQLi parameters timed out, leaving the probe partially measured;
under the D5 rule that is `INCONCLUSIVE` at the `high` threshold (not a clean negative),
and the scan is not `complete`. At `--timeout 30` the sleep completes, the probe is fully
measured, and brute is detected at `high`.

The three other confirmed cases (SQLi `id`, blind SQLi `id`, reflected XSS, open
redirect) were already detected at `--timeout 10`; the two false negatives (file
inclusion, Juice search) and the by-design Juice redirect are unaffected by the timeout
(see `post-hoc.md`).

**Takeaway for the thesis.** `--timeout` must exceed the worst-case per-row sleep of the
time-based payloads, or time-based SQLi on multi-row tables is reported as inconclusive
rather than detected. The methodology's timing-sensitivity note (`methodology.md` §6)
recommends `--timeout 30` as a separate run for exactly this reason; this comparison is
the live evidence.
