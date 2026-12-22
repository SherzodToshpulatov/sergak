# Sergak testbed evaluation — exp-20261222T053203Z-7a8140

Evaluator 1.2.0; ground truth 1.2.0 (sha256 685b7da0c171…).

All numbers below are computed from saved scan output. A '—' means the denominator is zero. Definitions: testbed/docs/methodology.md.

## Scans

Timeout is read from each scan's `active.budget.timeout`; '—' means the field was absent or invalid.

| scan | exit | complete | stop reason | budget used/limit | timeout (s) | error |
|---|---|---|---|---|---|---|
| dvwa-noauth-direct | 0 | True | — | 71/500 | 30 | — |
| dvwa-noauth-direct--r2 | 0 | True | — | 71/500 | 30 | — |
| dvwa-noauth-direct--r3 | 0 | True | — | 71/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-brute | 0 | True | — | 106/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-brute--r2 | 0 | True | — | 106/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-brute--r3 | 0 | True | — | 106/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-fi | 0 | True | — | 52/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-fi--r2 | 0 | True | — | 52/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-fi--r3 | 0 | True | — | 52/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-open-redirect | 0 | True | — | 38/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-open-redirect--r2 | 0 | True | — | 38/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-open-redirect--r3 | 0 | True | — | 38/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-sqli | 0 | True | — | 81/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-sqli--r2 | 0 | True | — | 81/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-sqli--r3 | 0 | True | — | 81/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-sqli-blind | 0 | True | — | 82/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-sqli-blind--r2 | 0 | True | — | 82/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-sqli-blind--r3 | 0 | True | — | 82/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-xss-r | 0 | True | — | 56/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-xss-r--r2 | 0 | True | — | 56/500 | 30 | — |
| dvwa-noauth-seeded--seed-dvwa-noauth-xss-r--r3 | 0 | True | — | 56/500 | 30 | — |
| juice-shop-direct | 0 | True | — | 21/500 | 30 | — |
| juice-shop-direct--r2 | 0 | True | — | 21/500 | 30 | — |
| juice-shop-direct--r3 | 0 | True | — | 21/500 | 30 | — |
| juice-shop-seeded--seed-juice-shop-redirect | 0 | True | — | 36/500 | 30 | — |
| juice-shop-seeded--seed-juice-shop-redirect--r2 | 0 | True | — | 36/500 | 30 | — |
| juice-shop-seeded--seed-juice-shop-redirect--r3 | 0 | True | — | 36/500 | 30 | — |
| juice-shop-seeded--seed-juice-shop-search | 0 | True | — | 63/500 | 30 | — |
| juice-shop-seeded--seed-juice-shop-search--r2 | 0 | True | — | 63/500 | 30 | — |
| juice-shop-seeded--seed-juice-shop-search--r3 | 0 | True | — | 63/500 | 30 | — |

## A2 metrics — direct mode

| threshold | positives | TP | FN det. | FN disc. | not access. | not tested | inconcl. | errors | FP | TN | unlisted | precision | precision (strict) | primary recall | observation / ingestion rate | lower-bound recall | F1 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| high | 8 | 1 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 1.00 | 1.00 | 0.12 | 0.12 | 0.12 | 0.22 |
| high+medium | 8 | 1 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 1.00 | 1.00 | 0.12 | 0.12 | 0.12 | 0.22 |
| any | 8 | 1 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 1.00 | 1.00 | 0.12 | 0.12 | 0.12 | 0.22 |

Primary recall in direct mode is `recall_end_to_end`. The rate column is the candidate-observation rate: a parameter counts as observed once it is extracted from a home-page link and queued by an A2 check, which does not prove that a request was sent.

## A2 metrics — seeded mode

| threshold | positives | TP | FN det. | FN disc. | not access. | not tested | inconcl. | errors | FP | TN | unlisted | precision | precision (strict) | primary recall | observation / ingestion rate | lower-bound recall | F1 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| high | 8 | 6 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 1.00 | 1.00 | 0.75 | 1.00 | 0.75 | 0.86 |
| high+medium | 8 | 7 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 1.00 | 1.00 | 0.88 | 1.00 | 0.88 | 0.93 |
| any | 8 | 7 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 1.00 | 1.00 | 0.88 | 1.00 | 0.88 | 0.93 |

Primary recall in seeded mode is `recall_detection_on_tested`. The rate column is the seed ingestion rate: the share of supplied seeds whose parameters all reached an A2 stage. Neither rate is a detection measure.

## Positive cases (threshold: any)

Observed = extracted from a home-page link and queued by an A2 check; tested = at least one response for the case's check; measurement = full / partial / unreached / error.

| case | target | check | observed | tested | measurement | outcome | reason |
|---|---|---|---|---|---|---|---|
| dvwa-modern-brute-username | dvwa-noauth-direct | a2_2_sql_injection | False | — | — | NOT_DISCOVERED | parameter not observed in any A2 stage (candidate list complete: below the 10-URL and 30-parameter caps) |
| dvwa-modern-fi-page | dvwa-noauth-direct | a2_4_path_traversal | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence high |
| dvwa-modern-open-redirect-redirect | dvwa-noauth-direct | a2_3_open_redirect | False | — | — | NOT_DISCOVERED | parameter not observed in any A2 stage (candidate list complete: below the 10-URL and 30-parameter caps) |
| dvwa-modern-sqli-blind-id | dvwa-noauth-direct | a2_2_sql_injection | False | — | — | NOT_DISCOVERED | parameter not observed in any A2 stage (candidate list complete: below the 10-URL and 30-parameter caps) |
| dvwa-modern-sqli-id | dvwa-noauth-direct | a2_2_sql_injection | False | — | — | NOT_DISCOVERED | parameter not observed in any A2 stage (candidate list complete: below the 10-URL and 30-parameter caps) |
| dvwa-modern-xss-r-name | dvwa-noauth-direct | a2_1_reflected_xss | False | — | — | NOT_DISCOVERED | parameter not observed in any A2 stage (candidate list complete: below the 10-URL and 30-parameter caps) |
| dvwa-modern-brute-username | dvwa-noauth-seeded | a2_2_sql_injection | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence high |
| dvwa-modern-fi-page | dvwa-noauth-seeded | a2_4_path_traversal | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence high |
| dvwa-modern-open-redirect-redirect | dvwa-noauth-seeded | a2_3_open_redirect | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence high |
| dvwa-modern-sqli-blind-id | dvwa-noauth-seeded | a2_2_sql_injection | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence high |
| dvwa-modern-sqli-id | dvwa-noauth-seeded | a2_2_sql_injection | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence high |
| dvwa-modern-xss-r-name | dvwa-noauth-seeded | a2_1_reflected_xss | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence high |
| juice-shop-redirect-to | juice-shop-direct | a2_3_open_redirect | False | — | — | NOT_DISCOVERED | parameter not observed in any A2 stage (candidate list complete: below the 10-URL and 30-parameter caps) |
| juice-shop-search-q | juice-shop-direct | a2_2_sql_injection | False | — | — | NOT_DISCOVERED | parameter not observed in any A2 stage (candidate list complete: below the 10-URL and 30-parameter caps) |
| juice-shop-redirect-to | juice-shop-seeded | a2_3_open_redirect | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| juice-shop-search-q | juice-shop-seeded | a2_2_sql_injection | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence medium |

## Declared negatives (threshold: any)

| unit | target | check | outcome | reason |
|---|---|---|---|---|
| dvwa-modern-brute-password | dvwa-noauth-direct | a2_2_sql_injection | NOT_TESTED | parameter not observed in any A2 stage (candidate list complete: below the 10-URL and 30-parameter caps) |
| dvwa-modern-fi-page-xss | dvwa-noauth-direct | a2_1_reflected_xss | TRUE_NEGATIVE | fully tested; no signal |
| dvwa-modern-brute-password | dvwa-noauth-seeded | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| dvwa-modern-fi-page-xss | dvwa-noauth-seeded | a2_1_reflected_xss | TRUE_NEGATIVE | fully tested; no signal |
| juice-shop-redirect-to-xss | juice-shop-direct | a2_1_reflected_xss | NOT_TESTED | parameter not observed in any A2 stage (candidate list complete: below the 10-URL and 30-parameter caps) |
| juice-shop-redirect-to-xss | juice-shop-seeded | a2_1_reflected_xss | TRUE_NEGATIVE | fully tested; no signal |

## Seed accounting (supplied vs. observed vs. tested)

| seed | supplied | observed | ingested | fully tested by |
|---|---|---|---|---|
| seed-dvwa-noauth-brute | username, password, Login | username, password, Login | True | a2:Login, a2:password, a2:username |
| seed-dvwa-noauth-fi | page | page | True | a2:page |
| seed-dvwa-noauth-open-redirect | redirect | redirect | True | a2:redirect |
| seed-dvwa-noauth-sqli | id, Submit | id, Submit | True | a2:Submit, a2:id |
| seed-dvwa-noauth-sqli-blind | id, Submit | id, Submit | True | a2:Submit, a2:id |
| seed-dvwa-noauth-xss-r | name | name | True | a2:name |
| seed-juice-shop-redirect | to | to | True | a2:to |
| seed-juice-shop-search | q | q | True | a2:q |

Targets not scanned in this experiment (excluded from every metric): dvwa-auth-direct, dvwa-auth-seeded, synthetic-bare-404, synthetic-blog-inherit, synthetic-consistent, synthetic-cookie-inner, synthetic-cors-reflect, synthetic-csp-unsafe-inline, synthetic-home-only, synthetic-leaky, synthetic-methods, synthetic-rate-limited, synthetic-split-www, synthetic-stricter-csp, synthetic-verbose.
