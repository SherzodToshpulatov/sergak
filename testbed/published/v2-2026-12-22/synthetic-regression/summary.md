# Sergak testbed evaluation — exp-20261222T055020Z-c5e199

Evaluator 1.2.0; ground truth 1.2.0 (sha256 685b7da0c171…).

All numbers below are computed from saved scan output. A '—' means the denominator is zero. Definitions: testbed/docs/methodology.md.

## Scans

Timeout is read from each scan's `active.budget.timeout`; '—' means the field was absent or invalid.

| scan | exit | complete | stop reason | budget used/limit | timeout (s) | error |
|---|---|---|---|---|---|---|
| synthetic-bare-404 | 0 | True | — | 27/500 | 10 | — |
| synthetic-bare-404--r2 | 0 | True | — | 27/500 | 10 | — |
| synthetic-bare-404--r3 | 0 | True | — | 27/500 | 10 | — |
| synthetic-blog-inherit | 0 | True | — | 28/500 | 10 | — |
| synthetic-blog-inherit--r2 | 0 | True | — | 28/500 | 10 | — |
| synthetic-blog-inherit--r3 | 0 | True | — | 28/500 | 10 | — |
| synthetic-consistent | 0 | True | — | 180/500 | 10 | — |
| synthetic-consistent--r2 | 0 | True | — | 180/500 | 10 | — |
| synthetic-consistent--r3 | 0 | True | — | 180/500 | 10 | — |
| synthetic-cookie-inner | 0 | True | — | 27/500 | 10 | — |
| synthetic-cookie-inner--r2 | 0 | True | — | 27/500 | 10 | — |
| synthetic-cookie-inner--r3 | 0 | True | — | 27/500 | 10 | — |
| synthetic-cors-reflect | 0 | True | — | 21/500 | 10 | — |
| synthetic-cors-reflect--r2 | 0 | True | — | 21/500 | 10 | — |
| synthetic-cors-reflect--r3 | 0 | True | — | 21/500 | 10 | — |
| synthetic-csp-unsafe-inline | 0 | True | — | 27/500 | 10 | — |
| synthetic-csp-unsafe-inline--r2 | 0 | True | — | 27/500 | 10 | — |
| synthetic-csp-unsafe-inline--r3 | 0 | True | — | 27/500 | 10 | — |
| synthetic-home-only | 0 | True | — | 27/500 | 10 | — |
| synthetic-home-only--r2 | 0 | True | — | 27/500 | 10 | — |
| synthetic-home-only--r3 | 0 | True | — | 27/500 | 10 | — |
| synthetic-leaky | 0 | True | — | 23/500 | 10 | — |
| synthetic-leaky--r2 | 0 | True | — | 23/500 | 10 | — |
| synthetic-leaky--r3 | 0 | True | — | 23/500 | 10 | — |
| synthetic-methods | 0 | True | — | 21/500 | 10 | — |
| synthetic-methods--r2 | 0 | True | — | 21/500 | 10 | — |
| synthetic-methods--r3 | 0 | True | — | 21/500 | 10 | — |
| synthetic-rate-limited | 4 | False | throttled | 6/500 | 10 | — |
| synthetic-rate-limited--r2 | 4 | False | throttled | 6/500 | 10 | — |
| synthetic-rate-limited--r3 | 4 | False | throttled | 6/500 | 10 | — |
| synthetic-split-www | 0 | True | — | 28/500 | 10 | — |
| synthetic-split-www--r2 | 0 | True | — | 28/500 | 10 | — |
| synthetic-split-www--r3 | 0 | True | — | 28/500 | 10 | — |
| synthetic-stricter-csp | 0 | True | — | 27/500 | 10 | — |
| synthetic-stricter-csp--r2 | 0 | True | — | 27/500 | 10 | — |
| synthetic-stricter-csp--r3 | 0 | True | — | 27/500 | 10 | — |
| synthetic-verbose | 0 | True | — | 21/500 | 10 | — |
| synthetic-verbose--r2 | 0 | True | — | 21/500 | 10 | — |
| synthetic-verbose--r3 | 0 | True | — | 21/500 | 10 | — |

## A2 metrics — direct mode

| threshold | positives | TP | FN det. | FN disc. | not access. | not tested | inconcl. | errors | FP | TN | unlisted | precision | precision (strict) | primary recall | observation / ingestion rate | lower-bound recall | F1 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| high | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 18 | 0 | — | — | — | — | — | — |
| high+medium | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 18 | 0 | — | — | — | — | — | — |
| any | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 18 | 0 | — | — | — | — | — | — |

Primary recall in direct mode is `recall_end_to_end`. The rate column is the candidate-observation rate: a parameter counts as observed once it is extracted from a home-page link and queued by an A2 check, which does not prove that a request was sent.

## A2 metrics — seeded mode

| threshold | positives | TP | FN det. | FN disc. | not access. | not tested | inconcl. | errors | FP | TN | unlisted | precision | precision (strict) | primary recall | observation / ingestion rate | lower-bound recall | F1 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| high | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — | — | — | — | — | — |
| high+medium | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — | — | — | — | — | — |
| any | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — | — | — | — | — | — |

Primary recall in seeded mode is `recall_detection_on_tested`. The rate column is the seed ingestion rate: the share of supplied seeds whose parameters all reached an A2 stage. Neither rate is a detection measure.

## Positive cases (threshold: any)

Observed = extracted from a home-page link and queued by an A2 check; tested = at least one response for the case's check; measurement = full / partial / unreached / error.

| case | target | check | observed | tested | measurement | outcome | reason |
|---|---|---|---|---|---|---|---|

## Declared negatives (threshold: any)

| unit | target | check | outcome | reason |
|---|---|---|---|---|
| consistent-go-next | synthetic-consistent | a2_1_reflected_xss | TRUE_NEGATIVE | fully tested; no signal |
| consistent-go-next | synthetic-consistent | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| consistent-go-next | synthetic-consistent | a2_3_open_redirect | TRUE_NEGATIVE | fully tested; no signal |
| consistent-go-next | synthetic-consistent | a2_4_path_traversal | TRUE_NEGATIVE | fully tested; no signal |
| consistent-go-next | synthetic-consistent | a2_5_command_injection | TRUE_NEGATIVE | fully tested; no signal |
| consistent-item-id | synthetic-consistent | a2_1_reflected_xss | TRUE_NEGATIVE | fully tested; no signal |
| consistent-item-id | synthetic-consistent | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| consistent-item-id | synthetic-consistent | a2_3_open_redirect | NOT_TESTED | observed, but not selected by a2_3_open_redirect (candidate predicate) |
| consistent-item-id | synthetic-consistent | a2_4_path_traversal | NOT_TESTED | observed, but not selected by a2_4_path_traversal (candidate predicate) |
| consistent-item-id | synthetic-consistent | a2_5_command_injection | TRUE_NEGATIVE | fully tested; no signal |
| consistent-ping-host | synthetic-consistent | a2_1_reflected_xss | TRUE_NEGATIVE | fully tested; no signal |
| consistent-ping-host | synthetic-consistent | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| consistent-ping-host | synthetic-consistent | a2_3_open_redirect | NOT_TESTED | observed, but not selected by a2_3_open_redirect (candidate predicate) |
| consistent-ping-host | synthetic-consistent | a2_4_path_traversal | NOT_TESTED | observed, but not selected by a2_4_path_traversal (candidate predicate) |
| consistent-ping-host | synthetic-consistent | a2_5_command_injection | TRUE_NEGATIVE | fully tested; no signal |
| consistent-search-q | synthetic-consistent | a2_1_reflected_xss | TRUE_NEGATIVE | fully tested; no signal |
| consistent-search-q | synthetic-consistent | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| consistent-search-q | synthetic-consistent | a2_3_open_redirect | NOT_TESTED | observed, but not selected by a2_3_open_redirect (candidate predicate) |
| consistent-search-q | synthetic-consistent | a2_4_path_traversal | NOT_TESTED | observed, but not selected by a2_4_path_traversal (candidate predicate) |
| consistent-search-q | synthetic-consistent | a2_5_command_injection | TRUE_NEGATIVE | fully tested; no signal |
| consistent-view-file | synthetic-consistent | a2_1_reflected_xss | TRUE_NEGATIVE | fully tested; no signal |
| consistent-view-file | synthetic-consistent | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| consistent-view-file | synthetic-consistent | a2_3_open_redirect | NOT_TESTED | observed, but not selected by a2_3_open_redirect (candidate predicate) |
| consistent-view-file | synthetic-consistent | a2_4_path_traversal | TRUE_NEGATIVE | fully tested; no signal |
| consistent-view-file | synthetic-consistent | a2_5_command_injection | TRUE_NEGATIVE | fully tested; no signal |

## A0/A1 configuration expectations (synthetic targets)

| expectation | check | expected | status | outcome |
|---|---|---|---|---|
| bare-404-a0-2 | a0_2_inner_page_headers | clean | ok | TRUE_NEGATIVE |
| bare-404-a0-3 | a0_3_error_page_headers | defect | misconfigured | DISCOVERED_AND_DETECTED |
| blog-inherit-a0-2 | a0_2_inner_page_headers | defect | misconfigured | DISCOVERED_AND_DETECTED |
| blog-inherit-a0-3 | a0_3_error_page_headers | clean | ok | TRUE_NEGATIVE |
| consistent-a0-2 | a0_2_inner_page_headers | clean | ok | TRUE_NEGATIVE |
| consistent-a0-3 | a0_3_error_page_headers | clean | ok | TRUE_NEGATIVE |
| consistent-a1-1 | a1_1_http_methods | clean | not_applicable | TRUE_NEGATIVE |
| consistent-a1-2 | a1_2_cors | clean | ok | TRUE_NEGATIVE |
| consistent-a1-3 | a1_3_exposed_files | clean | ok | TRUE_NEGATIVE |
| consistent-a1-4 | a1_4_directory_listing | clean | not_applicable | TRUE_NEGATIVE |
| consistent-a1-5 | a1_5_verbose_errors | clean | ok | TRUE_NEGATIVE |
| cookie-inner-a0-2 | a0_2_inner_page_headers | clean | ok | TRUE_NEGATIVE |
| cookie-inner-a0-5 | a0_5_cookie_consistency | defect | misconfigured | DISCOVERED_AND_DETECTED |
| cors-reflect-a1-2 | a1_2_cors | defect | misconfigured | DISCOVERED_AND_DETECTED |
| csp-unsafe-inline-a0-2 | a0_2_inner_page_headers | defect | misconfigured | DISCOVERED_AND_DETECTED |
| home-only-a0-2 | a0_2_inner_page_headers | defect | misconfigured | DISCOVERED_AND_DETECTED |
| home-only-a0-3 | a0_3_error_page_headers | defect | misconfigured | DISCOVERED_AND_DETECTED |
| leaky-a1-3 | a1_3_exposed_files | defect | misconfigured | DISCOVERED_AND_DETECTED |
| leaky-a1-4 | a1_4_directory_listing | defect | misconfigured | DISCOVERED_AND_DETECTED |
| methods-a1-1 | a1_1_http_methods | defect | misconfigured | DISCOVERED_AND_DETECTED |
| split-www-a0-1 | a0_1_header_consistency | defect | misconfigured | DISCOVERED_AND_DETECTED |
| stricter-csp-a0-2 | a0_2_inner_page_headers | clean | ok | TRUE_NEGATIVE |
| verbose-a1-5 | a1_5_verbose_errors | defect | misconfigured | DISCOVERED_AND_DETECTED |

A0/A1 overall: TP 12, FN 0, FP 0, TN 11, incomplete 0, precision 1.00, recall 1.00.

## Scanner behaviour expectations

| expectation | expected | observed | outcome |
|---|---|---|---|
| rate-limited-halts | complete=False, stop_reason=throttled | complete=False, stop_reason=throttled | PASS |

## T_cov(page) (synthetic targets)

Reported = scanner output; recomputed = this evaluator from the per-page results (exact fractions, `tcov_model`); expected = ground truth.

| target | scenario | rep. | expected (exact) | reported | recomputed | E / E_act | outcome |
|---|---|---|---|---|---|---|---|
| synthetic-bare-404 | error-page | 1 | 0.14 (1/7) | 0.14 | 0.14 | 50.00 / 42.90 | MATCH |
| synthetic-bare-404 | error-page | 2 | 0.14 (1/7) | 0.14 | 0.14 | 50.00 / 42.90 | MATCH |
| synthetic-bare-404 | error-page | 3 | 0.14 (1/7) | 0.14 | 0.14 | 50.00 / 42.90 | MATCH |
| synthetic-blog-inherit | S1 | 1 | 0.43 (3/7) | 0.43 | 0.43 | 50.00 / 28.60 | MATCH |
| synthetic-blog-inherit | S1 | 2 | 0.43 (3/7) | 0.43 | 0.43 | 50.00 / 28.60 | MATCH |
| synthetic-blog-inherit | S1 | 3 | 0.43 (3/7) | 0.43 | 0.43 | 50.00 / 28.60 | MATCH |
| synthetic-consistent | control | 1 | 0.00 (0) | 0.00 | 0.00 | 50.00 / 50.00 | MATCH |
| synthetic-consistent | control | 2 | 0.00 (0) | 0.00 | 0.00 | 50.00 / 50.00 | MATCH |
| synthetic-consistent | control | 3 | 0.00 (0) | 0.00 | 0.00 | 50.00 / 50.00 | MATCH |
| synthetic-cookie-inner | S7 | 1 | 0.00 (0) | 0.00 | 0.00 | 50.00 / 50.00 | MATCH |
| synthetic-cookie-inner | S7 | 2 | 0.00 (0) | 0.00 | 0.00 | 50.00 / 50.00 | MATCH |
| synthetic-cookie-inner | S7 | 3 | 0.00 (0) | 0.00 | 0.00 | 50.00 / 50.00 | MATCH |
| synthetic-csp-unsafe-inline | S5 | 1 | 0.33 (30/91) | 0.33 | 0.33 | 50.00 / 33.50 | MATCH |
| synthetic-csp-unsafe-inline | S5 | 2 | 0.33 (30/91) | 0.33 | 0.33 | 50.00 / 33.50 | MATCH |
| synthetic-csp-unsafe-inline | S5 | 3 | 0.33 (30/91) | 0.33 | 0.33 | 50.00 / 33.50 | MATCH |
| synthetic-home-only | home-only | 1 | 1.00 (1) | 1.00 | 1.00 | 50.00 / 0.00 | MATCH |
| synthetic-home-only | home-only | 2 | 1.00 (1) | 1.00 | 1.00 | 50.00 / 0.00 | MATCH |
| synthetic-home-only | home-only | 3 | 1.00 (1) | 1.00 | 1.00 | 50.00 / 0.00 | MATCH |
| synthetic-split-www | blind-spot | 1 | 0.00 (0) | 0.00 | 0.00 | 50.00 / 50.00 | MATCH |
| synthetic-split-www | blind-spot | 2 | 0.00 (0) | 0.00 | 0.00 | 50.00 / 50.00 | MATCH |
| synthetic-split-www | blind-spot | 3 | 0.00 (0) | 0.00 | 0.00 | 50.00 / 50.00 | MATCH |
| synthetic-stricter-csp | S4 | 1 | 0.00 (0) | 0.00 | 0.00 | 50.00 / 50.00 | MATCH |
| synthetic-stricter-csp | S4 | 2 | 0.00 (0) | 0.00 | 0.00 | 50.00 / 50.00 | MATCH |
| synthetic-stricter-csp | S4 | 3 | 0.00 (0) | 0.00 | 0.00 | 50.00 / 50.00 | MATCH |

Expected order: PASS

Repeatability: synthetic-bare-404 IDENTICAL, synthetic-blog-inherit IDENTICAL, synthetic-consistent IDENTICAL, synthetic-cookie-inner IDENTICAL, synthetic-csp-unsafe-inline IDENTICAL, synthetic-home-only IDENTICAL, synthetic-split-www IDENTICAL, synthetic-stricter-csp IDENTICAL.

Passive E (sergak-v2) of the T_cov targets: PASS; distinct values [50.0].

Targets not scanned in this experiment (excluded from every metric): dvwa-auth-direct, dvwa-auth-seeded, dvwa-noauth-direct, dvwa-noauth-seeded, juice-shop-direct, juice-shop-seeded.
