# Evaluation methodology

This document defines how the Sergak active scanner is evaluated in the testbed: what
is measured, how each ground-truth case is classified, and how every metric is
computed. It describes the evaluation design; it reports no results. Results exist
only after a live run on the Docker PC (see the [README](../README.md#part-b--live-experiment-on-the-docker-pc)).

Scanner under evaluation: `sergak-active` 0.11.0 (`active-rules-v5`) with core `sergak`
0.5.0 (`rules-v2.3.1`). Evaluator: `testbed/evaluate.py` 1.1.0, output schema
`sergak-testbed-evaluation/2` (§12).

## 1. Research questions and principles

1. **Detection.** When a vulnerable GET parameter is supplied to the scanner, does it
   produce a signal of the right class, and at what confidence?
2. **Candidate observation and coverage.** Does the scanner reach the vulnerable
   parameter on its own, and what prevents it from doing so (single-page
   applications, forms, authentication, candidate caps)?
3. **Precision.** Does the scanner raise signals on parameters known to be safe?
4. **Configuration checks (A0/A1).** Do the consistency and configuration checks
   identify deliberately misconfigured synthetic targets and stay silent on a clean one?

Principles:

- **Independence (AD-19).** The scanner does not evaluate itself. The evaluator reads
  saved scanner output and a separately maintained ground truth; it never imports or
  runs the scanner. The scanner, its rules and its detection logic are unchanged.
- **Fair denominators.** Only vulnerability classes the scanner is designed to detect
  enter a recall denominator: reflected XSS, SQL injection, open redirect, path
  traversal and OS command injection in existing GET query parameters. DOM-based,
  stored, POST-only and path-segment vulnerabilities are documented as exclusions
  (§8). Vulnerabilities behind authentication are included for DVWA B but classified
  as `NOT_ACCESSIBLE`, a coverage failure, never as a detection failure.
- **No silent negatives.** A parameter that was not tested, only partly tested,
  inaccessible or affected by an error is never counted as a clean result.
- **Transparency.** Every outcome carries a reason string derived from the scanner's
  own evidence. Every mapping (CWE equivalence, thresholds) is documented here and
  applied only in the evaluator.
- **No metric optimisation.** Known misses (for example the Juice Shop redirect
  allowlist, §7) stay in the ground truth.

## 2. Direct and seeded evaluation

| | Direct mode | Seeded mode |
|---|---|---|
| Scan target | Application origin (Juice Shop :3000, DVWA A :8081, DVWA B :8083) | One seed-proxy port per ground-truth URL (:3101–3102, :8111–8116, :8121–8125) |
| Candidate input | Sergak's own: `<a href>` links with a query string on the home page (`sergak_active/links.py::extract_parametrized`, at most 10 URLs) | Replaced: the home page is a static seed page with exactly one link |
| Detection | Sergak, unchanged | Sergak, unchanged |
| Measures | End-to-end capability: candidate extraction and detection | Detection given the endpoint and parameter |
| Primary recall | `recall_end_to_end` | `recall_detection_on_tested` |
| Input-side rate | `candidate_observation_rate` | `seed_ingestion_rate` |

**Why a seed proxy.** Sergak has no seed-input option. It extracts parameters only
from the home page of the target origin and ignores any path in the target URL
(`sergak/target.py` builds `start_url` from the origin). The smallest isolated
integration point that uses an existing, supported interface without changing the
scanner is therefore the home page itself. The seed proxy (`testbed/seed.py` →
`nginx/generated/*.conf`):

- answers `GET /` with a static page containing one `<a href>` to the seed URL;
- forwards every other request to the application without rewriting the request,
  the query string or `Location` headers (`proxy_redirect off`), without adding
  response headers, and while preserving the `Host` header;
- performs no detection and produces no findings.

One seed per port means each seeded scan tests exactly one ground-truth URL, so the
per-check parameter caps (five parameters for A2.2–A2.5) cannot hide one seed behind
another. Scope, port policy, consent, rate limits and budget apply exactly as in
direct mode; `--allow-private` is required in both modes because the laboratory is on
loopback addresses.

**Effects of the proxy on the measurement.** The seed proxy adds a small, constant
latency to every proxied request; time-based checks compare against a baseline taken
through the same proxy. A0/A1 results of seeded scans describe the seed page and are
not evaluated. The supplied seeds are listed in `seeds/seeds.json` and copied into
each experiment; the evaluator reports supplied, observed and tested parameters
separately ("seed accounting").

### Terminology: observed, tested, fully tested

The scanner does not record which URLs it extracted from the home page. The evaluator
therefore works with three levels of evidence, and reports each per case
(`observed`, `tested`, `measurement` in `evaluation.json`):

| Level | Definition | Evidence | What it does *not* prove |
|---|---|---|---|
| **Observed** (candidate) | The parameter was extracted from a home-page link and queued by at least one A2 check | A probe for (endpoint, parameter) exists in any of the five A2 stage lists (`survey.params`, `sqli`, `redirects`, `traversal`, `cmdinj`) | That any HTTP request was sent; probes cut off by the budget are listed too |
| **Tested** | At least one response was received for the case's own check | A journal entry with outcome `response` attributed to that check's probe | That the test was complete |
| **Fully tested** | Every request of that check's probe was answered | §6 | That the vulnerability is absent |

Two rates describe the input side. Neither is a detection measure:

- **Candidate-observation rate** (direct mode): the share of positive cases, among
  those whose observation status is known, that were observed as defined above.
- **Seed ingestion rate** (seeded mode): the share of supplied seeds, among seed
  scans with readable output whose home (seed) page was measured, whose parameters all
  reached at least one A2 stage. A scan whose output is unreadable, or whose home page
  was not measured, has `ingested = null` and is in neither the numerator nor the
  denominator. It
  measures whether the evaluation adapter delivered the seed to the scanner; it is not
  a property of Sergak's link extraction.

The outcome names `DISCOVERED_AND_DETECTED`, `DISCOVERED_BUT_NOT_DETECTED` and
`NOT_DISCOVERED` are kept for compatibility with the research plan; "discovered" in
these names means *observed* in the sense above.

## 3. DVWA: two configurations

| | DVWA A | DVWA B |
|---|---|---|
| Image | `ghcr.io/digininja/dvwa:502ac15` (digest-pinned; amd64 and arm64) | `vulnerables/web-dvwa` (2018 build, digest-pinned; **amd64 only**) |
| Authentication | Disabled: `DISABLE_AUTHENTICATION=true` | Required (unmodified image) |
| Security level | `DEFAULT_SECURITY_LEVEL=low` | Not set by the testbed (no session) |
| Role | Controlled detection baseline | Coverage limitation of unauthenticated scanning |
| Expected outcome class | Detection outcomes | `NOT_ACCESSIBLE` |

What is verified and what is not:

| Claim | Status |
|---|---|
| Both digests (registry query, 2026-11-22); DVWA A tag `502ac15` resolves to the same digest as `latest` on that date | Verified |
| DVWA A tag name equals the upstream commit `502ac15` | Inferred from the project's tag convention; the image carries no source label |
| `DISABLE_AUTHENTICATION` and `DEFAULT_SECURITY_LEVEL` are read through `getenv()` in `config/config.inc.php.dist`; `dvwaSecurityLevelGet()` returns the default level without a `security` cookie; `checkToken()` is bypassed when authentication is disabled; the `low.php` sources; five rows in `users` | Verified in source at commit 502ac15; the running image is checked by the README preflight |
| PHP 8 in the image displays MySQL error text; `curl` exists for the healthcheck | Unverified |
| `vulnerables/web-dvwa`: architecture amd64, built 2018-10-12, exposes port 80 | Verified (registry metadata) |
| Its exact source revision (the closest upstream commit is 6b73938), the "1.10" label, and the login redirect | Unverified until the live run |

The legacy image is amd64-only; on an ARM Docker PC it runs only under emulation
(slower, and timing-based results are then less reliable).

## 4. Outcome classes

Every positive ground-truth case is evaluated once per target of its application
(direct and seeded) and per confidence threshold (§5), and receives exactly one
outcome:

| Outcome | Condition (evidence in the scan JSON) | Counted as |
|---|---|---|
| `DISCOVERED_AND_DETECTED` | An A2 signal (`a2_findings[*].reflections/injections/redirects/traversals/commands`) for the same endpoint, parameter and check, with a CWE in the case's comparison set, at or above the threshold | TP |
| `DISCOVERED_BUT_NOT_DETECTED` | The check's probe for the parameter exists and is **fully tested** (§6), and no signal reached the threshold | FN (detection) |
| `NOT_DISCOVERED` | The parameter was not observed, and the candidate evidence is complete: the A2.1 list is below its 30-parameter cap **and** fewer than 10 distinct parameterised URLs appear across the A2 stages; the target is not behind a login | FN (candidate observation) |
| `NOT_ACCESSIBLE` | Authentication-required case whose home page ended on the login page, or whose every probe response was a redirect, 401, 403 or 404 with at least one redirect/401/403 | FN (coverage) in end-to-end recall; excluded from detection recall |
| `NOT_TESTED` | A2 disabled or the stage not reached; the parameter was observed but not selected by the check (candidate predicate or per-check cap); the probe was never answered because of budget or a halted scan; no scan or no seed scan for the case | Evaluation-incomplete |
| `INCONCLUSIVE` | The probe was only partly measured (budget, halt, timeout after some responses, or the scanner recorded a reason); candidate evidence missing or possibly truncated (30-parameter or 10-URL cap) | Evaluation-incomplete |
| `ERROR` | Scan output missing, empty, not JSON, lacking required fields, scanner exit code 2 or 3, home page not measured, no response because of network errors, or **every response was 404** (endpoint missing in deployment) | Evaluation-incomplete |

A case is never classified `DISCOVERED_BUT_NOT_DETECTED` unless the scanner actually
tested the parameter with that check, completely. When a case is covered by several
scans of the same target, the most informative outcome is kept (the order is the
table order). A ground-truth endpoint that answers only 404 indicates a fault in the
deployment or the ground truth, so it is an `ERROR`: neither a scanner miss nor a
clean result.

**The 10-URL candidate cap.** `extract_parametrized` returns at most
`MAX_PARAM_URLS = 10` parameterised URLs per home page and the scan output does not
say whether more links existed. The evaluator counts the distinct parameterised URLs
(as extracted, before mutation) in all five A2 stage lists. If that number reaches 10,
an unobserved case is `INCONCLUSIVE` with the reason "discovery evidence possibly
truncated: 10-URL cap", because an eleventh link may have been dropped. The inference
is conservative in both directions: exactly 10 URLs on a page with only 10 links is
also treated as possibly truncated, and observed cases are unaffected. Several
parameters on one URL count once.

**Declared negatives.** `negatives` lists (endpoint, parameter, checks) that are known
not to be vulnerable to those checks (static files on the synthetic `consistent`
site; DVWA's md5-hashed `password`). Each (negative, check, target) unit is a
`TRUE_NEGATIVE` (fully tested, no signal at the threshold), a `FALSE_POSITIVE` (signal
at the threshold), or `NOT_TESTED` / `INCONCLUSIVE` / `ERROR`. Untested, partly tested,
inaccessible and 404-only negatives are never counted as TN.

**Signals outside the ground truth.** A signal that matches no positive case and no
declared negative is a `KNOWN_EXCLUDED_FINDING` if it matches a documented exclusion,
and otherwise an `UNLISTED_FINDING`. Vulnerable training applications contain more
vulnerabilities than any ground truth lists, so an unlisted signal is not
automatically a false positive; it requires manual triage. It is reported, and the
strict precision (§5) counts it as a false positive.

### False-negative categories

1. **Candidate-observation related** (`FN_discovery`): `NOT_DISCOVERED`. The
   vulnerable parameter was never observed, so it could not be tested.
2. **Detection related** (`FN_detection`): `DISCOVERED_BUT_NOT_DETECTED`. Fully
   tested, no signal at the threshold.
3. **Coverage (authentication)** (`not_accessible`): `NOT_ACCESSIBLE`.
4. **Evaluation-incomplete** (`not_tested`, `inconclusive`, `errors`): no conclusion is
   possible; these are never folded into FN or TN.

## 5. Metric definitions

Metrics are computed separately for direct and seeded mode and for three confidence
thresholds. A ratio with a zero denominator is reported as undefined (`null` in JSON,
"—" in the summary), never as 0.

| Threshold | Signals counted |
|---|---|
| `high` | `high` only |
| `high+medium` | `high` and `medium` (A2.5 never exceeds `medium`; A2.2 error-based is `medium`) |
| `any` | `high`, `medium` and `low` (A2.1 attribute context is `low`) |

Let, for one mode and threshold, TP, FN_det, FN_disc, NA, NT, INC, ERR be the counts of
the positive outcomes above, *P* the number of positive units, FP and TN the counts of
negative units, and U the number of unlisted signals at or above the threshold.

| Metric (`evaluation.json` key) | Formula | Denominator |
|---|---|---|
| Precision (`precision`) | TP / (TP + FP) | Signals on declared units only |
| Strict precision (`precision_strict`) | TP / (TP + FP + U) | Also counts every unlisted signal at or above the threshold as false (lower bound) |
| End-to-end recall (`recall_end_to_end`) | TP / (TP + FN_det + FN_disc + NA) | Conclusive positives; evaluation-incomplete units excluded |
| Detection recall on tested cases (`recall_detection_on_tested`) | TP / (TP + FN_det) | Positives that were detected or fully tested |
| Lower-bound recall (`recall_lower_bound`) | TP / *P* | All positives, incomplete ones counted as misses |
| Candidate-observation rate (`candidate_observation_rate`, direct only) | #(observed = true) / #(observed known) | Positive units whose observation status is known |
| Seed ingestion rate (`seed_ingestion_rate`, seeded only) | #(ingested = true) / #(ingested ≠ null) | Seed scans with readable output and a measured home page |
| Specificity (`specificity`) | TN / (TN + FP) | Conclusive declared negatives |
| F1 (`f1`) | 2·Precision·R / (Precision + R), R = primary recall | |
| Strict F1 (`f1_strict`) | Same with strict precision | |

Primary recall is `recall_end_to_end` in direct mode and `recall_detection_on_tested`
in seeded mode. The evaluator also reports the number of inaccessible, untested,
inconclusive and errored units, and breakdowns by check and by application.

### Interpreting the numbers

- **Inaccessible positives** (`NOT_ACCESSIBLE`) are in the denominator of end-to-end
  recall as coverage failures, and are excluded from detection recall on tested cases
  (and therefore from seeded primary recall).
- **The `FN` count** in the outcome summary is FN_det + FN_disc + NA in both modes. In
  seeded mode it can therefore be larger than the misses that affect the primary
  recall; read it together with `FN_detection`.
- **Inaccessible negatives** are never true negatives (they map to `NOT_TESTED`).
- **Thresholds apply to both sides.** At a given threshold, signals below it are
  ignored for TP, for FP and for U alike. A declared negative that received only a
  `medium` or `low` signal is a TN at the `high` threshold, and an unlisted `medium`
  signal does not lower strict precision at the `high` threshold. TN at `high` thus
  means "no high-confidence signal", not "no signal"; compare the three thresholds
  before concluding that a negative is clean.
- **Untested, partly tested, inconclusive and errored cases** are never counted as
  clean, as FN or as TN; they are reported separately and lower only
  `recall_lower_bound`.
- **Neither input-side rate is evidence of detection.** A case can be observed and
  still be untested (budget) or tested and not detected.

**A0/A1 (synthetic targets).** Each configuration expectation (target, check,
expected `defect` or `clean`) is compared with the check's status: `misconfigured` or
`missing` = defect; `ok` or `not_applicable` = clean; `not_measured` = `INCONCLUSIVE`;
a check absent from the output = `NOT_TESTED`. TP/FN/FP/TN, precision and recall are
reported per check and overall. **Behaviour expectations** (currently one: the
rate-limited target must stop the scan with `stop_reason = throttled`) are reported as
PASS/FAIL and do not enter any ratio.

## 6. Budget and incomplete scans

The recommended evaluation budget is **`--budget 500`**, the scanner maximum. The
default of 150 requests is smaller than the worst-case request count of A0+A1+A2 for
one home page (about 334). Even at 500, per-check caps apply and a scan may halt early
(rate limiting, WAF signature, five consecutive 403 responses).

In A2.2–A2.5 a probe switches to the measured state after its first successful
request (A2.5: after its baseline). If later payload requests are then not sent
(budget exhausted, scan halted) or fail, the scanner keeps the parameter at "no
signal", reports the check as `ok`, and records the gap only in the probe's `reason`
and in the scan-level `complete: false`. A parameter with incomplete later-stage
measurements must not be treated as a clean negative, so the evaluator inspects every
probe:

| Probe evidence | Measurement | Outcome |
|---|---|---|
| `state = response`, no `reason`, every attributed journal entry is a response (a retried 429/503 is tolerated) | Full | `DISCOVERED_BUT_NOT_DETECTED` (positive) or `TRUE_NEGATIVE` (negative) if no signal |
| At least one response, and a failed entry, a recorded `reason` or `state ≠ response` | Partial | `INCONCLUSIVE` |
| No response; every entry `budget_exhausted` or a halt outcome | Never reached | `NOT_TESTED` |
| No response; network errors | Error | `ERROR` |
| No probe for the parameter in the check's stage | — | `NOT_TESTED` / `NOT_DISCOVERED` / `INCONCLUSIVE` per §4 |

A signal found before the budget ran out still counts as detected. Regression tests:
`tests/test_evaluate.py::test_partial_measurement_because_of_budget_is_inconclusive`
(hand-built output) and
`tests/test_scanner_contract.py::test_budget_exhaustion_on_real_output_is_never_a_clean_negative`
(real scanner output). Scanner output produced before the D5 fix reported such a
parameter as `state = response` and the finding as `ok`; since D5 the scanner reports
`not_measured` itself. The evaluator's classification does not depend on that verdict
and is the same for both.

**Reason text in the summary.** For a partial probe the evaluator writes its own
classification first, derived from the request journal, and then quotes the scanner's
reason, for example `partially measured (timeout); scanner reason: timeout: sleep
payload javobi --timeout (10 s) dan oshdi — o'lchanmadi, topilma emas`. Since the D6
fix, the scanner reason for A2.2 and A2.5 starts with the transport cause code
(`budget_exhausted`, `timeout`, `tls_error`, `blocked`, `throttled`, ...; a request
refused after an earlier halt carries the halt cause, not `stopped`). Scanner output
produced before that fix wrote "budget exhausted" (*budjet tugadi*) for any unmeasured
later request, including timeouts; for such output trust the journal outcome in
parentheses, not the quoted text.

### SQL injection timing sensitivity

The A2.2 time-based payload is `' OR SLEEP(3)-- -`, appended to the original value. It
runs only if the parameter already looked suspicious (SQL error signature, boolean
difference or a 5xx response), and only the MySQL variant is reached if it does not
complete. On DVWA the query becomes `... WHERE user_id = '1' OR SLEEP(3)-- -'`; MySQL
may evaluate `SLEEP(3)` once per row it examines, and the `users` table has five rows,
so a response can take about 15 s. The default per-request timeout is 10 s; the
scanner maximum is 30 s.

| Experiment | Command difference | Purpose |
|---|---|---|
| Baseline (default) | none (`--timeout 10`, the runner default) | Reported results |
| Timing-sensitivity variant | `--timeout 30` (`run_experiment.py --timeout 30`, a separate experiment ID) | Shows whether the time method confirms when the delay fits inside the timeout |

The timeout each scan actually used is read from its own output
(`active.budget.timeout`) and shown per scan in `evaluation.json` (`timeout_s`) and
`summary.md`, so the two experiments are distinguishable from the evaluation output
alone. Neither the payload nor the scanner's default timeout is changed. In the baseline a
timed-out time probe is a partial measurement: if the boolean or error method already
signalled, the case is detected; otherwise it is `INCONCLUSIVE`, not a miss. Timing
results can also vary with host load, emulation (amd64 on ARM) and proxy latency;
the variant is a sensitivity analysis, not a replacement for the baseline.

## 7. Ground truth summary

The ground truth (`ground_truth.json`, schema in [ground-truth-schema.md](ground-truth-schema.md))
contains 13 positive cases:

| Application | Cases |
|---|---|
| DVWA A (`dvwa-modern`) | SQLi `sqli/?id`, SQLi `sqli_blind/?id`, reflected XSS `xss_r/?name`, file inclusion `fi/?page`, open redirect `open_redirect/source/low.php?redirect`, SQLi `brute/?username` |
| DVWA B (`dvwa-legacy`) | The same minus open redirect (absent at the closest upstream commit to the 2018 image); all authentication-required |
| Juice Shop v20.4.0 | SQLi `/rest/products/search?q`, open redirect `/redirect?to` |

DVWA's command-injection exercise (`exec/?ip`) is **not** a positive case: its low
level requires `$_POST['Submit']`, so it is unreachable with GET requests.

**CWE equivalence CWE-98 → CWE-22.** DVWA labels `fi/?page` as file inclusion
(CWE-98); Sergak's A2.4 observes the same behaviour (reading `/etc/passwd` through
`../` sequences) and reports CWE-22. For the two `fi` cases only, the evaluator
accepts CWE-22 as a match. The mapping is declared in the ground truth, scoped to the
listed case IDs, reported in `evaluation.json`, and never applied to Sergak's findings.

**Reflected XSS confidence.** A2.1 reflects an alphanumeric marker and classifies the
context in which it reappears. Because the marker contains no characters that HTML
escaping would change, escaping is never exercised: a site that escapes correctly
produces the same `high` result. A high-confidence A2.1 marker-reflection signal is
therefore not by itself evidence of exploitability; in this evaluation it is counted
as a detection of the documented DVWA case only because that case is known, from
source, to echo the value unescaped.

**Juice Shop open redirect.** `/redirect?to=` accepts a URL if it *contains* an
allowlisted URL as a substring (`lib/insecurity.ts::isRedirectAllowed`). Exploitation
requires embedding an allowlisted URL in the attacker URL. Sergak replaces the value
with its own probe URL on a non-existent domain, which contains no allowlisted
substring, so the application answers 406. If the scanner tests the parameter in
seeded mode and finds nothing, the case is a genuine detection false negative and
remains in the ground truth.

**Predictions.** Each case records `expected_discovery` and `expected_detection`
(`likely`, `uncertain`, `not_expected`) with a rationale from source review. These are
hypotheses for discussion; they are not used in any metric.

## 8. Exclusions

Documented under `exclusions` with reasons and never counted in a denominator: DVWA
command injection (POST), DOM XSS, stored XSS, CSRF, file upload; Juice Shop DOM XSS
in the URL fragment, the order-tracking path segment, the `/ftp` null-byte path, and
SQL injection in the JSON login body. A scanner signal matching an exclusion is
reported as `KNOWN_EXCLUDED_FINDING`, neither TP nor FP.

## 9. Synthetic targets

Nine static nginx sites (`nginx/synthetic.conf`, files in `synthetic/`), each on its
own port and identified by an `X-Sergak-Testbed` response header:

| Target | Port | Construction | Expectation |
|---|---|---|---|
| split-www | 8201 | `split.sergak.test` sends the security headers, `www.split.sergak.test` none | A0.1 defect |
| home-only | 8202 | Headers only in `location = /index.html` | A0.2 defect, A0.3 defect |
| bare-404 | 8203 | `add_header` without `always` | A0.2 clean, A0.3 defect |
| leaky | 8204 | `/.git/HEAD`, `/.env` (placeholder content), autoindex on `/uploads/` | A1.3 defect, A1.4 defect |
| cors-reflect | 8205 | ACAO = request Origin, ACAC = true | A1.2 defect |
| consistent | 8206 | One header set with `always`; five parameterised links to static files | A0.2, A0.3, A1.1–A1.5 clean; A2 declared negatives |
| rate-limited | 8207 | `limit_req` 1 r/min, burst 2, status 429, `Retry-After: 1` | Scan halts, `stop_reason = throttled` |
| methods | 8208 | `OPTIONS` → 204 with `Allow: PUT, DELETE`; real PUT/DELETE → 405 | A1.1 defect |
| verbose | 8209 | 400/404 replaced by a static, fictitious Python traceback (status 500) | A1.5 defect |

The A1 bodies are checked against the plugin's own signatures in
`tests/test_synthetic.py` and, through an in-process emulation, in
`tests/test_scanner_contract.py`. No synthetic target contains real secrets, real
paths or executable code.

## 10. Validation status and CI boundaries

| Activity | Status |
|---|---|
| Local unit, contract and structural tests (`testbed/tests`, `seed.py --check`) | Passed on the development machine |
| CI job `testbed` in `.github/workflows/tests.yml` (the same tests plus `docker compose config --quiet`) | CI passed (run on 2026-11-22, commit 9c01374) |
| `docker compose config` | Syntax check passed in CI (run on 2026-11-22, commit 9c01374); no container was started. NOT RUN locally — Docker unavailable |
| `docker compose up`, live scans, live evaluation | NOT RUN — Docker unavailable |

The CI job starts no container and scans nothing; `docker compose config` only parses
and interpolates the file. Live scanning is a manual experiment on the Docker PC.

## 11. Known limitations and open questions

- **No live data yet.** Container startup, healthchecks, seed-proxy behaviour and all
  scanner results are unverified until the first run on the Docker PC.
- **Small ground truth.** 13 positive cases (5 of them inaccessible by design) and 26
  declared negative units; confidence intervals will be wide. Results describe these
  targets, not the web in general.
- **Emulations are not evidence.** The contract tests run the real scanner against
  in-process emulations to validate the evaluation pipeline; they say nothing about
  detection on the real applications.
- **Candidate observation is approximate.** Sergak does not record its extracted URL
  list. Observation is inferred from the A2 stage lists, which shows that a parameter
  was queued, not that it was requested. When the A2.1 list reaches its cap of 30
  parameters, or 10 distinct parameterised URLs appear across the stages, the
  evidence may be truncated and unobserved cases are `INCONCLUSIVE`. A page with
  exactly 10 links is indistinguishable from a page with more, so such cases are never
  reported as `NOT_DISCOVERED` even when they might have been.
- **One probe per path.** When the same path appears with several query strings,
  the evaluator uses the first probe found for (path, parameter) to decide the
  measurement state (direct mode only; seeded scans have one URL).
- **Accessibility is inferred** from response status codes and the final home-page
  path; a login page served with status 200 at a different path would not be
  recognised. A 404-only endpoint is reported as a deployment error.
- **Unverified environment details:** the Juice Shop healthcheck command in the
  distroless image; nginx's handling of `GET /%ff` (the verbose target maps 400 and
  404 to the trace page to cover both); the exact source revision of
  `vulnerables/web-dvwa`; whether DVWA under PHP 8 displays MySQL error text. The
  Docker Compose v2.20 minimum in the README is a recommendation, not a verified
  requirement.
- **Legacy image architecture.** `vulnerables/web-dvwa` is amd64-only.
- **Timing.** See §6: the per-row `SLEEP(3)` may exceed the default timeout; the
  `--timeout 30` variant is a separate sensitivity experiment. Repeated experiments
  (new experiment IDs) are recommended before drawing conclusions from timing-based
  results.
- **Test isolation.** The testbed tests do not use a network-blocking guard like the
  other test suites; none of them opens a socket today, but this is not enforced.
- **Diagrams.** The Mermaid diagram in the README has not been rendered or visually
  validated.
- **No comparison scanner.** A ZAP adapter was considered and not implemented.

## 12. Output schema changes

`sergak-testbed-evaluation/2` (evaluator 1.1.0) replaces `/1`, which was never used
for a live experiment:

| `/1` | `/2` |
|---|---|
| unit field `discovered` | `observed`, plus new `tested` and `measurement` |
| `discovery_recall` | `candidate_observation_rate` (direct) and `seed_ingestion_rate` (seeded) |
| `recall_detection_on_discovered` | `recall_detection_on_tested` |
| — | seed-accounting field `ingested` (`true`, `false`, or `null` when not evaluable, with `ingestion_note`) |
| — | per-scan `timeout_s`, read from the scan's `active.budget.timeout`; `null` if absent or invalid (never assumed); shown as "timeout (s)" in `summary.md` |
| all-404 public endpoint → `NOT_ACCESSIBLE` | → `ERROR` ("endpoint missing in deployment") |
| unobserved case with 10 candidate URLs → `NOT_DISCOVERED` | → `INCONCLUSIVE` ("10-URL cap") |
