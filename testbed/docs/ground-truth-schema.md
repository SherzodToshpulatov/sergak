# Ground-truth schema

File: `testbed/ground_truth.json`, schema identifier `sergak-testbed-ground-truth/1`.
Parsed and validated by `testbed/evaluate.py::parse_ground_truth`; any violation
stops evaluation with an error. JSON is used instead of YAML so that the evaluator
needs only the Python standard library.

## Top level

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | Must be `sergak-testbed-ground-truth/1` |
| `testbed_version` | string | Version of the testbed definition, copied into every experiment |
| `verified_on` | string | Date on which images and sources were checked |
| `cwe_equivalences` | list | Case-scoped CWE mappings applied by the evaluator only |
| `applications` | list | Deployed applications (one per container image and configuration) |
| `targets` | list | What is scanned: one entry per (application, mode) |
| `seeds` | list | Seeded-mode URLs, one port each |
| `cases` | list | Positive cases (known vulnerabilities in covered classes) |
| `negatives` | list | Declared non-vulnerable (endpoint, parameter, checks) |
| `configuration_expectations` | list | Expected A0/A1 results on synthetic targets |
| `scan_expectations` | list | Expected scanner behaviour (completion, stop reason) |
| `tcov_model` | object | Restated sergak-v2 model used to recompute T_cov(page) (required when `coverage_expectations` is not empty) |
| `coverage_expectations` | list | Expected c_k, E, E_act and T_cov(page) per synthetic target |
| `tcov_order` | list of lists | Expected order of the coverage targets: groups of tied targets, ascending |
| `exclusions` | list | Known vulnerabilities outside the scanner's scope, with reasons |

## Entities

**Application** — `id`, `name`, `image` (pinned by digest), `source_basis` (where the
vulnerability claims were verified), `configuration`, `login_path` (string or null;
used to recognise a login redirect).

**Target** — `id`, `application`, `mode` (`direct` | `seeded`), `group` (compose
profile), `scope` (value of `--scope`), `active_vuln` (whether `--active-vuln` is
passed), `compose_service`; `origin` for direct targets; `seed_upstream` (the
application address the seed proxy forwards to) for seeded targets.

**Seed** — `id`, `target` (a seeded target), `port` (unique), `url` (absolute path
with query, exactly as linked from the seed page), `cases` (case IDs carried by the
URL). The scanned origin is `http://127.0.0.1:<port>`.

**Case** (positive) —

| Field | Meaning |
|---|---|
| `id` | Stable identifier, `<application>-<page>-<parameter>` |
| `application` | Application ID |
| `method` | HTTP method (`GET` for every case in this version) |
| `endpoint` | URL path; normalised (§Normalisation) |
| `parameter` | Query parameter name (case-sensitive) |
| `category` | Vulnerability category (`sql_injection`, `reflected_xss`, `file_inclusion`, `open_redirect`, …) |
| `cwe` | CWE of the ground truth (`CWE-<n>`) |
| `check` | The Sergak check expected to detect it (`a2_1_reflected_xss` … `a2_5_command_injection`) |
| `accessibility` | `public` or `authentication_required` |
| `expected_discovery` | `{direct, seeded, rationale}` — prediction: `expected`, `not_expected`, `not_accessible` |
| `expected_detection` | `{prediction, rationale}` — `likely`, `uncertain`, `not_expected` |
| `notes` | Sources, caveats, known limitations |

Predictions are documentation for discussion; the evaluator does not use them.

**Negative** — `id`, `application`, `method`, `endpoint`, `parameter`, `checks`
(subset of the A2 checks for which the parameter is known not to be vulnerable),
`rationale`. A negative must not coincide with a case for the same check.

**Configuration expectation** — `id`, `target`, `check` (A0/A1 check ID), `expected`
(`defect` | `clean`), `rationale`. At most one per (target, check).

**Scan expectation** — `id`, `target`, `complete` (bool), optional `stop_reason`,
`rationale`.

**Exclusion** — `application`, `method`, `endpoint`, `parameter` (or null), `cwe`,
`reason`.

**T_cov model** (`tcov_model`) — `profile` (`sergak-v2`), `page_controls` (the
controls compared per page), `layers` (`{layer: {control: weight}}`), `layer_weights`,
`excluded_statuses` (statuses that are not comparable and drop out of E),
`expected_home_controls` (`{control: [status, q]}` the home page must show for every
page control), `fixed_controls` (`[status, q]` of every other weighted control on these
targets; together with `page_controls` they partition the weighted controls),
`rounding` (documentation), `tolerance` (`E`, `c`, `t_cov_page`), `rationale`.

**Coverage expectation** — `id`, `target` (a direct target; one expectation per
target), `scenario`, `title`, `variants` (`{inner_pages, error_page}`), `expected_c`
(`{control: "p/q"}` as exact fraction strings; controls not listed are `"1"`),
`expected_E`, `expected_E_act`, `expected_t_cov_page` (rounded as the scanner reports
them), `expected_t_cov_exact` (fraction string), `rationale`. Evaluation:
[methodology §13](methodology.md#13-t_covpage-stand).

**CWE equivalence** — `id`, `from`, `to`, `cases` (the only cases it applies to),
`rationale`. The validator rejects a case whose CWE could never match its check
without an equivalence, and an equivalence listing a case with a different CWE.

## Normalisation

| Item | Rule |
|---|---|
| Endpoint | Path only; empty → `/`; percent-encoded unreserved characters decoded, other escapes upper-cased; repeated `/` collapsed; dot segments removed; trailing `/` preserved and significant; case preserved |
| Method | Trimmed, upper-case |
| Parameter | Unicode NFC; case-sensitive (PHP and Express treat names case-sensitively) |
| CWE | `CWE-<n>`; `89`, `"89"` and `"cwe-89"` are accepted on input |
| Origin | Lower-case scheme and host, default port removed |

Scanner findings are normalised with the same functions before matching. Matching key:
(target, endpoint, parameter, check, CWE ∈ comparison set of the case).

## Current content (testbed 1.1.0)

| Kind | Count |
|---|---|
| Applications | 16 (DVWA A, DVWA B, Juice Shop, thirteen synthetic sites) |
| Targets | 19 (6 application targets in two modes, 13 synthetic) |
| Seeds | 13 |
| Positive cases | 13 (6 DVWA A, 5 DVWA B, 2 Juice Shop) |
| Declared negatives | 6 entries, 26 (negative, check) units |
| Configuration expectations | 23 |
| Scan expectations | 1 |
| Coverage expectations | 8 (in 5 order groups) |
| Exclusions | 10 |

Changing the ground truth requires re-running `python testbed/seed.py` (the seed
configuration is generated from it) and the testbed tests.
