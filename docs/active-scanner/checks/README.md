# Check catalogue

The active scanner registers fifteen checks in three families. Each family has a
different purpose, request profile and result list.

| Family | Purpose | Payloads | Result list | Enters P/E/T? | Enters `T_cov(page)`? |
|---|---|---|---|---|---|
| **A0** — consistency | Does the protection seen by the passive scan hold elsewhere on the site? | None | `findings` | No (A0 has its own `T_cov(page)`) | Yes (A0.2, A0.3 via `c_k`) |
| **A1** — configuration defects | What does the server declare or expose? | None | `a1_findings` | No (AD-9) | No |
| **A2** — vulnerability signals | Do existing GET parameters react to detection payloads? | Yes, opt-in (`--active-vuln`) | `a2_findings` | No (AD-9) | No |

## Per-check documents

| ID | Check ID | Class | Module | Document |
|---|---|---|---|---|
| A0.1 | `a0_1_header_consistency` | `HeaderConsistencyCheck` | `sergak_active/checks/a0_1.py` | [a0-consistency.md](a0-consistency.md#a01-header-consistency-across-host-variants) |
| A0.2 | `a0_2_inner_page_headers` | `InnerPageHeadersCheck` | `sergak_active/checks/a0_2.py` | [a0-consistency.md](a0-consistency.md#a02-inner-page-headers) |
| A0.3 | `a0_3_error_page_headers` | `ErrorPageHeadersCheck` | `sergak_active/checks/a0_3.py` | [a0-consistency.md](a0-consistency.md#a03-error-page-headers) |
| A0.4 | `a0_4_deep_https_redirect` | `DeepHttpsRedirectCheck` | `sergak_active/checks/a0_4.py` | [a0-consistency.md](a0-consistency.md#a04-https-redirect-on-inner-paths) |
| A0.5 | `a0_5_cookie_consistency` | `CookieConsistencyCheck` | `sergak_active/checks/a0_5.py` | [a0-consistency.md](a0-consistency.md#a05-cookie-flag-consistency) |
| A1.1 | `a1_1_http_methods` | `HttpMethodsCheck` | `sergak_active/checks/a1_1.py` | [a1-configuration.md](a1-configuration.md#a11-declared-http-methods-cwe-650) |
| A1.2 | `a1_2_cors` | `CorsCheck` | `sergak_active/checks/a1_2.py` | [a1-configuration.md](a1-configuration.md#a12-cors-policy-cwe-942) |
| A1.3 | `a1_3_exposed_files` | `ExposedFilesCheck` | `sergak_active/checks/a1_3.py` | [a1-configuration.md](a1-configuration.md#a13-exposed-service-files-cwe-538) |
| A1.4 | `a1_4_directory_listing` | `DirectoryListingCheck` | `sergak_active/checks/a1_4.py` | [a1-configuration.md](a1-configuration.md#a14-directory-listing-cwe-548) |
| A1.5 | `a1_5_verbose_errors` | `VerboseErrorsCheck` | `sergak_active/checks/a1_5.py` | [a1-configuration.md](a1-configuration.md#a15-verbose-errors-cwe-209) |
| A2.1 | `a2_1_reflected_xss` | `ReflectedXssCheck` | `sergak_active/checks/a2_1.py` | [reflected-xss.md](reflected-xss.md) |
| A2.2 | `a2_2_sql_injection` | `SqlInjectionCheck` | `sergak_active/checks/a2_2.py` | [sqli.md](sqli.md) |
| A2.3 | `a2_3_open_redirect` | `OpenRedirectCheck` | `sergak_active/checks/a2_3.py` | [open-redirect.md](open-redirect.md) |
| A2.4 | `a2_4_path_traversal` | `PathTraversalCheck` | `sergak_active/checks/a2_4.py` | [path-traversal.md](path-traversal.md) |
| A2.5 | `a2_5_command_injection` | `CommandInjectionCheck` | `sergak_active/checks/a2_5.py` | [command-injection.md](command-injection.md) |

## Common structure of a check

Every active check:

- subclasses `sergak/checks/base.py::Check`, sets `check_id`, `name`,
  `phase = Phase.ACTIVE`, `recommendation`, and (A1, A2) `cwe`;
- is decorated with `@register` (`sergak/registry.py::register`);
- implements `run(evidence)` as `return self.unmeasured(...)`, because it cannot be
  evaluated from stored passive evidence;
- implements `evaluate(survey)` (or `evaluate(variants)` for A0.1), a pure function
  of measured metadata;
- sets `Finding.probe_ids` to the request-journal IDs it relied on.

The A1 and A2 `evaluate` methods share one decision sequence:

```text
if survey.no_baseline(check, survey) returns a finding: return it
if survey section is None:            return not_measured
if any probe matched / signalled:     return misconfigured (quality 0.0) + issues
if there were no candidates:          return not_applicable
if no probe was measured:             return not_measured
otherwise:                            return ok (quality 1.0)
```

A2.1–A2.5 use a stricter third rule (D5): `not_measured` if **any** parameter was not
fully measured, and a parameter counts as measured only when every planned stage was
measured. A0 and A1 checks keep the rule above, where `ok` needs at least one measured
probe. Whether the scan as a whole was complete is reported separately (`complete`,
`stop_reason`). See
[result-classification.md](../result-classification.md#4-reading-ok-correctly).

## Request budget per check (maximum)

| Check | Maximum requests | Source |
|---|---|---|
| A0.1 | 4 | `checks/a0_1.py::variant_urls` |
| Home page | 6 (1 + 5 redirect hops) | `transport.py::MAX_REDIRECTS` |
| A0.3 | 1 | `survey.py::collect` |
| A0.2 + A0.4 | 40 (20 paths × 2) | `links.py::MAX_PATHS` |
| A0.5 | 0 (reuses responses) | `checks/a0_5.py` |
| A1.1, A1.2, A1.5 | 1 each | `survey.py::collect` |
| A1.4 | 10 | `rules.MAX_PARENT_DIRS` |
| A1.3 | 15 | `rules.MAX_EXPOSED_PATHS` |
| A2.1 | 30 | `survey.py::MAX_PARAM_PROBES` |
| A2.2 | 90 | `MAX_SQLI_PARAMS` × 18 |
| A2.3 | 10 | `MAX_REDIRECT_PARAMS` × 2 |
| A2.4 | 20 | `MAX_TRAVERSAL_PARAMS` × 4 |
| A2.5 | 105 | `MAX_CMDINJ_PARAMS` × (3 + 18) |

429/503 retries and redirect hops count against the budget as well.
