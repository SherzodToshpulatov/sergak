# Discrepancies between code, tests and existing documentation

Each entry states what the sources say, what the code does, and how this was
verified. Severity is an editorial assessment for maintainers (`high` = can mislead a
user about safety or results). None of these were changed as part of the
documentation work.

| ID | Topic | Severity |
|---|---|---|
| [D1](#d1-a2-opt-in-does-not-strictly-require---i-understand) | A2 two-flag opt-in | high |
| [D2](#d2-help-text-and-warning-understate-a2-payloads) | Help text and warning understate A2 — **resolved** (A2 v2 Faza 1) | high |
| [D3](#d3-active-schema-version) | Active schema version | medium |
| [D4](#d4-a21-high-confidence-does-not-test-filtering) | A2.1 "unfiltered" claim — **resolved** (v2, A2.1) | high |
| [D5](#d5-partially-measured-a2-parameters-are-reported-as-no-signal) | Partial measurement reported as clean — **resolved** in `66549a4` | high |
| [D6](#d6-misleading-not_measured-reasons-in-a22-and-a25) | Misleading reasons — **resolved** in `78e09b0` | low |
| [D7](#d7-a24-linux_encoded-is-sent-double-encoded) | Double-encoded traversal | low |
| [D8](#d8-candidate-selection-broader-than-described) | Candidate selection breadth | medium |
| [D9](#d9-help-text-and-readme-omissions) | Help/README omissions | low |
| [D10](#d10-design-records-describe-unimplemented-or-partial-features) | AD-11, AD-13, AD-17 | low |
| [D11](#d11-outdated-module-docstrings-and-dead-code) | Stale docstrings, unused payloads | low |
| [D12](#d12-postgresql-time-entry-is-a-type-error) | PostgreSQL time entry cannot delay | low |
| [D13](#d13-a21-rcdata-reflections-are-html_text) | A2.1 RCDATA reflections are `html_text` | low |
| [D14](#d14-a24-signature-window-is-the-first-4-kb) | A2.4 signature window is the first 4 KB | low |
| [D15](#d15-a21-raw-own-quote-in-an-attribute-is-low) | A2.1 raw own quote in an attribute is `low` | low |
| [D16](#d16-a21-sends-accept--and-misses-content-negotiated-html) | A2.1 sends `Accept: */*` and misses content-negotiated HTML | medium |
| [D17](#d17-non-2xx-root-yields-complete-scan-with-almost-nothing-measured) | Non-2xx root: `complete=True`, exit 0, almost nothing measured | high |
| [D18](#d18-a22-postgres-signature-matches-a-posix-shell-quote-error) | A2.2 `postgres` signature matches a POSIX shell quote error | medium |
| [D19](#d19-five-consecutive-403-responses-stop-the-scan-on-a-protected-endpoint) | Five consecutive 403 stop the scan on a protected endpoint | medium |
| [D20](#d20-dns-controls-are-penalised-for-a-name-bound-to-loopback) | DNS controls are penalised for a name bound to loopback (passive core) | medium |

## D1. A2 opt-in does not strictly require `--i-understand`

- **Sources:** `review/DECISIONS.md` AD-18 ("`--active-vuln` **and** `--i-understand`
  both required; if one is missing A2 does not run"); `sergak-active/README.md`
  ("`--active-vuln` va `--i-understand` ikkalasi berilganda yoqiladi"); `--active-vuln`
  help ("--i-understand bilan birga kerak"); A2 `evaluate` messages
  ("A2 o'chiq: --active-vuln va --i-understand kerak").
- **Code:** `cli.py::has_consent` accepts `--i-understand` **or** interactive `ha`;
  `run_active` checks no additional condition for A2.
- **Verification:** calling `cli.run_active` with `active_vuln=True`,
  `i_understand=False`, `confirm=lambda: True` on the A2 test site sent 4 marker
  requests and printed the A2 section. The existing test
  `tests/test_a2.py::test_cli_active_vuln_without_consent_does_not_run_anything` only
  covers the case where the prompt is declined.

## D2. Help text and warning understate A2 payloads

- `sergak/cli.py::ACTIVE_DESCRIPTION` says every request is body-less
  `GET`/`HEAD`/`OPTIONS` (true) and "payload yo'q … hech narsa o'zgartirilmaydi"
  (no payloads, nothing is changed) without mentioning A2.
- The `--active-vuln` help describes only the inert reflected-XSS marker and says
  "nothing is changed", while A2.2–A2.5 send SQL tautologies, sleep functions,
  traversal strings and shell `sleep` commands.
- `cli.py::VULN_WARNING`, printed when `--active-vuln` is used, likewise describes only
  the inert `sgk…` marker.

**Status: resolved** (A2 v2 Faza 1, after F3). The first two points were already fixed in
`d3c1063`: `ACTIVE_DESCRIPTION` now says the default mode (A0, A1) sends no payloads and
that `--active-vuln` enables A2 payloads, and the `--active-vuln` help lists every A2
request family. The remaining point is fixed in the plugin, where `VULN_WARNING` actually
lives (`sergak-active/sergak_active/cli.py`, not `sergak/cli.py`): the warning now names
all A2 request families (inert XSS marker, SQL quote and logical conditions with the
always-true condition appended by `AND`, 3-second delay functions, open-redirect probe
URL, path-traversal paths, shell `sleep`/`timeout`), says that a vulnerable site may
execute them server-side, and no longer claims that nothing is changed. Text only; no
request or classification changes. Test:
`sergak-active/tests/test_a2.py::test_cli_with_both_flags_runs_a2`.

## D3. Active schema version

- AD-15 and `sergak/engine.py::ACTIVE_SCHEMA_VERSION = 5` define schema 5 for reports
  with active content.
- `cli.py::render_json` does not build a core `Report` and emits no `schema_version`.
  `review/DECISIONS.md` entry 97 lists adding it as an open item. The frontend viewer
  detects the format by `plugin_version` + `active_rules_version`.

## D4. A2.1 "high" confidence does not test filtering

- `checks/a2_1.py` docstring, the comment above `rules/__init__.py::CONFIDENCE` and the package README describe
  `html_text` as "unfiltered HTML text" (`filtrlanmagan HTML matnida`) with high
  confidence.
- The marker is alphanumeric, so HTML escaping does not change it; a correctly escaping
  site produces the same response and the same `high` result. `encoded` is detected
  only when entities appear right next to the marker in the page's own text
  (`tests/test_a2.py::reflect_encoded` builds exactly that case).
- `test_escaped_attribute_is_low_confidence` in `sergak-active/tests/test_a2.py` (renamed in v2 to
  `test_attribute_own_quote_raw_is_low_confidence_per_prereg`) uses a fixture that does
  not escape the attribute value; the name suggests otherwise.
- Verified by calling `rules.reflection_context` on sample strings.

**Status: resolved** (v2, A2.1; `testbed/docs/v2-preregistration.md` §4.3). The marker is
now the alphanumeric token followed by `< > " '` (still inert: no tag, attribute or
script is formed). A signal requires the context's decisive character to come back raw:
`<` in an HTML text node (`high`), the attribute's own quote, or `>` when unquoted
(`low`), `<` or a quote inside a `<script>` block (`high`). An escaped reflection gives
no signal. Tests: `sergak-active/tests/test_a2.py` — `test_v2_context_rule` (including
the v1 post-hoc FP-1 and FP-2 shapes) and `test_v2_escaped_reflection_is_no_signal_end_to_end`.

## D5. Partially measured A2 parameters are reported as "no signal"

- In `survey.py`, A2.2–A2.5 probes switch to the measured state after their first
  successful request (A2.5: after the baseline). If later requests are not sent or
  fail, the probe keeps `confidence = None`, gets a `reason`, and still counts as
  measured; `evaluate` then returns `ok`.
- **Verified** with the existing test harnesses:
  - A2.2, boolean-injectable handler `test_a2_sqli.py::h_boolean`, budget 24: the probe
    was measured, `methods = []`, finding `ok`, observed "signal yo'q";
    `complete = false`.
  - A2.5, handler `test_a2_cmdinj.py::h_safe`, budget 36: no payload request was sent,
    finding `ok`, observed "HTTP None: kechikish yo'q"; `complete = false`.
- By code inspection, A2.3 and A2.4 follow the same pattern when a later payload is
  not measured.
- The scan-level `complete` flag and exit code 4 still reveal the incompleteness.

**Status: resolved** in commit `66549a4`. `survey.py::settle`: a probe without a signal whose planned
stages were not all measured is `not_measured`, with the reason in the D6 format; a
signal from measured responses stands. A stage skipped on purpose (A2.2 time for a
non-suspicious parameter) is not a gap. The same applies to A2.3 and A2.4; in A2.2 a
failed second error-stage request also no longer leaves the probe measured. Check
level, A2.1–A2.5: signal → `misconfigured`; else any parameter `not_measured` →
`not_measured`; else `ok`. The observed line of an unmeasured parameter carries its
reason and never prints `HTTP None`. Both scenarios above are regression tests in
`sergak-active/tests/test_a2_partial.py`; the testbed contract test now expects the
scanner's own verdict `not_measured`.

## D6. Misleading `not_measured` reasons in A2.2 and A2.5

- `survey.py::_measure_one_sqli` sets "skan budjeti tugadi: SQL tekshiruvi to'liq emas"
  (scan budget exhausted) whenever a boolean or time request was not measured,
  including timeouts and TLS errors.
- `survey.py::_measure_cmdinj` sets "payload o'lchanmadi (budjet tugadi)" for any
  unmeasured payload request.
- A sleep payload that exceeds `--timeout` is therefore reported as a budget problem.

**Status: resolved** in commit `78e09b0`. `survey.py::_stage_reason` now writes
`"<cause>: <stage> o'lchanmadi — <transport error>"`, where `<cause>` is the
transport `Exchange.outcome` (`budget_exhausted`, `timeout`, `tls_error`, `blocked`,
`throttled`, …). A request refused because the scan was halted earlier (`stopped`)
carries the halt cause from `transport.stopped`, or `stopped` if that is empty. A sleep
payload that exceeds `--timeout` gets
`"timeout: sleep payload javobi --timeout (N s) dan oshdi — o'lchanmadi, topilma emas"`;
it is not a signal. When the probe was measured (baseline succeeded), A2.2/A2.5
`observed` also shows the reason and, for a sleep-payload timeout, the note
"baseline tez, payload timeout — qo'lda tekshirish tavsiya etiladi". Status,
confidence and P/E/T are unchanged (D6 alone). D5, resolved afterwards, makes such
a probe `not_measured`; the note then appears on its `not_measured` line. Tests: `sergak-active/tests/test_a2_reasons.py`.

**Follow-up (with the active `schema_version`, D3 / DECISIONS entry 97):** add a
separate `reason_code` field to `SqliProbe` / `CmdInjProbe` JSON so consumers do not
parse the reason prefix. It changes the probe field set (asserted by
`test_a2_sqli.py` and `test_a2_cmdinj.py`) and the active JSON shape, so it belongs
in the same change as the schema version.

## D7. A2.4 `linux_encoded` is sent double-encoded

- `rules.TRAVERSAL_PAYLOADS` defines `linux_encoded` as
  `%2e%2e%2f…%2fpasswd`. `links.set_param` encodes `%` again, so the request contains
  `%252e%252e%252f…`, and the application receives the literal `%2e%2e%2f…` after
  normal decoding. The variant tests double decoding, not single-encoded traversal.
- Verified by calling `links.set_param` directly.

## D8. Candidate selection broader than described

- `rules.looks_like_path` docstring: "an ordinary name (`page=about`) is not a file
  candidate". `rules.is_file_param("page", "about")` returns `True` because `page` is
  in `FILE_PARAMS` (as are `name`, `view`, `cat`).
- README: A2.5 tests parameters whose value "looks like a command argument".
  `rules.looks_like_cmd_arg` accepts any single token of `[\w.\-/]{1,64}`, so
  `q=salom`, `lang=uz` and `id=5` are all A2.5 candidates.
- Verified by calling the predicates directly.

## D9. Help text and README omissions

- The `--help` epilog lists exit codes 0, 2, 3, 4; the code also returns 130
  (Ctrl+C) and, through the core CLI, 1 (unexpected error). The package README lists
  130 but not 1.
- Package README: "the whole scan sends at most 79 requests (default budget 150)" is
  true for A0 + A1; with A2 the worst case is 334, which the default budget cannot
  cover. Tests named `test_default_budget_fits_a_small_scan` cover only small sites.
- Package README, developer section: lists `checks/a0_1.py` and `survey.py (A0.2–A0.5,
  A1)` as the request-sending places and `rules/` as "A1 rules"; A2 also lives there.

## D10. Design records describe unimplemented or partial features

- AD-11: "POST only with `--allow-forms`" — the option does not exist; POST cannot be
  sent. AD-17 correctly calls it future work.
- AD-13: "A2 findings are confirmed with a baseline and re-measurement" — true only for
  time-based detection (A2.2 time stage, A2.5); A2.1, A2.3, A2.4 and the A2.2
  error/boolean stages decide from single responses (boolean uses two repetitions
  but no baseline).
- AD-17: "the `?param=` of URLs found by A0.2" — the code parses the home page's links
  separately (`extract_parametrized`); A0.2 strips queries. The source document is the
  same, but A0.2's results are not used.

## D11. Outdated module docstrings and dead code

- `survey.py` module docstring begins "the single network layer of A0.2–A0.5 and A1 …
  payload yo'q"; the same module sends all A2 payloads (its numbered list does
  include A2).
- `rules/__init__.py` module docstring says the module evaluates only A1 declarations
  and signatures.
- `cli.py::a2_findings_json` docstring mentions only A2.1 and A2.2.
- `rules.BOOLEAN_TRUE[1]` and `rules.BOOLEAN_FALSE[1]` are never sent.
- `rules.response_fingerprint` computes a SHA-1 prefix that `boolean_consistent` never
  compares.
- `sergak_active/probes/__init__.py` is an empty skeleton.

## D12. PostgreSQL time entry is a type error

- **Source:** `rules/__init__.py::TIME_PAYLOADS`, entry `postgres`. The entry combines the
  original value's predicate with `pg_sleep(3)` by a logical operator (`AND` since F3,
  `OR` before). In PostgreSQL `pg_sleep` returns `void`, and a logical operator needs a
  `boolean` operand, so the statement is expected to fail with a type error instead of
  sleeping, with either operator.
- **Consequence:** the PostgreSQL time-based stage has probably never produced a delay;
  a PostgreSQL target can reach A2.2 only through the error-based or boolean stages.
  Found while checking F3 (A2 v2 Faza 1); F3 did not change this behaviour.
- **Status:** `UNVERIFIED` against a real PostgreSQL server (follows from the function's
  return type). No effect on the A2 testbed: its targets use MySQL/MariaDB and SQLite.
  Outside the v2 pre-registration (`testbed/docs/v2-preregistration.md`); **v3
  candidate**. Not fixed in v2.

## D13. A2.1 RCDATA reflections are `html_text`

- **Source:** `rules/__init__.py::_context_of`. A raw `<` reflected inside an RCDATA or
  RAWTEXT element (`<title>`, `<textarea>`, `<style>`) is classified `html_text` and
  reported `high`, although the browser does not start markup there until the matching
  end tag.
- **Status:** found while implementing v2 A2.1; outside the v2 pre-registration (§4.3
  defines only text node, attribute and script contexts), so **not changed** in v2;
  **v3 candidate**. No v2 testbed case depends on it: FP-2 escapes `<` inside `<title>`.

## D14. A2.4 signature window is the first 4 KB

- **Source:** `rules/__init__.py::traversal_signature` searches only the first
  `HEAD_BYTES` (4096) bytes of the response. An application that includes the file
  after a long page header (for example an HTML shell or PHP warnings printed first)
  can return the file content beyond that window, and no signal is reported.
- **Status:** open question P5 of the v2 pre-registration (`testbed/docs/v2-preregistration.md`
  §6, DVWA `fi?page`). The window is outside the v2 changes (§4.4 keeps signatures and
  `HEAD_BYTES`), so it is **not changed** in v2. Faza 3 measures whether it matters on
  the testbed; **v3 candidate**.

## D15. A2.1 raw own quote in an attribute is `low`

- **Source:** `rules/__init__.py::CONFIDENCE` (`attribute: low`). When a quoted attribute
  value reflects its own enclosing quote raw, the value can break out of the attribute
  (and add another attribute such as an event handler), which can be as exploitable as
  a raw `<` in a text node.
- **Status:** v2 follows the pre-registration (`testbed/docs/v2-preregistration.md` §4.3:
  quoted attribute, decisive character = the enclosing quote, confidence `low`, as in v1),
  so the signal is reported but stays outside the high+medium primary metric (§8).
  Pinned by `test_attribute_own_quote_raw_is_low_confidence_per_prereg` in
  `sergak-active/tests/test_a2.py`. The testbed has no such case. **v3 candidate.**

## D16. A2.1 sends `Accept: */*` and misses content-negotiated HTML

- **Source:** `sergak_active/transport.py:526` sends `Accept: */*` on every request;
  `rules/__init__.py::is_html_response` makes A2.1 report a reflection only when the
  response is `text/html`.
- **Observed** (holdout preparation, `testbed/holdout/vulnerableapp/evidence/a21-accept-check.json`,
  benign values only): eight reflected-XSS levels of OWASP VulnerableApp answer
  `text/html` to a browser `Accept` header and `text/plain` to `*/*`. A browser renders the
  unescaped reflection; the scanner classifies the same response as non-HTML and reports
  no signal.
- **Status:** not changed — `active-rules-v6` is frozen for the holdout
  (`testbed/docs/holdout-preregistration.md` §2.4); the eight cases are predicted FN.
  **v3 candidate.**

## D17. Non-2xx root yields complete scan with almost nothing measured

- **Source:** `sergak_active/survey.py::collect` (lines 982–985): if the start page is
  measured but its final status is not 2xx, `home.state = ERROR_PAGE` and `collect` returns
  immediately — no inner pages, error page, cookies or A2 candidates are collected.
  `mark_incomplete` is not called: the request was measured, so `transport.complete`
  (`transport.py:319-321`) stays `True`.
- **Effect:** every check without a baseline returns a measured `not_applicable` result
  (`survey.py::no_baseline`, lines 1038–1040), the report has `complete = True` and the
  process exits **0**. The A0.1 variant (`checks/a0_1.py::variant_urls`) behaves the same way.
  A user (or a CI job checking the exit code) can read this as "scanned, nothing found"
  although the scanner measured almost nothing.
- **Verification:** code reading; predicted in the holdout prereg
  (`testbed/docs/holdout-preregistration.md` §6.3). Observed in the holdout run
  `exp-20261222T114256Z-2bc99a` (`testbed/published/holdout-2026-12-22/`): in direct mode the
  origin root answered 404; all three repetitions sent 2 requests, reported `complete = True`
  and exited 0, with every A2 check `not_applicable`. The evaluator labels the cases
  `NOT_TESTED` with the reason "A2 checks were not enabled in this scan", which is also
  misleading: A2 was enabled but had no baseline.
- **Status:** not changed — `active-rules-v6` is frozen for the holdout. **v3 candidate**
  (e.g. mark the scan incomplete or use a distinct exit code when the root gives no page,
  and say so in the report).

## D18. A2.2 `postgres` signature matches a POSIX shell quote error

- **Source:** `sergak_active/rules/__init__.py:328` — the `postgres` entry of
  `SQL_ERROR_SIGNATURES` includes the alternative `unterminated quoted string`
  (case-insensitive). Unlike the other entries it does not name a database.
- **Observed** (holdout run `exp-20261222T114256Z-2bc99a`,
  `testbed/published/holdout-2026-12-22/results-vs-prereg.md` §e): on OWASP VulnerableApp
  `CommandInjection` LEVEL_1–5 (`ipaddress`, passed to `sh -c`) A2.2 reported a medium
  SQL-injection signal in all three repetitions, `error_signature = postgres`, method `error`
  only. The quote probe's response was fast (no ping ran). `/bin/sh` (dash) answers an
  unterminated quote with `sh: 1: Syntax error: Unterminated quoted string`, which this
  pattern matches; checked offline with `sql_error_signature`. The injection is real but it
  is a shell injection (A2.5 detected it on the same endpoints), not SQL.
- **Effect:** A2.2 can report a command-injection endpoint as SQL injection (wrong class,
  wrong recommendation). Counted as FP only in `precision_strict`.
- **Status:** not changed — `active-rules-v6` is frozen. **v3 candidate** (e.g. require a
  PostgreSQL-specific context for that alternative, or exclude shell error prefixes).

## D19. Five consecutive 403 responses stop the scan on a protected endpoint

- **Source:** `sergak_active/transport.py:70` (`MAX_CONSECUTIVE_403 = 5`) and
  `transport.py:594-597`: five 403 answers in a row end the scan with `stop_reason = blocked`
  ("bloklangan deb hisoblandi"), unless the request was marked `forbidden_ok`.
- **Observed** (holdout run, `results-vs-prereg.md` §c, N20): OWASP VulnerableApp
  `Http3xxStatusCodeBasedInjection` LEVEL_11 (SECURE: key table) answers 403 to any value
  that is not a key. The A2.1/A2.2 probes received five 403s in a row and the scan stopped
  after 29 requests in all three repetitions; the A2.3 probe for this parameter was never
  sent (`complete = False`, exit 4). The declared negative ended NOT_TESTED instead of TN.
- **Effect:** a correctly protected endpoint that rejects invalid input with 403 is treated
  as a WAF block; the rest of the scan (other checks, other parameters) is lost. The stop is
  reported honestly (`complete = False`), so this is a coverage issue, not a misleading
  result.
- **Status:** not changed — `active-rules-v6` is frozen. **v3 candidate** (e.g. count 403
  per parameter or require the block to persist for a request that previously succeeded,
  such as the seed URL itself).

## D20. DNS controls are penalised for a name bound to loopback

- **Source (passive core, not the plugin):** `sergak/collectors/dnsrec.py::collect` treats
  DNS as reliable as soon as the host has any A or AAAA answer; it does not look at the
  address. A host given as an IP address skips DNS, a host name that resolves to loopback
  does not.
- **Observed** (T_cov stand, `split-www` target, fresh clone of `tcov-lab-2026-12`,
  2026-12-23; local runs, not published): with `split.sergak.test` in `/etc/hosts`,
  `systemd-resolved` answered the DNS query with `A 127.0.0.1` and no other record. The
  scanner recorded `reliable = true` and rated SPF, DMARC and CAA `missing`; passive E was
  40.0 in all three repetitions (`exp-20261223T114051Z-90af47`). With the upstream resolver
  the name had no address, the three controls were `not_measured` and E was 50.0
  (`exp-20261223T115903Z-ef8abb`). T_cov(page) was 24/24 `MATCH` in both runs.
- **Effect:** the score of a local target depends on the resolver of the scanning machine,
  and a laboratory name is penalised for mail and certificate records it cannot have. Only
  scans that allow private addresses (`--allow-private`) are affected: by default the
  scanner refuses a loopback target.
- **Workaround:** scan with the upstream resolver
  ([testbed README, B.3](../../testbed/README.md#b3-hosts-configuration)).
- **Status:** not changed — the fix changes scores, so it belongs to the **next rules
  version** (after `rules-v2.4`), e.g. rate the DNS controls `not_measured` when every
  address of the host is a loopback address.
