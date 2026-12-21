# A2.2 SQL injection signal

## A. Overview

| | |
|---|---|
| Check ID | `a2_2_sql_injection` |
| Class | `sergak_active/checks/a2_2.py::SqlInjectionCheck` (`hits`, `overall_confidence`) |
| Measurement | `sergak_active/survey.py::_measure_sqli`, `::_measure_one_sqli` |
| Rules | `rules/__init__.py`: `ERROR_PAYLOADS`, `SQL_ERROR_SIGNATURES`, `sql_error_signature`, `BOOLEAN_TRUE`, `BOOLEAN_FALSE`, `response_fingerprint`, `boolean_consistent`, `TIME_PAYLOADS`, `time_confirmed`, `stronger_confidence`, `FORBIDDEN_SQL_KEYWORDS` |
| Category | SQL injection |
| CWE | CWE-89 |
| Status | Implemented; opt-in; signal-level |

**Purpose.** Detect signs that a query parameter is concatenated into an SQL statement.

**Threat model.** Injection into SQL allows reading or modifying data the application
did not intend to expose.

**What the check attempts to identify.** Three independent signals: a known database
error message after a quote, a stable response difference between a true and a false
condition, and a statistically significant delay after a sleep function. Data is never
extracted.

## B. Detection methodology

- **Inputs**: query parameters of URLs linked from the home page (same source as A2.1).
- **Candidates**: the first 5 parameters in document order, **any name or value**
  (`survey.py::MAX_SQLI_PARAMS`). There is no name-based filter.
- **Method**: `GET` only; redirects are not followed.
- **Mutation**: each payload is **appended** to the parameter's original value
  (`id=5` → `id=5'`), via `links.py::set_param`.
- **Stages per parameter** (in order):
  1. **Error-based**: send `'`; if no signature, send `"`. Look for a database error
     signature in the first 4096 bytes (`sql_error_signature`). Also record whether any
     quote produced a 5xx status.
  2. **Boolean-based**: send `' AND '1'='1` twice and `' AND '1'='2` twice; compute
     `(status, length, sha1[:8])` fingerprints (`response_fingerprint`).
  3. **Time-based**, only if the parameter is *suspicious* (an error signature, a
     boolean signal, or a 5xx after a quote): 3 baseline requests with the **original**
     URL, then for each of `mysql`, `postgres`, `sqlserver` 3 requests with that
     payload; stop at the first database whose timings satisfy `time_confirmed`.

### Error signatures (`SQL_ERROR_SIGNATURES`)

`mysql_syntax`, `oracle`, `postgres`, `sqlserver`, `sqlite`, `odbc_generic` —
regular expressions for well-known error strings (for example
`You have an error in your SQL syntax`, `ORA-\d{4,5}`, `syntax error at or near`,
`Unclosed quotation mark after the character string`, `sqlite3.OperationalError`,
`SQLSTATE[`). Only the signature name is stored.

**v2 (prereg §4.5).** `sqlite` matches the result code `SQLITE_ERROR` both bracketed
(`[SQLITE_ERROR]`, JDBC drivers) and bare (`SQLITE_ERROR:`, node/Sequelize, the v1
post-hoc FN-2 shape); the earlier SQLite signatures are kept. A generic `syntax error`
without a SQLite token is **not** a signature, and no SQLite time payload was added
(`tests/test_a2_sqli.py::test_v2_sqlite_error_signature`).

### Boolean comparison (`boolean_consistent`)

```text
true_a ≈ true_b   : same status, lengths within 2 % (BOOLEAN_TOLERANCE)
false_a ≈ false_b : same status, lengths within 2 %
true ≠ false      : different status, or lengths differ by more than 5 % (BOOLEAN_DIFF)
signal = all three hold
```

Pages whose length varies by more than 2 % between identical requests are treated as
dynamic and give no boolean signal. The 8-character hash in the fingerprint is
computed but **not used** in the comparison.

### Timing (`time_confirmed`)

```text
confirmed = len(baseline) >= 2 and len(payload) >= 2 and
            median(payload) > median(baseline) + max(2.5 s, 3 * pstdev(baseline))
```

`Exchange.elapsed` measures only the connector call (connect, send, read), not the
rate-limit wait.

### Confidence

| Method | Confidence | Combination |
|---|---|---|
| error | `medium` | |
| boolean | `high` | |
| time | `high` | |
| several | strongest (`stronger_confidence`) | Finding-level confidence is the strongest over all signalling parameters (`overall_confidence`) |

A 5xx after a quote **alone** is not a signal; it only triggers the time stage.

## C. Payload engineering

| Family | Payloads | Purpose | Expected behaviour if injectable | Limitations | Impact |
|---|---|---|---|---|---|
| Error | `'`, `"` | Break string literal syntax | DBMS error message in the response | Only if the application displays raw DB errors; numeric contexts may not error | Low: malformed query fails |
| Boolean true | `' AND '1'='1` | Keep the original WHERE clause true (F3: `AND`, not `OR`) | Response differs from the false case, stable across repetitions | Assumes a single-quoted string context; numeric contexts are not covered; the second entry `') AND ('1'='1` in `BOOLEAN_TRUE` is never sent; if the original response is close to the false response (within 5 %), no boolean signal | Low: applies only to rows the original value selects |
| Boolean false | `' AND '1'='2` | Make a WHERE clause always false | Response like "no results" | Same; second entry `') AND ('1'='2` never sent | Low |
| Time | `' AND SLEEP(3)-- -` (MySQL), `' AND pg_sleep(3)-- -` (PostgreSQL), `'; WAITFOR DELAY '0:0:3'-- -` (SQL Server, stacked query) | Make the response measurably slower | Response ≥ ~3 s slower | No SQLite or Oracle payload; relies on string context and comment syntax | `AND` entries sleep only for rows the original value selects (none if it selects no row); the stacked SQL Server entry runs a second statement and sleeps once (see F) |

All payloads are percent-encoded by `urlencode` (spaces become `+`).
`FORBIDDEN_SQL_KEYWORDS` (`UNION`, `SELECT`, `DROP`, `UPDATE`, `INSERT`, `DELETE`,
`ALTER`, `TRUNCATE`, `EXEC`, `INTO`, `OUTFILE`, `LOAD_FILE`) never occur in any
payload; `tests/test_a2_sqli.py::test_no_forbidden_sql_keywords_are_ever_sent`
checks the requests actually sent.

## D. Detection algorithm

```text
input: home page body, home URL, in_scope, transport
for (url, name) in first 5 parameters of extract_parametrized(...):
    orig = param_value(url, name)
    # 1. error
    for p in ["'", '"']:
        ex = GET set_param(url, name, orig + p)
        if not ex.measured: return settle(probe, "<cause>: error-based ...")   # not_measured
        error_sig = error_sig or sql_error_signature(ex.body[:4096])
        quote_5xx = quote_5xx or ex.status >= 500
        if error_sig: break
    # 2. boolean
    fps_true  = [fingerprint(GET orig + "' AND '1'='1") for 2 times]
    fps_false = [fingerprint(GET orig + "' AND '1'='2") for 2 times]
    boolean_sig = boolean_consistent(fps_true, fps_false)   # skipped if any request unmeasured
    methods  = (["error"] if error_sig) + (["boolean"] if boolean_sig)
    suspicious = error_sig or boolean_sig or quote_5xx
    # 3. time, only if suspicious
    if suspicious:
        baseline = [elapsed(GET url) for 3 times]
        for db, p in [(mysql, ...), (postgres, ...), (sqlserver, ...)]:
            times = [elapsed(GET orig + p) for 3 times]
            if time_confirmed(baseline, times): methods += ["time"]; db_found = db; break
    confidence = strongest of {error: medium, boolean: high, time: high}
    if any planned request was unmeasured and methods is empty:     # settle (D5)
        state = not_measured; reason = "<cause>: <stage> o'lchanmadi — <transport error>"
        # time is planned only for a suspicious parameter: skipping it is not a gap
        # cause = Exchange.outcome (budget_exhausted | timeout | tls_error | blocked |
        #         throttled | ...); "stopped" -> transport.stopped, or "stopped" if empty.
        # SLEEP payload timeout -> "timeout: sleep payload javobi --timeout (N s) dan
        #         oshdi — o'lchanmadi, topilma emas" (not a signal; observed gets a
        #         manual-check note, status and confidence unchanged)

evaluate: misconfigured if any signal; else not_applicable if no candidates; else not_measured if any probe not measured (D5); else ok
```

## E. False positives and false negatives

**False positives:**

- Error signatures can appear for reasons other than injection (a page that discusses
  SQL errors, a debug page triggered by any malformed input).
- Boolean: an application that validates input and returns different, stable pages for
  two different invalid values can produce the true/false pattern (for example a
  length-based difference between two "not found" messages that echo the input). The
  two payloads differ in length and content, and the response may echo them.
- Time: network or server latency spikes larger than the threshold during the three
  payload requests but not the three baseline requests. The `3 × pstdev` term only
  reflects jitter seen in three baseline samples.

**False negatives:**

- Numeric contexts (`WHERE id = 5`), double-quoted contexts, `LIKE`/`ORDER BY`
  contexts, and injection points that need a closing parenthesis are not covered by
  the payloads actually sent.
- Applications that hide database errors and render identical pages for true and
  false conditions, combined with no 5xx, never reach the time stage.
- SQLite and Oracle have no time payload.
- If a sleep payload makes the response exceed `--timeout` (default 10 s), the request
  is a `timeout` measurement error; time-based confirmation is then impossible and the
  probe reports the misleading reason "budget exhausted"
  ([discrepancies.md](../discrepancies.md#d6-misleading-not_measured-reasons-in-a22-and-a25)).
- Only five parameters, only links on the home page.
- Second-order, blind boolean without length difference, out-of-band, and POST-based
  injection are out of scope.

**Cannot conclude:** budget exhaustion (the time stage needs up to 12 extra requests
per parameter), throttling, or a WAF block.

## F. Safety controls and risks

| Control | Behaviour |
|---|---|
| Requests | Error 1–2, boolean 4, time 0 or 3 + up to 9 → maximum 18 per parameter, 90 total |
| Rate, parallelism, timeout | Scan-wide limits; one request at a time |
| Retries | Only 429/503 |
| Scope, redirects | In-scope URLs only; not followed |
| Response size | ≤ 64 KB read; signatures searched in the first 4 KB |
| Data handling | Body never stored; `SqliProbe` keeps methods, confidence, DB name, signature name. Request URLs with payloads are stored in the journal |
| Sleep length | Each sleep function uses 3 s (`SQL_SLEEP_SECONDS`) |

**Risks that the implementation does not mitigate:**

- **Conditions on state-changing GET endpoints.** Since F3 (0.13.0.dev0) the always-true
  and time conditions are appended with `AND`, so they no longer extend an `UPDATE` or
  `DELETE` statement to every row (before F3 an `OR` tautology did). The statement still
  runs for the rows the original value selects. There is no detection or exclusion of
  state-changing endpoints (`NOT IMPLEMENTED`).
- **Sleep per selected row.** An `AND` time condition is evaluated only for rows the
  original value selects, so the delay is about 3 s per such row instead of per examined
  row (before F3 an `OR` condition slept once per row: about 12–15 s on the DVWA lab
  table). The stacked SQL Server entry is outside F3: it does not use `OR` and sleeps
  once. The scanner stops waiting after `--timeout` but does not cancel the server-side
  query. This follows from SQL evaluation semantics and is **not** exercised by
  repository tests (`UNVERIFIED` against real database servers).
- Up to 9 sleep requests per parameter are sent once a parameter is suspicious.

Use this check only on systems you are authorized to test, preferably on a
non-production instance.

## G. Testing

| Test file | Tests |
|---|---|
| `tests/test_a2_sqli.py` | `test_error_signature_is_medium_confidence`, `test_generic_500_without_signature_is_not_a_signal`, `test_boolean_consistent_difference_is_high_confidence`, `test_dynamic_page_is_not_confirmed`, `test_token_noise_within_tolerance_still_confirms`, `test_time_delay_is_high_confidence`, `test_time_jitter_only_is_not_confirmed`, `test_time_unstable_server_relative_threshold_rejects`, `test_time_only_sent_to_suspicious_params`, `test_no_forbidden_sql_keywords_are_ever_sent`, `test_sleep_never_exceeds_three_seconds`, `test_db_content_is_never_read_or_stored`, `test_sqli_probe_has_no_body_field`, `test_multiple_methods_report_highest_confidence`, `test_param_limit_is_five`, `test_budget_exhaustion_marks_sqli_not_measured`, `test_a2_2_over_a_real_socket_with_real_delay` (127.0.0.1, real delay with a relaxed `time_confirmed`) |

Fixtures are in-test fake handlers with a `FakeClock` whose `sleep` advances time.

**Untested:** real DBMS behaviour (per-row sleep, stacked queries), numeric contexts,
the interaction of a long sleep with `--timeout`, sites with large natural response
variance.
