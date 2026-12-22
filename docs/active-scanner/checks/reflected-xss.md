# A2.1 Reflected XSS signal

## A. Overview

| | |
|---|---|
| Check ID | `a2_1_reflected_xss` |
| Class | `sergak_active/checks/a2_1.py::ReflectedXssCheck` |
| Measurement | `sergak_active/survey.py::_measure_params`, `::_measure_param` |
| Rules | `sergak_active/rules/__init__.py`: `make_marker`, `reflection_context`, `is_html_response`, `CONFIDENCE` |
| Category | Reflected cross-site scripting |
| CWE | CWE-79 (`rules.CWE_REFLECTED_XSS`) |
| Status | Implemented; opt-in (`--active-vuln`); signal-level |
| Decisions | AD-16 (signal, not proof), AD-17 (existing GET parameters only), AD-19 (inert marker) |

**Purpose.** Determine whether the value of an existing query parameter is copied
into an HTML response, and in which syntactic position.

**Threat model.** An attacker who can make a victim open a crafted link could inject
markup or script if a parameter value is reflected into HTML without contextual
encoding.

**What the check actually establishes.** Since v2 (`active-rules-v6`, prereg §4.3,
D4) the marker carries the HTML metacharacters `< > " '` after a unique alphanumeric
token. The check establishes where the token appears in a `text/html` response and
whether the metacharacter that is **decisive for that context** comes back raw (not as
an entity, not removed). It still does not execute anything and does not prove that a
working payload exists (see section E).

## B. Detection methodology

- **Inputs tested**: query parameters of URLs found in `<a href>` links on the home
  page (`links.py::extract_parametrized`, ≤ 10 URLs, same origin and in scope). No
  parameter names are invented; forms, headers, cookies, path segments and fragments
  are not tested.
- **Candidate selection**: every parameter of every such URL, in document order,
  until 30 (URL, parameter) pairs (`survey.py::MAX_PARAM_PROBES`). Parameter names are
  deduplicated per URL (`links.py::query_params`).
- **HTTP method**: `GET` only.
- **Payload**: a fresh marker per request, `"sgk" + secrets.token_hex(4)` followed by
  `rules.MARKER_SUFFIX` (the four characters `<>"'`), which **replaces** the parameter's value
  (`links.py::set_param`). Other parameters keep their values.
- **Requests**: exactly one per (URL, parameter); redirects are not followed.
- **Response properties inspected**: the `Content-Type` media type and the first 64 KB
  of the body (`links.py::MAX_HTML_BYTES`), decoded as Latin-1.
- **Signal**: the token occurs in a `text/html` response and the decisive
  metacharacter of its context is reflected raw: `html_text` and `script` (confidence
  `high`), `attribute` (confidence `low`). An escaped reflection gives **no signal**.

### Context classification (`rules/__init__.py::reflection_context`)

For each occurrence of the alphanumeric token, `_context_of` determines the context and
`_raw_chars` reads which of the four suffix characters follow the token **raw**; a
character that comes back as an entity (`&lt;`, `&#60;`, `&#x3c;`, `&quot;`, `&#39;`,
`&apos;`, …) or is removed is not raw.

| Context (how it is found) | Decisive raw character | Result |
|---|---|---|
| `script`: an opened `<script…>` precedes the token in the whole preceding text and no `</script` follows it | `<` or either quote | `high` |
| `attribute`: in the preceding 32 characters (`CONTEXT_WINDOW`) the last `<` is after the last `>`; the quote is the character after the last `=` | that quote; `>` if the value is unquoted | `low` |
| `html_text`: otherwise | `<` | `high` |
| any context, decisive character not raw | — | `encoded`, **no signal** |
| token not found | — | `none` |
| response is not `text/html` but the token is present | — | `non_html`, no signal |

A raw character that is not decisive for the context gives no signal: for example a raw
`'` in an HTML text node next to an escaped `<` (v1 post-hoc FP-1) is `encoded`.
If the token occurs several times, the most severe context wins
(`html_text` = `script` > `attribute` > `encoded` > `none`/`non_html`).

What the classifier still does **not** have:

- **No RCDATA/RAWTEXT handling.** A raw `<` inside `<title>`, `<textarea>` or `<style>`
  is classified `html_text` (`high`) although markup cannot start there (v3 candidate,
  [discrepancies.md](../discrepancies.md#d13-a21-rcdata-reflections-are-html_text)).
- **Comments** (`<!-- sgk… -->`) are treated as an unquoted attribute: a raw `>` gives
  `low`.
- **No JavaScript string analysis** beyond the rule above: any raw quote or `<` inside a
  script block is `high`, whatever the enclosing string delimiter.

These outcomes were verified by calling `reflection_context` directly.

## C. Payload engineering

| Payload family | Structure | Purpose | Expected behaviour | Limitations | Impact |
|---|---|---|---|---|---|
| Inert marker | `sgk` + 8 lowercase hex + `<>"'` | Unique token plus the HTML metacharacters, to see whether each comes back raw or escaped | Token verbatim; each metacharacter raw, as an entity, or removed | `<>` opens no tag (no letter after `<`), there is no `=` or whitespace, so no tag, attribute or script is formed | Harmless; replaces one parameter value in one GET request |

`rules.is_inert_marker` and `tests/test_a2.py::test_marker_is_inert_not_markup`
pin the marker format. Because the value is **replaced**, the request may also cause
ordinary application-level effects of an unexpected value (e.g. "item not found").

## D. Detection algorithm

```text
input: home page body, home URL, in_scope predicate, transport
precondition: --active-vuln; home page measured and 2xx

probes = []
for url in extract_parametrized(home_body, home_url, in_scope):      # <= 10 URLs
    for name in query_params(url):
        if len(probes) >= 30: stop
        marker = "sgk" + random_hex(8) + '<>"\''      # MARKER_SUFFIX
        ex = transport.request("GET", set_param(url, name, marker))
        if not ex.measured:
            probes.append(not_measured(reason = ex.outcome))
            continue
        html = content_type(ex) == "text/html"
        ctx  = reflection_context(latin1(ex.body[:64 KB]), marker)
        if html:  context, confidence = ctx, {html_text: high, script: high, attribute: low}.get(ctx)
        else:     context, confidence = (non_html if ctx != none else none), None
        probes.append(ParamProbe(context, confidence, status, html))

evaluate:
    signals = [p for p in probes if p.confidence]
    if signals:            misconfigured, quality 0, one issue per signal
    elif no probes:        not_applicable
    elif any not measured: not_measured   # D5: one request per parameter
    else:                  ok
overall confidence (JSON/table): "high" if any high signal else "low"
```

## E. False positives and false negatives

**False positives (signal without exploitable XSS):**

- **Escaped reflections no longer give a signal** (v2; v1 reported them as `high`, see
  [discrepancies.md](../discrepancies.md#d4-a21-high-confidence-does-not-test-filtering)).
- Reflections inside comments with a raw `>` are `attribute` (`low`).
- A raw `<` in RCDATA elements (`<title>`, `<textarea>`) is `html_text` (`high`).
- A CSP that blocks inline script is not taken into account.

**False negatives:**

- Parameters that only exist in forms, JavaScript, POST bodies, inner pages, or
  headers are never tested.
- Only the first 30 pairs from the first 10 parameterized URLs on the home page.
- Responses whose `Content-Type` is not exactly `text/html` (e.g.
  `application/xhtml+xml`) never produce a signal.
- Reflection beyond the first 64 KB of the body is not seen.
- Stored and DOM-based XSS are out of scope.
- Applications that reject a non-matching value (e.g. expect a number) will not reflect it.

**Cannot conclude:** budget exhaustion, timeouts, TLS errors, throttling or a WAF
block make the affected probe `not_measured`; a WAF block also stops the scan.

## F. Safety controls

| Control | Value / behaviour |
|---|---|
| Requests | ≤ 30 (one per parameter); counted against the scan budget |
| Rate, parallelism | Scan-wide: default 2 requests/s, 1 connection |
| Timeout | `--timeout` (default 10 s) |
| Retries | Only 429/503 (Retry-After); network errors are not retried |
| Scope | Same-origin, in-scope URLs only; every request re-checked by the transport |
| Redirects | Not followed |
| Response size | ≤ 64 KB read |
| Data handling | Body and the window around the marker are never stored; only parameter, context, confidence, status and `html` flag (`ParamProbe`). The full request URL, including the marker and the other original parameter values, is stored in the request journal |
| State change | The marker replaces a real parameter value in a GET request; if the application performs state changes on GET, this request performs them too (no exclusion exists) |
| Server-side execution | None intended; the marker is not executable |

## G. Testing

| Test file | Relevant tests |
|---|---|
| `tests/test_a2.py` | `test_marker_is_inert_not_markup`, `test_make_marker_matches_inert_pattern`, `test_v2_context_rule` (FP-1/FP-2 shapes, attribute quotes, script), `test_v2_escaped_reflection_is_no_signal_end_to_end`, `test_unfiltered_html_text_is_high_confidence`, `test_attribute_own_quote_raw_is_low_confidence_per_prereg`, `test_encoded_reflection_is_not_a_vulnerability`, `test_json_response_is_not_xss_even_if_reflected`, `test_not_reflected_is_clean`, `test_high_and_low_together_report_high_overall`, `test_no_parameters_is_not_applicable`, `test_only_existing_parameters_from_links_are_tested`, `test_parametrized_url_limit`, `test_total_probe_cap`, `test_response_body_and_window_are_never_stored`, `test_budget_exhaustion_marks_params_not_measured`, `test_a2_over_a_real_socket_is_inert_and_detects_context` (127.0.0.1 server) |

Fixtures are in-test fake sites (`reflect_text`, `reflect_encoded`, `reflect_json`)
served through `tests/test_a0_family.py::PathSite` or a local `http.server`.

**Untested:** a correctly escaping server (which would be reported `high`), JavaScript
and comment contexts, non-UTF-8 pages, reflections beyond 64 KB, real vulnerable
applications.
