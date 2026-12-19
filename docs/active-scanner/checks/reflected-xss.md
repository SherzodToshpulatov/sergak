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

**What the check actually establishes.** That an **alphanumeric** marker sent in a
parameter appears in a `text/html` response, and whether it appears inside a tag or
outside one. It does **not** test whether characters such as `<`, `>`, `"` or `'`
survive, so it cannot establish that markup can be injected (see section E).

## B. Detection methodology

- **Inputs tested**: query parameters of URLs found in `<a href>` links on the home
  page (`links.py::extract_parametrized`, ≤ 10 URLs, same origin and in scope). No
  parameter names are invented; forms, headers, cookies, path segments and fragments
  are not tested.
- **Candidate selection**: every parameter of every such URL, in document order,
  until 30 (URL, parameter) pairs (`survey.py::MAX_PARAM_PROBES`). Parameter names are
  deduplicated per URL (`links.py::query_params`).
- **HTTP method**: `GET` only.
- **Payload**: a fresh marker per request, `"sgk" + secrets.token_hex(4)`
  (e.g. `sgk4e6d9771`), which **replaces** the parameter's value
  (`links.py::set_param`). Other parameters keep their values.
- **Requests**: exactly one per (URL, parameter); redirects are not followed.
- **Response properties inspected**: the `Content-Type` media type and the first 64 KB
  of the body (`links.py::MAX_HTML_BYTES`), decoded as Latin-1.
- **Signal**: the marker occurs in a `text/html` response in context `html_text`
  (confidence `high`) or `attribute` (confidence `low`).

### Context classification (`rules/__init__.py::reflection_context`)

For each occurrence of the marker, `_classify_one` looks at 32 characters before and
after it (`CONTEXT_WINDOW`):

| Condition | Context | Confidence |
|---|---|---|
| In the preceding window the last `<` is after the last `>` (the marker is inside an open tag) | `attribute` | `low` |
| Otherwise, the preceding text ends with `&lt;`, `&gt;`, `&quot;`, `&#x27;`, `&#39;`, `&amp;`, or the following text starts with `&lt;`, `&gt;`, `&quot;`, `&#`, `&amp;` | `encoded` | none |
| Otherwise | `html_text` | `high` |
| Marker not found | `none` | none |
| Response is not `text/html` but the marker is present | `non_html` | none |

If the marker occurs several times, the most severe context wins
(`html_text` > `attribute` > `encoded` > `none`/`non_html`).

What the classifier does **not** have:

- **No JavaScript context.** A reflection inside `<script>` (for example
  `var a="sgk…";`) is classified `html_text` and reported with `high` confidence.
- **No distinction of attribute quoting, tag-name position, or comments.** Any
  position after an unclosed `<` is `attribute`, including `<!-- sgk… -->`.
- **No RCDATA/RAWTEXT handling.** Reflections in `<title>`, `<textarea>` or
  `<style>` are `html_text`.

These outcomes were verified by calling `reflection_context` directly.

## C. Payload engineering

| Payload family | Structure | Purpose | Expected behaviour | Limitations | Impact |
|---|---|---|---|---|---|
| Inert marker | `sgk` + 8 lowercase hex | Unique, greppable token that cannot be interpreted as markup or script | Appears verbatim if reflected | Carries no special characters, so it cannot reveal filtering or encoding of `< > " '` | Harmless; replaces one parameter value in one GET request |

`rules.is_inert_marker` and `tests/test_a2.py::test_marker_is_inert_alphanumeric_not_script`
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
        marker = "sgk" + random_hex(8)
        ex = transport.request("GET", set_param(url, name, marker))
        if not ex.measured:
            probes.append(not_measured(reason = ex.outcome))
            continue
        html = content_type(ex) == "text/html"
        ctx  = reflection_context(latin1(ex.body[:64 KB]), marker)
        if html:  context, confidence = ctx, {html_text: high, attribute: low}.get(ctx)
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

- **Properly escaped text reflections are reported as `high`.** A site that HTML-escapes
  user input still echoes an alphanumeric marker unchanged (`<h1>Results: sgk…</h1>`),
  which is classified `html_text`. The `encoded` class only applies when the page
  itself places entities directly next to the value
  (`tests/test_a2.py::reflect_encoded` constructs exactly that). The README phrase
  "unfiltered HTML text" (`filtrlanmagan HTML matnida`) therefore overstates what is
  measured; see [discrepancies.md](../discrepancies.md#d4-a21-high-confidence-does-not-test-filtering).
- Reflections inside comments are `attribute` (`low`).
- Reflections in RCDATA elements (`<title>`, `<textarea>`) are `html_text` (`high`).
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
| `tests/test_a2.py` | `test_marker_is_inert_alphanumeric_not_script`, `test_make_marker_matches_inert_pattern`, `test_unfiltered_html_text_is_high_confidence`, `test_escaped_attribute_is_low_confidence`, `test_encoded_reflection_is_not_a_vulnerability`, `test_json_response_is_not_xss_even_if_reflected`, `test_not_reflected_is_clean`, `test_high_and_low_together_report_high_overall`, `test_no_parameters_is_not_applicable`, `test_only_existing_parameters_from_links_are_tested`, `test_parametrized_url_limit`, `test_total_probe_cap`, `test_response_body_and_window_are_never_stored`, `test_budget_exhaustion_marks_params_not_measured`, `test_a2_over_a_real_socket_is_inert_and_detects_context` (127.0.0.1 server) |

Fixtures are in-test fake sites (`reflect_text`, `reflect_encoded`, `reflect_json`)
served through `tests/test_a0_family.py::PathSite` or a local `http.server`.

**Untested:** a correctly escaping server (which would be reported `high`), JavaScript
and comment contexts, non-UTF-8 pages, reflections beyond 64 KB, real vulnerable
applications.
