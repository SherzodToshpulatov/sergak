# Input discovery and payload engineering

This document describes where the active scanner gets its inputs, how it mutates
them, and every payload it can send.

## 1. Discovery

### 1.1 Source document

All discovery uses **one document**: the body of the final home page `v0`, obtained by
`ActiveTransport.fetch("GET", target.start_url)` (redirects followed within scope).
Inner pages are fetched for A0.2 but **not parsed for further links or parameters**
(crawl depth 1, decision AD-12).

### 1.2 Parser

`links.py::_Anchors` (a `html.parser.HTMLParser` subclass) collects `href` values of
`<a>` elements and the first `<base href>`. Nothing else is read: no `<form>`,
`<script>`, `<link>`, `<img>`, `<iframe>`, no inline JavaScript, no sitemap, no
`robots.txt` (`tests/test_links.py::test_only_anchors_no_javascript_no_forms`).
Only the first 64 KB of the body are decoded (UTF-8, invalid bytes replaced). Broken
HTML does not abort parsing; links found so far are kept.

### 1.3 Inner paths (A0.2, A0.4, A1.4) — `extract_paths`

1. Resolve each `href` against `<base href>` (if present) or the page URL.
2. Keep only `http`/`https` URLs whose origin (scheme, host, port) equals the home
   page's and whose host is in scope.
3. Remove query and fragment.
4. Skip the home page path itself, duplicate paths, and paths ending in a static
   extension (`STATIC_EXTENSIONS`: stylesheets, scripts, images, fonts, documents,
   archives, media).
5. Return at most 20 URLs (`MAX_PATHS`) in document order.

### 1.4 Parameterized URLs (A2) — `extract_parametrized`

1. Resolve each `href` as above.
2. Keep only URLs **with** a non-empty query that `parse_qsl(keep_blank_values=True)`
   can parse.
3. Same-origin and in-scope only; skip static-file paths (a cache-busting
   `style.css?v=3` is not tested).
4. Deduplicate by the full URL including the query; remove the fragment.
5. Return at most 10 URLs (`MAX_PARAM_URLS`) in document order.

### 1.5 Parameters

`links.py::query_params(url)` returns the parameter **names** of a URL in order,
without duplicates. The scanner **never invents parameter names** (decision AD-17):
only names present in the site's own links are tested. GET forms, POST forms, JSON
APIs, path parameters, headers and cookies are not discovered (`NOT IMPLEMENTED`).

### 1.6 Candidate selection per check

| Check | Selection | Limit | Function |
|---|---|---|---|
| A2.1 | All parameters | 30 (URL, parameter) pairs | `survey.py::_measure_params` |
| A2.2 | All parameters | first 5 | `survey.py::_measure_sqli` |
| A2.3 | Name in `REDIRECT_PARAMS` or value starts with `http://`, `https://`, `//`, `/` | 5 | `rules.is_redirect_param` |
| A2.4 | Name in `FILE_PARAMS` or value contains `/`, `\`, `..`, or has a short extension | 5 | `rules.is_file_param` |
| A2.5 | Name in `CMD_PARAMS` or value matches `^[\w.\-/]{1,64}$` | 5 | `rules.is_cmd_param` |

The A2.5 value rule matches nearly any single-token value (`q=salom`, `id=5`,
`lang=uz`), so A2.5 effectively tests the first five simple-valued parameters.

### 1.7 Filtering that does not exist

- Sensitive parameter names (`token`, `csrf`, `session`, `auth`, `password`, …):
  `NOT IMPLEMENTED` — they are mutated like any other parameter.
- State-changing endpoints (logout, delete, unsubscribe): `NOT IMPLEMENTED`.

## 2. Mutation and request construction

### 2.1 `links.py::set_param(url, name, value)`

```python
pairs = [(k, value if k == name else v) for k, v in parse_qsl(query, keep_blank_values=True)]
return urlunsplit((scheme, netloc, path or "/", urlencode(pairs), ""))
```

Consequences, verified by calling the function:

| Aspect | Behaviour |
|---|---|
| Duplicate parameter names | **Every** occurrence of the name is replaced (`?x=1&x=2` → `?x=M&x=M`) |
| Other parameters | Kept with their values and order, but **re-encoded** (`%20` becomes `+`) |
| Fragment | Removed |
| Encoding | `urlencode` uses `quote_plus` with UTF-8: reserved characters are percent-encoded, spaces become `+` |
| Original values | `parse_qsl` decodes them first; non-UTF-8 byte sequences are replaced, so such values are altered |

### 2.2 Replace versus append

| Check | Strategy | Example (`id=5`) |
|---|---|---|
| A2.1 | Replace | `id=sgk4e6d9771` |
| A2.2 | Append to original value | `id=5%27` |
| A2.3 | Replace | `next=https%3A%2F%2Fsgk-probe.invalid` |
| A2.4 | Replace | `file=..%2F..%2F..%2F..%2Fetc%2Fpasswd` |
| A2.5 | Append | `host=127.0.0.1%3Bsleep+3` |

### 2.3 Request

Each mutated URL is sent by `ActiveTransport.request("GET", url)`: no body, fixed
headers (`Host`, `User-Agent`, `Accept`, `Accept-Encoding: identity`,
`Connection: close`), no cookies, redirects not followed. See
[architecture.md](architecture.md#7-how-http-requests-are-constructed).

### 2.4 Size

The longest payload is the `linux_encoded` traversal string (48 characters before
encoding, 74 after). No maximum URL length is enforced by the scanner; the final URL
length is the original URL length plus the encoded payload.

## 3. Payload catalogue

| Check | Variant | Payload as defined | Purpose | Classification |
|---|---|---|---|---|
| A2.1 | marker | `sgk` + 8 hex + `<>"'` (random per request; v2) | Detect reflection, its context and whether the decisive metacharacter comes back raw | Harmless: forms no tag, attribute or script |
| A2.2 | error | `'` | Break a single-quoted literal | Low impact |
| A2.2 | error | `"` (only if `'` gave no signature) | Break a double-quoted literal | Low impact |
| A2.2 | boolean true | `' AND '1'='1` | Always-true condition (F3: `AND`) | Low impact: applies only to rows the original value selects |
| A2.2 | boolean false | `' AND '1'='2` | Always-false condition | Low impact |
| A2.2 | time | `' AND SLEEP(3)-- -` | MySQL delay (F3: `AND`) | Low impact: sleeps only for rows the original value selects |
| A2.2 | time | `' AND pg_sleep(3)-- -` | PostgreSQL delay (F3: `AND`) | Low impact: sleeps only for rows the original value selects |
| A2.2 | time | `'; WAITFOR DELAY '0:0:3'-- -` | SQL Server delay (stacked statement) | Intrusive (executes a second statement) |
| A2.3 | absolute | `https://sgk-probe.invalid` | Server-side redirect to a foreign host | Harmless |
| A2.3 | protocol-relative | `//sgk-probe.invalid` | Same, filter variant | Harmless |
| A2.4 | linux | `../../../../../../../../etc/passwd` (depth 8, v2) | Relative traversal | Intrusive (reads a file on vulnerable hosts) |
| A2.4 | linux_encoded | `%2e%2e%2f…etc%2fpasswd` (double-encoded on the wire) | Double-decoding traversal | Intrusive |
| A2.4 | windows | `..\..\..\..\..\..\..\..\windows\win.ini` (depth 8) | Backslash traversal | Intrusive |
| A2.4 | nested_bypass | `....//....//....//....//....//....//....//....//etc/passwd` (depth 8) | Bypass single-pass `../` stripping | Intrusive |
| A2.4 | linux_absolute | `/etc/passwd` (v2) | Absolute path, for applications that open the value as given | Intrusive (reads a file on vulnerable hosts) |
| A2.5 | semicolon | `;sleep 3` | Shell separator | **Intrusive (executes `sleep` on vulnerable hosts)** |
| A2.5 | pipe | `\|sleep 3` | Pipe | Intrusive |
| A2.5 | subshell | `$(sleep 3)` | Command substitution | Intrusive |
| A2.5 | backtick | `` `sleep 3` `` | Command substitution | Intrusive |
| A2.5 | background | `& sleep 3` | Background/separator | Intrusive |
| A2.5 | windows_timeout | `& timeout /t 3 /nobreak` | cmd.exe delay | Intrusive |

The two unused boolean entries `') AND ('1'='1` and `') AND ('1'='2` are defined in
`BOOLEAN_TRUE`/`BOOLEAN_FALSE` but never sent (`survey.py` uses index 0 only).

Non-A2 requests that use unusual paths (not payloads in parameters):

| Check | Path | Purpose |
|---|---|---|
| A0.3 | `/sergak-<16 hex>` | Guaranteed non-existent path |
| A1.5 | `/%ff` | Invalid percent-encoding to trigger an error page |
| A1.2 | `Origin: https://probe.sergak.invalid` header | Foreign origin for CORS |

## 4. Payload safety invariants pinned by tests

| Invariant | Test |
|---|---|
| Marker is exactly `sgk` + 8 hex + `<>"'` and forms no tag, attribute or script | `tests/test_a2.py::test_marker_is_inert_not_markup` |
| No `UNION`, `SELECT`, `DROP`, `UPDATE`, `INSERT`, `DELETE`, `ALTER`, `TRUNCATE`, `EXEC`, `INTO`, `OUTFILE`, `LOAD_FILE` in sent SQL payloads | `tests/test_a2_sqli.py::test_no_forbidden_sql_keywords_are_ever_sent` |
| Sleep ≤ 3 s | `tests/test_a2_sqli.py::test_sleep_never_exceeds_three_seconds`, `tests/test_a2_cmdinj.py::test_sleep_never_exceeds_three_seconds` |
| Traversal payloads contain no write/exec tokens | `tests/test_a2_redirect_traversal.py::test_traversal_payloads_are_read_only_no_write_tokens` |
| Command payloads only `sleep`/`timeout`, no `ping`, no other command | `tests/test_a2_cmdinj.py::test_only_sleep_timeout_payloads_no_other_command`, `::test_ping_is_never_used` |
| Probe domain never requested | `tests/test_a2_redirect_traversal.py::test_probe_domain_is_never_requested` |

## 5. Blind spots

- Parameters reachable only through forms, JavaScript, inner pages, sitemaps or APIs.
- Parameters beyond the per-check limits or beyond the first 10 parameterized URLs.
- Contexts not covered by the payload sets (numeric SQL, double-quoted SQL, JavaScript
  string contexts for XSS, filters requiring encoding variants).
- Applications that reject the request because a value was re-encoded or because a
  parameter appears with a changed value (signed URLs, HMAC-protected queries).
