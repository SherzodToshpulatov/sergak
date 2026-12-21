# A2.4 Path traversal signal

## A. Overview

| | |
|---|---|
| Check ID | `a2_4_path_traversal` |
| Class | `sergak_active/checks/a2_4.py::PathTraversalCheck` |
| Measurement | `sergak_active/survey.py::_measure_traversal`, `::_measure_one_traversal`, `::_candidate_params` |
| Rules | `rules/__init__.py`: `FILE_PARAMS`, `looks_like_path`, `is_file_param`, `TRAVERSAL_PAYLOADS`, `TRAVERSAL_SIGNATURES`, `traversal_signature`, `FORBIDDEN_WRITE_TOKENS` |
| Category | Path traversal / local file read |
| CWE | CWE-22 |
| Status | Implemented; opt-in; signal-level |

**Purpose.** Detect parameters that are used as file paths without confining them to
an intended directory.

**Threat model.** An attacker reads arbitrary files readable by the web server process
(configuration, credentials, source code).

**What the check does.** It performs a **real file-read attempt** against two
well-known, normally non-secret system files (`/etc/passwd`, `C:\windows\win.ini`) and
looks for their characteristic format in the response.

## B. Detection methodology

- **Inputs**: query parameters of URLs linked from the home page.
- **Candidate selection** (`is_file_param`): the lower-cased name is in `FILE_PARAMS`
  (`file`, `path`, `page`, `doc`, `document`, `template`, `include`, `load`, `read`,
  `name`, `filename`, `pg`, `view`, `cat`) **or** the value looks like a path
  (`looks_like_path`: contains `/`, `\`, `..`, or ends in a 1–5 character extension).
  At most 5 (`MAX_TRAVERSAL_PARAMS`). Names such as `page`, `name`, `view` and `cat`
  make ordinary parameters (`page=2`, `name=John`) candidates.
- **Method**: `GET`, redirects not followed.
- **Mutation**: the value is **replaced** by each payload in turn; testing stops at the
  first signature match.
- **Response properties**: first 4096 bytes of the body (any status code).

### Signatures (`TRAVERSAL_SIGNATURES`)

| Name | Pattern | Meaning |
|---|---|---|
| `passwd` | a line matching `^[a-zA-Z_][\w.-]*:[x*!]?:\d+:\d+:[^:\n]*:` | Unix `/etc/passwd` entry format |
| `win_ini` | a line `[fonts]`, `[extensions]` or `[mci extensions]`, or the text `for 16-bit app support` | Windows `win.ini` |

A match yields confidence `high`. No other confidence level exists for this check.

## C. Payload engineering

Payloads as defined, and as sent on the wire after `urlencode`:

| Variant | Defined value | Sent in the query | Purpose |
|---|---|---|---|
| `linux` | `../../../../../../../../etc/passwd` | `..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd` | Plain relative traversal, eight levels (v2; four in v1) |
| `linux_encoded` | `%2e%2e%2f%2e%2e%2f%2e%2e%2…etc%2fpasswd` | `%252e%252e%252f%252e%252e%…c%252fpasswd` | After the server's normal single decoding the application receives the literal string `%2e%2e%2f…`; this only succeeds where the application decodes the value a **second** time |
| `windows` | `..\..\..\..\..\..\..\..\windows\win.ini` | `..%5C..%5C..%5C..%5C..%5C..%5C…ws%5Cwin.ini` | Backslash traversal for Windows hosts, eight levels |
| `nested_bypass` | `....//....//....//....//....//…//etc/passwd` | `....%2F%2F....%2F%2F....%2…etc%2Fpasswd` | Defeats filters that strip `../` once, eight levels |
| `linux_absolute` | `/etc/passwd` | `%2Fetc%2Fpasswd` | Absolute path (v2), for applications that open the value as given |

**Depth (v2, prereg §4.4).** Extra `../` at the filesystem root stay at the root on POSIX
systems, so depth 8 reaches `/` from any starting directory 1–8 levels deep; the value is
not tuned to a testbed target. The value **replaces** the parameter (`survey.py`,
`set_param(url, parameter, payload)`).

The name `linux_encoded` suggests a single-encoded payload; in practice it is a
double-encoding test ([discrepancies.md](../discrepancies.md#d7-a24-linux_encoded-is-sent-double-encoded)).
Verified by calling `links.set_param` directly.

**Harmlessness.** The payloads only name files to read. `FORBIDDEN_WRITE_TOKENS`
(`>`, `>>`, `|`, `;`, `&`, `` ` ``, `$(`, `rm `, `del `, `DROP`, `DELETE`, `PUT `,
`INSERT`, `UPDATE`, `wget`, `curl`, `chmod`, `mv `) never occur in them
(`tests/test_a2_redirect_traversal.py::test_traversal_payloads_are_read_only_no_write_tokens`).

**Intrusiveness.** On a vulnerable server the request **does read a system file**, and
the file content is transmitted to the scanner (up to 64 KB). It is not stored or
printed (section F), but it has crossed the network and may be logged by intermediaries
or the target. `passwd` exposes account names; `win.ini` is not sensitive.

## D. Detection algorithm

```text
candidates = first 5 (url, name) where is_file_param(name, value)
for (url, name) in candidates:
    probe = TraversalProbe(url, name)
    for variant, payload in TRAVERSAL_PAYLOADS:          # linux, linux_encoded, windows, nested_bypass (depth 8), linux_absolute
        ex = GET set_param(url, name, payload)
        if not ex.measured:
            missed = "<cause>: payload (<variant>) o'lchanmadi — <error>"; break
        sig = traversal_signature(ex.body[:4096])        # returns "passwd", "win_ini" or None
        if sig: probe = matched(sig, confidence=high); break
    settle(probe, missed)          # D5: no match + missed -> not_measured
evaluate: misconfigured if any signal; else not_applicable if no candidates; else not_measured if any probe not measured (D5); else ok
```

## E. False positives and false negatives

**False positives:**

- A page that legitimately shows text in `passwd` format (documentation, a tutorial)
  or a `win.ini`-like section within its first 4 KB, regardless of the payload.
- A response that reflects the payload is **not** a signal unless the file format
  itself appears (`test_reflected_payload_without_file_read_is_not_a_signal`).

**False negatives:**

- Starting directories deeper than eight levels (v1: four).
- Applications that append an extension (`include($page . ".php")`) or require a
  prefix; no null-byte or other encoding variants are sent. Only one absolute path
  (Linux) is sent.
- Files whose content appears after the first 4 KB of the response (signature window
  unchanged in v2; [discrepancies.md](../discrepancies.md#d14-a24-signature-window-is-the-first-4-kb)).
- Non-Linux, non-Windows systems, containers without `/etc/passwd` entries in the
  expected format, or sandboxes that deny access to those two files but not to others.
- Parameters not selected by the name/value heuristic, or beyond the first five.

**Cannot conclude:** timeouts, budget exhaustion, blocks.

## F. Safety controls

| Control | Behaviour |
|---|---|
| Requests | ≤ 5 per candidate, ≤ 25 total (v2) |
| Scope, redirects, rate, timeout, retries | Scan-wide transport rules; redirects not followed |
| Response size | ≤ 64 KB read; signature searched in the first 4 KB |
| File content | Never stored or printed: only `matched` (bool) and the signature name (`TraversalProbe`); the body is dropped when the probe function returns (`test_file_content_is_never_stored`, `test_traversal_probe_has_no_body_field`) |
| State change | Read-only payloads; value replaced in a GET request |
| Server-side behaviour | A vulnerable server opens and reads a system file |

The module docstring of `a2_4.py` states that the `passwd` signature is reliable
evidence only in a laboratory; on a production site the result stays a signal.

## G. Testing

| Test file | Tests |
|---|---|
| `tests/test_a2_redirect_traversal.py` | `test_passwd_signature_is_high_confidence`, `test_win_ini_signature_is_high`, `test_nested_bypass_payload_finds_it`, `test_no_signature_is_not_a_signal`, `test_404_is_not_a_signal`, `test_reflected_payload_without_file_read_is_not_a_signal`, `test_traversal_candidate_selection`, `test_file_content_is_never_stored`, `test_traversal_probe_has_no_body_field`, `test_traversal_payloads_are_read_only_no_write_tokens`, `test_a2_3_a2_4_over_a_real_socket` |

**Untested:** the double-encoding behaviour of `linux_encoded`, deep web roots, real
vulnerable applications.
