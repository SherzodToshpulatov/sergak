# A2.3 Open redirect signal

## A. Overview

| | |
|---|---|
| Check ID | `a2_3_open_redirect` |
| Class | `sergak_active/checks/a2_3.py::OpenRedirectCheck` |
| Measurement | `sergak_active/survey.py::_measure_redirects`, `::_measure_one_redirect`, `::_candidate_params` |
| Rules | `rules/__init__.py`: `OPEN_REDIRECT_PROBE_HOST`, `OPEN_REDIRECT_PROBES`, `REDIRECT_PARAMS`, `looks_like_url`, `is_redirect_param`, `location_points_to_probe`, `body_redirects_to_probe` |
| Category | Unvalidated redirect |
| CWE | CWE-601 |
| Status | Implemented; opt-in; signal-level |

**Purpose.** Detect parameters whose value controls the destination of a redirect to
an arbitrary external host.

**Threat model.** A trusted domain that redirects to an attacker-chosen site can be
abused in phishing links or to bypass redirect-URI allow-lists.

## B. Detection methodology

- **Inputs**: query parameters of URLs linked from the home page.
- **Candidate selection** (`is_redirect_param`): the lower-cased name is in
  `REDIRECT_PARAMS` (`next`, `url`, `redirect`, `redirect_url`, `redirecturl`,
  `return`, `returnurl`, `return_url`, `dest`, `destination`, `continue`, `r`, `u`,
  `redir`, `goto`, `target`, `to`) **or** the current value looks like a URL or path
  (`looks_like_url`: starts with `http://`, `https://`, `//` or `/`). At most 5
  (`MAX_REDIRECT_PARAMS`).
- **Method**: `GET`; the transport never follows the redirect (`request()`, not
  `fetch()`).
- **Payloads**: the parameter value is **replaced** by `https://sgk-probe.invalid`,
  then, if that did not give a server-side redirect, by `//sgk-probe.invalid`.
- **Response properties**: status, `Location` header, and the first 4096 bytes of the
  body.

### Signals

| Mechanism | Rule | Confidence |
|---|---|---|
| `location` | Status in {301, 302, 303, 307, 308} and `urlsplit(Location).hostname.lower() == "sgk-probe.invalid"` | `high`; stops testing this parameter |
| `meta_js` | First 4 KB contain `<meta http-equiv=refresh … sgk-probe.invalid` or `location.href/replace/assign` / `window.location` assignment containing `sgk-probe.invalid` | `medium`; the next payload is still tried in search of a `location` signal |

### Location parsing and host normalization

- Only the host component of `Location` is compared, lower-cased, by exact equality.
- A **relative** `Location` (for example `/login`) has no host and never matches; a
  redirect back to the site itself is not a signal
  (`tests/test_a2_redirect_traversal.py::test_own_domain_redirect_is_not_a_signal`).
- A protocol-relative `Location: //sgk-probe.invalid/…` matches.
- No further normalization: a trailing dot, backslash forms such as
  `https:\\sgk-probe.invalid`, or user-info tricks are not recognized.
- The probe host appearing in the path or query of `Location`
  (`https://site/?u=https://sgk-probe.invalid`) is correctly not a signal.

### Allow-list and scope behaviour

The scanner has no allow-list of acceptable redirect targets; any redirect to the probe
host is a signal. The probe host is never requested: the transport does not follow
redirects, and `sgk-probe.invalid` is outside every scope. The `.invalid` TLD is
reserved by RFC 2606 and cannot resolve
(`tests/test_a2_redirect_traversal.py::test_probe_domain_is_never_requested`).

## C. Payload engineering

| Payload | Purpose | Expected behaviour if vulnerable | Limitations | Impact |
|---|---|---|---|---|
| `https://sgk-probe.invalid` | Absolute URL to a host the scanner controls conceptually but that does not exist | 3xx with `Location: https://sgk-probe.invalid…` | Filters that only check for a scheme or for the site's own name as a prefix/suffix are not probed with bypass variants | Harmless; the browser-side redirect never happens because no browser is involved |
| `//sgk-probe.invalid` | Protocol-relative form, often missed by filters that only reject `http(s)://` | Same | Same | Harmless |

The value is replaced, so the application receives a syntactically valid URL that is
not its own.

## D. Detection algorithm

```text
candidates = first 5 (url, name) from extract_parametrized(...) where is_redirect_param(name, value)
for (url, name) in candidates:
    probe = RedirectProbe(url, name)
    for pv in ["https://sgk-probe.invalid", "//sgk-probe.invalid"]:
        ex = GET set_param(url, name, pv)                 # not followed
        if not ex.measured:
            missed = "<cause>: probe <n>/2 o'lchanmadi — <error>"; break
        if location_points_to_probe(ex.status, Location): probe = (location, high); break
        if no signal yet and body_redirects_to_probe(ex.body[:4096]): probe = (meta_js, medium)
    settle(probe, missed)          # D5: no signal + missed -> not_measured; a signal stands
evaluate: misconfigured if any signal; else not_applicable if no candidates; else not_measured if any probe not measured (D5); else ok
overall confidence: high if any location signal, else medium
```

## E. False positives and false negatives

**Why a signal is not automatically a vulnerability.** A redirect to an external host
may be intended (link-tracking endpoints, "leave site" pages, single sign-on
`continue` parameters that are later validated by the identity provider), may require
an authenticated session to be useful, or may only be reachable for logged-in users.
The check reports that the redirect destination is attacker-controllable, not that it
is exploitable in context.

**False positives:** a page that merely contains the probe host in a meta-refresh or
script that is never executed (for example in a commented-out block within the first
4 KB).

**False negatives:**

- Parameters whose name is not in the list and whose value does not look like a URL.
- Filters bypassable only with encodings, backslashes, `@`, whitespace or subdomain
  tricks: none of these variants is sent.
- Client-side redirects beyond the first 4 KB, or implemented in external scripts.
- Redirects that happen only after an intermediate in-scope redirect (not followed).
- POST-based or authenticated flows.

## F. Safety controls

| Control | Behaviour |
|---|---|
| Requests | ≤ 2 per candidate, ≤ 10 total |
| Redirects | Never followed; probe host never resolved or contacted |
| Scope, rate, timeout, retries | Scan-wide transport rules |
| Data handling | Only `mechanism` and `confidence` are stored; body discarded |
| State change | Value replaced in a GET request; no exclusion of state-changing endpoints |
| Server-side execution | None |

## G. Testing

| Test file | Tests |
|---|---|
| `tests/test_a2_redirect_traversal.py` | `test_location_to_probe_is_high_confidence`, `test_location_high_stops_after_first_probe`, `test_meta_refresh_to_probe_is_medium_confidence`, `test_js_redirect_to_probe_is_medium`, `test_own_domain_redirect_is_not_a_signal`, `test_ignored_parameter_is_not_a_signal`, `test_probe_domain_is_never_requested`, `test_redirect_candidate_selection`, `test_no_redirect_params_is_not_applicable`, `test_redirect_probe_has_no_body_field`, `test_a2_3_a2_4_over_a_real_socket` |

**Untested:** bypass encodings, trailing-dot hosts, redirect chains, real applications.
