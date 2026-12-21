# Safety and authorization

This document lists the protections that the code enforces, the protections it does
not have, and a threat model. A protection is described as existing only if code
enforces it; recommendations are labelled as such.

## 1. Authorization model

| Aspect | Implementation | Reference |
|---|---|---|
| Explicit consent | Required on every run. Granted by `--i-understand` or by typing `ha` at an interactive prompt. A non-interactive stdin without the flag means no consent (exit 3) | `cli.py::has_consent`, `::ask_on_terminal`; `tests/test_cli.py::test_non_interactive_stdin_is_not_consent` |
| Warning | Printed to stderr on every run before any network access | `cli.py::WARNING` |
| Extra warning for payloads | Printed when `--active-vuln` is given | `cli.py::VULN_WARNING` |
| Dedicated flag for vulnerability checks | `--active-vuln` (default off). Without it no A2 request is sent | `cli.py::run_active`; `tests/test_a2.py::test_cli_without_flag_skips_a2_but_keeps_a0_a1` |
| Two-flag rule for A2 (AD-18) | **Not enforced as documented.** Interactive `ha` replaces `--i-understand`, so `--active-vuln` + `ha` runs A2 | Verified by running `run_active(active_vuln=True, i_understand=False, confirm=lambda: True)`: 4 marker requests were sent. See [discrepancies.md](discrepancies.md#d1-a2-opt-in-does-not-strictly-require---i-understand) |
| Authorization file, token, signed scope, proof of domain ownership | `NOT IMPLEMENTED` — deliberately (decision AD-2: local CLI; `--scope` is the technical boundary) | `review/DECISIONS.md` entry 69 |
| Consent persistence or audit log | `NOT IMPLEMENTED`; consent is not stored | `cli.py::has_consent` |
| Identification towards the target | `User-Agent: Sergak-Active/<version> (+https://sergak.dev/scanner)`; the `/scanner` page explains the tool to site owners | `transport.py::USER_AGENT` |

**The tool cannot verify that the operator is authorized.** Consent is a declaration
by the operator.

## 2. The active scanner is excluded from the server

The hosted API and worker run passive scans only. Three independent mechanisms keep
the plugin out of the server:

- `api/sergak_api/passive.py::assert_passive` — called at API and worker start-up;
  raises `PolicyViolation` if any active check is registered.
- `api/sergak_api/passive.py::check_image` — fails if `sergak_active` is importable,
  if any `sergak.checks` entry point exists, or if `assert_passive` fails. Run in the
  Docker build (`Dockerfile`: `RUN sergak-api check-image`) and in the release phase.
- CI job that installs the plugin next to the API and asserts that `check-image`
  returns 1 and that the API and worker refuse to start
  (`.github/workflows/tests.yml`; `sergak-active/tests/test_server_guard.py`).

There is no API endpoint that accepts or triggers an active scan.

## 3. Scope

| Rule | Implementation |
|---|---|
| Mandatory | `--scope` is a required argument |
| Explicit hosts | `example.uz` does **not** include `www.example.uz` or subdomains (`scope.py::Scope.in_scope`) |
| Wildcards | `*.example.uz` matches exactly one additional label; not the apex, not deeper levels |
| Wildcard restrictions | Rejected on IP addresses and on public suffixes such as `*.uz` (`publicsuffixlist`) |
| Entry syntax | Host only; a scheme, path, query, user-info or port is a `ScopeError`; one bad entry rejects the whole scope |
| Target membership | The target host must be in scope before any network access (`cli.py::prepare`) |
| Per-request enforcement | Every request is checked again in `ActiveTransport._attempt`; out-of-scope requests are journalled as `out_of_scope` and never sent |
| Host normalization | `scope.py::normalize_host` uses the same rules as `sergak/target.py::parse` (lower case, IDNA, no trailing dot, canonical IP) |

## 4. Network safety

### Ports

Allowed ports are 80, 443 and the target's explicit port, if any
(`cli.py::build_transport`). Other ports are refused with outcome `port_policy`,
including in redirect locations.

### Private and special addresses

`scope.py::ScopeGate._resolve` checks **every** address returned by the resolver with
the core definition `sergak/collectors/netguard.py::is_forbidden_ip` (private,
loopback, link-local, reserved, multicast, unspecified). Any match raises
`PrivateAddressBlocked` and the scan does not start (exit 2), unless
`--allow-private` is given. IP-literal targets are checked the same way. Hosts matched
by a wildcard are checked when first used; a blocked host then becomes a measurement
error for that request.

`--allow-private` disables this check for all hosts of the scan.

### DNS rebinding

Each host is resolved **once** (`ScopeGate.pin`), and the first address (IPv4 first,
`resolver.py::system_resolver`) is pinned for the whole scan. The transport connects
to the pinned IP literal (`transport.py::pinned_connect` asserts the address is an IP)
and never resolves host names; TLS SNI and certificate validation use the host name.
A DNS answer that changes during the scan is ignored
(`tests/test_scope_gate.py::test_pin_resolves_once_and_survives_dns_change`,
`tests/test_transport.py::test_never_resolves_again_even_if_dns_changes`,
`tests/test_transport_localhost.py::test_connects_only_to_pinned_ip_and_never_resolves_host_name`).

### Redirects

- `ActiveTransport.request` never follows redirects.
- `ActiveTransport.fetch`, used only for the home page, follows at most 5 redirects,
  each subject to scope, port and scheme checks; a redirect out of scope, to a
  non-HTTP scheme, or to a disallowed port is not followed and the measurement is
  `not_measured`.
- Every other measurement records a redirect's target and whether it is in scope, but
  does not follow it. An out-of-scope redirect marks the scan incomplete.

### Cross-origin behaviour

- Discovery keeps only links with the home page's exact origin (scheme, host, port)
  and an in-scope host (`links.py::extract_paths`, `::extract_parametrized`).
- A1.2 sends a foreign `Origin` header but no credentials and no preflight.
- A2.3 uses the non-resolvable host `sgk-probe.invalid`; it is never contacted.

### TLS

Certificates are verified with the `certifi` trust store (`transport.py::default_ssl_context`).
TLS failures are measurement errors (`tls_error`), never findings. There is no option
to disable verification.

## 5. Load limits

| Limit | Default | Maximum | Enforcement |
|---|---|---|---|
| Rate | 2 requests/s | 5 | Wait from the **end** of the previous request (`_attempt`) |
| Parallelism | 1 | 1 | `threading.Lock` around each request |
| Budget | 150 requests | 500 | Every sent attempt counts, including redirect hops and 429/503 retries; unsent attempts do not |
| Timeout per request | 10 s | 30 s | Socket timeout plus a total deadline checked between reads |
| Response body | 64 KB | 64 KB | Reading stops at the cap |
| Redirect hops (`fetch`) | 5 | 5 | `MAX_REDIRECTS` |

Out-of-range flag values are rejected, not clamped (`validate_limits`).

### Automatic stop conditions (`ActiveTransport._attempt`)

| Condition | Outcome | Effect |
|---|---|---|
| Known WAF/challenge signature (Cloudflare `cf-mitigated: challenge` or challenge page, AWS WAF header, Sucuri, Incapsula) | `blocked` | Scan halted |
| 429 or 503 | wait `Retry-After` (default 30 s) and retry | Third consecutive throttle, or `Retry-After` > 120 s → halted (`throttled`) |
| Five consecutive 403 responses | `blocked` | Halted; A1.3/A1.4 requests with `forbidden_ok=True` do not count |
| Budget reached | `budget_exhausted` | Halted; later requests are journalled but not sent |

Halting is a measurement outcome: affected checks become `not_measured` and the scan
is incomplete; it is never reported as a vulnerability.

### Cancellation

`Ctrl+C` (`KeyboardInterrupt`) halts the transport, prints the results collected so
far with every measured finding downgraded to `not_measured`, and exits with 130
(`cli.py::run_active`, `transport.py::collecting`). No handler exists for `SIGTERM`
or other signals (`NOT IMPLEMENTED`). A server-side query or process started by a
payload is not cancelled.

## 6. Request content restrictions

- Methods: `GET`, `HEAD`, `OPTIONS` only (`ALLOWED_METHODS`); others raise `ValueError`.
- No request bodies.
- No caller-supplied headers except a validated `Origin`.
- No cookies, no authentication, no session handling.
- POST forms: never submitted; forms are not even parsed (`NOT IMPLEMENTED`; the
  `--allow-forms` option from AD-11/AD-17 is `PLANNED`).

## 7. Endpoint and parameter exclusions

| Protection | Status |
|---|---|
| Excluding sensitive parameters (`token`, `csrf`, `session`, `password`, `key`, …) from mutation | `NOT IMPLEMENTED` — every discovered parameter is a candidate |
| Excluding state-changing GET endpoints (`/logout`, `/delete`, `?action=remove`, …) | `NOT IMPLEMENTED` |
| Excluding `logout` links from A0.2 crawling | `NOT IMPLEMENTED` — A0.2 requests up to 20 linked paths |
| Detecting idempotency | `NOT IMPLEMENTED` |

Consequences: A0.2 follows ordinary links, so a GET-based logout or delete link on the
home page is requested. With `--active-vuln`, A2 payloads (including the SQL always-true
`AND` condition) are sent to such endpoints' parameters.

## 8. Sensitive data handling

| Data | Stored in the output? |
|---|---|
| Response bodies | No (AD-7). Only signature names, enums, booleans, sizes and timings |
| Text around an XSS marker, SQL error text, file contents, command output | No |
| Cookie values | No; only cookie names (A0.5) |
| Response headers | Only the seven security headers (A0), `Allow` methods (A1.1), ACAO/ACAC values (A1.2), and `Location` for redirects |
| **Request URLs, including original query values from the site's links and the payloads** | **Yes**, in `active.probes[].url`, in `survey.*.url`, and in `observed`/`issues` strings. No masking (`NOT IMPLEMENTED`) |
| Pinned IP addresses | Yes, in `active.scope.pinned` |
| Logs | The plugin uses no logging framework; status messages go to stdout/stderr. Nothing is written to disk (`tests/test_cli.py::test_nothing_is_stored_on_disk`) |

If links on the home page carry tokens or personal data in their query strings, those
values appear in the report. Treat reports as potentially sensitive.

## 9. Threat model

| # | Threat | Existing mitigation | Remaining risk |
|---|---|---|---|
| 1 | Accidental scanning of unauthorized targets | Mandatory explicit scope; target must be in scope; no implied `www`/subdomains; wildcard restrictions; warning and consent each run; A2 off by default | Consent is self-declared; typing `ha` enables A2 without `--i-understand`; nothing checks ownership |
| 2 | SSRF through attacker-controlled URLs (links, redirects on the target) | Only same-origin, in-scope links are used; every request is scope- and port-checked; redirects are not followed except within scope on the home page; private addresses refused by default | With `--allow-private`, an in-scope host name that resolves to an internal address is reachable by design. A target could make the server itself fetch URLs derived from A2 values (for example an A2.3 parameter used server-side); the probe host does not resolve, but other parameters' values are not controlled |
| 3 | DNS rebinding | One resolution per host, pinned IP, no re-resolution, all returned addresses checked | Wildcard hosts are resolved at first use, which may be mid-scan; still once only |
| 4 | Redirect-based scope escape | `request()` never follows; `fetch()` follows in scope only, ≤ 5 hops, allowed ports and schemes | None identified in code |
| 5 | Excessive request generation | Rate cap 5/s, parallelism 1, budget cap 500, timeout cap 30 s, throttling and block detection | Time-based payloads keep server resources busy (see 6); 429/503 retries consume budget but are capped |
| 6 | Unexpected server-side execution | Payload sets exclude data-extracting SQL keywords, write tokens, and non-delay shell commands; delays ≤ 3 s | A2.5 executes `sleep`/`timeout` on vulnerable hosts; SQL time conditions (`AND` since F3) sleep about 3 s per row the original value selects; server-side work is not cancelled when the scanner times out |
| 7 | Sensitive information exposure | Bodies, file contents, cookie values and error texts are not stored | Query values and payloads in URLs are stored unmasked; file contents and error pages transit the network and memory |
| 8 | Scanning state-changing endpoints | Only GET/HEAD/OPTIONS; no bodies; no forms | GET endpoints with side effects are not excluded; A2 mutates their parameters; since F3 the always-true condition uses `AND` and no longer broadens an UPDATE/DELETE, but it still runs on the rows the original value selects |
| 9 | Malicious or compromised target | Body cap 64 KB; total deadline; TLS verification; static HTML parsing without JavaScript; analysis on prefixes only; output contains no raw bodies. The frontend viewer renders values as text (`frontend/src/pages/LocalReport.jsx`) | A target can feed misleading responses (fake signatures, delays) to cause false signals or false negatives; strings from the target (URLs, `Location`, header values) appear in the report and in terminal output without control-character filtering in the CLI |

## 10. Operator recommendations

These are recommendations, not enforced behaviour:

- Run A2 only against systems you own or have written permission to test, preferably
  a non-production instance.
- Prefer `--i-understand` in scripts to make consent explicit in command history.
- Review the home page's links for state-changing GET endpoints before using
  `--active-vuln`.
- Use `--budget 500` when A2 is enabled; the default 150 is not sufficient for the
  worst case (see [limitations.md](limitations.md)).
- Treat JSON reports as sensitive because they contain full request URLs.
