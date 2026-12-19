# Execution flow

This document traces one `sergak active` run from the command line to the output.
Each step lists the responsible code, its input and output, possible errors and the
security consideration it addresses. The interactive mode
(`sergak_active/interactive.py::run`, see
[configuration.md](configuration.md#11-interactive-mode-plugin-0120-decisions-entry-99))
only builds the argument list before this flow; the flow itself is unchanged. Steps that do not exist in the implementation
are listed at the end.

## 1. Sequence overview

```mermaid
sequenceDiagram
    actor U as Operator
    participant C as sergak/cli.py main
    participant R as sergak/registry.py
    participant P as sergak_active/cli.py run_active
    participant G as scope.py ScopeGate
    participant T as transport.py ActiveTransport
    participant S as Target web server
    participant V as survey.py collect
    participant K as check evaluate methods
    U->>C: sergak active URL --scope HOSTS [flags]
    C->>C: argparse
    C->>R: Engine(PASSIVE, ACTIVE).checks() loads entry points
    R-->>C: active checks registered
    C->>P: run_active(args)
    P->>P: prepare: Scope.parse, target.parse, in_scope (offline)
    P->>U: warning on stderr, consent prompt unless --i-understand
    U-->>P: consent
    P->>P: validate_limits(rate, budget, timeout)
    P->>G: ScopeGate.start(target.host)
    G->>G: resolve target and exact scope hosts once, check private IPs, pin
    G-->>P: pinned host to IP map
    P->>T: ActiveTransport(gate, rate, budget, timeout, ports)
    P->>T: A0.1 measure: GET each host variant
    T->>S: GET to pinned IP
    S-->>T: response
    P->>V: collect(transport, target, survey, active_vuln)
    V->>T: fetch home page, error page, inner paths, A1 probes
    opt only with the active-vuln flag
        V->>T: A2.1 to A2.5 payload requests
    end
    T->>S: each request after scope, port, pin, budget, rate checks
    S-->>T: responses
    V-->>P: Survey metadata (no bodies)
    P->>T: evidence() journal and budget
    P->>K: evaluate(variants) and evaluate(survey)
    K-->>P: Finding objects
    P->>P: coverage.for_survey: T_cov page
    P->>U: table or JSON on stdout, exit code
```

## 2. Steps

### Step 1 — Invocation and argument parsing

| | |
|---|---|
| Code | `sergak/cli.py::main` (subparser `active`), `sergak/cli.py::_cmd_active` |
| Input | `argv`: `url`, `--scope`, `--i-understand`, `--allow-private`, `--rate`, `--budget`, `--timeout`, `--json`, `--active-vuln` |
| Output | `argparse.Namespace`; `_cmd_active` hands it to the plugin's `run_active` |
| Errors | Missing `--scope` → argparse error (exit 2). Plugin not installed → message and exit 3. |
| Security | The core never imports the plugin by name; control passes through the entry point only. |

`_cmd_active` builds `Engine(allowed_phases={Phase.PASSIVE, Phase.ACTIVE})` only to
check that at least one active check is registered, then calls the first plugin
object that has a callable `run_active`.

### Step 2 — Configuration loading

There is **no configuration file and no environment variable** for the active
scanner. `sergak/cli.py::main` calls `config.load()` only for the `passive`
command. All settings come from command-line flags; unspecified limits use the
constants in `transport.py` (see [configuration.md](configuration.md)).

### Step 3 — Scope and target validation (offline)

| | |
|---|---|
| Code | `sergak_active/cli.py::prepare`, `scope.py::Scope.parse`, `scope.py::normalize_host`, `sergak/target.py::parse` |
| Input | `args.scope`, `args.url` |
| Output | `Scope(hosts, wildcards)`, `Target(requested, start_url, host, port, is_ip, ...)` |
| Errors | `ScopeError` (empty entry, scheme/path/port in an entry, invalid wildcard, wildcard on an IP or on a public suffix), `InvalidTarget`, `OutOfScope` → `Refused` → exit 2 |
| Security | No network access before consent. `www.` and subdomains are never implied. A wildcard covers exactly one label and is rejected on public suffixes such as `uz` (`publicsuffixlist`). |

### Step 4 — Warning and consent

| | |
|---|---|
| Code | `cli.py::run_active`, `cli.py::has_consent`, `cli.py::ask_on_terminal` |
| Input | `args.i_understand`, interactive stdin |
| Output | Proceed, or exit 3 with "Rozilik berilmadi" |
| Errors | None; a non-TTY stdin without `--i-understand` counts as no consent |
| Security | The warning (`WARNING`) is printed on every run; with `--active-vuln` an extra notice (`VULN_WARNING`) is printed. Consent is not stored anywhere. |

Consent is granted if `--i-understand` is given **or** the operator types `ha` at
the prompt. This also applies to A2: see [discrepancies.md](discrepancies.md#d1-a2-opt-in-does-not-strictly-require---i-understand).

### Step 5 — Limit validation

| | |
|---|---|
| Code | `transport.py::validate_limits` (called from `cli.py::build_transport`) |
| Input | `--rate`, `--budget`, `--timeout` (or `None`) |
| Output | `(rate, budget, timeout)` with defaults 2.0 / 150 / 10.0 |
| Errors | Out-of-range values raise `ValueError` → `Refused` → exit 2. Values are **rejected, not clamped**. |
| Security | Hard caps: 5 requests/s, 500 requests, 30 s per request. |

### Step 6 — DNS resolution, private-address policy and IP pinning

| | |
|---|---|
| Code | `scope.py::ScopeGate.start`, `::pin`, `::_resolve`; `resolver.py::system_resolver`; `sergak/collectors/ratelimit.py::resolve_ips`; `sergak/collectors/netguard.py::is_forbidden_ip` |
| Input | Target host, exact scope hosts |
| Output | `{host: ip}` printed as `mahkamlandi: host -> ip` |
| Errors | `ResolutionError` (no address, resolver exception, invalid address), `PrivateAddressBlocked` → exit 2 |
| Security | Each host is resolved **once**; the first address (IPv4 preferred) is pinned for the whole scan. **All** returned addresses are checked against `is_forbidden_ip` unless `--allow-private`. IP literals are not resolved but the same policy applies. Wildcard hosts are resolved lazily on first use, with the same checks. |

After pinning, `ActiveTransport` is created with `allowed_ports = (80, 443)` plus the
target's explicit port, if any.

### Step 7 — A0.1 host-variant measurement

| | |
|---|---|
| Code | `checks/a0_1.py::HeaderConsistencyCheck.measure`, `::variant_urls`, `::measure_variant` |
| Input | `Target` |
| Output | `list[Variant]` |
| Requests | One `GET /` per in-scope variant: up to 4 (`https`/`http` × apex/`www`) on standard ports, 2 on an explicit port, 1 for an IP target. Out-of-scope variants are recorded without sending. Redirects are not followed. |

### Step 8 — Survey: home page, discovery, A0 and A1 measurements

`survey.py::collect(transport, target, survey, active_vuln)`; requests in this
exact order (`tests/test_a0_family.py::test_order_home_error_then_each_path_https_before_http`):

| # | Measurement | Function | Requests (max) |
|---|---|---|---|
| 1 | Home page `v0`, redirects followed within scope (`fetch`, ≤ 5 hops) | `transport.fetch("GET", target.start_url)` | 6 |
| 2 | Error page `<origin>/sergak-<16 hex>` | `_measure(ERROR, ...)` | 1 |
| 3 | Inner paths from home HTML (≤ 20), each on the v0 origin, then its `http://` variant (HTTPS standard-port sites only) | `extract_paths`, `_measure(INNER, ...)`, `_measure_http` | 40 |
| 4 | A1.1 `OPTIONS v0`; A1.2 `GET v0` with `Origin: https://probe.sergak.invalid` | `_measure_options`, `_measure_cors` | 2 |
| 5 | A1.5 `GET <origin>/%ff` | `_measure_verbose_error` | 1 |
| 6 | A1.4 parent directories of collected paths (≤ 10), reusing already-fetched pages | `_measure_dirs` | 10 |
| 7 | A1.3 fixed file list (14 + `/.well-known/security.txt`) | `_measure_files` | 15 |

If the home page is not measured or is not 2xx, `collect` returns early and all
later stages remain `None`; the checks then report `not_measured` or
`not_applicable` through `survey.no_baseline`.

Maximum for A0 + A1: 4 + 6 + 1 + 40 + 2 + 1 + 10 + 15 = **79** requests
(`tests/test_a2.py::test_default_budget_fits_a0_a1_a2`).

### Step 9 — Optional A2 payload stages (`--active-vuln`)

All A2 stages read parameters from the **home page body** with
`extract_parametrized`. Order and maximum request counts:

| # | Check | Function | Candidate parameters | Max requests |
|---|---|---|---|---|
| 8 | A2.1 | `_measure_params` | every parameter, up to 30 (URL, parameter) pairs | 30 |
| 9 | A2.2 | `_measure_sqli` | first 5 parameters | 5 × 18 = 90 |
| 10 | A2.3 | `_measure_redirects` | `is_redirect_param`, up to 5 | 5 × 2 = 10 |
| 11 | A2.4 | `_measure_traversal` | `is_file_param`, up to 5 | 5 × 4 = 20 |
| 12 | A2.5 | `_measure_cmdinj` | `is_cmd_param`, up to 5 | 5 × (3 + 18) = 105 |

Per-parameter maxima: A2.2 = 2 error + 4 boolean + 3 baseline + 3 × 3 time;
A2.5 = 3 baseline (shared per URL) + 6 variants × 3. Worst case for A2 alone is
**255** requests, so A0 + A1 + A2 can reach **334** before retries, more than the
default budget of 150. When the budget runs out the remaining requests are logged as
`budget_exhausted` without being sent and the affected probes become
`not_measured`; the scan is then marked incomplete.

### Step 10 — Request execution (every request)

`ActiveTransport.request` → `_attempt`, in this order:

1. Validate method and body (`_validate`), and the optional `Origin`.
2. Acquire a lock (parallelism 1).
3. If the scan was halted → journal entry `stopped`/`budget_exhausted`, not sent.
4. Host not in scope → `out_of_scope`, not sent.
5. Port not allowed → `port_policy`, not sent.
6. Obtain the pinned IP (`gate.pin`); a new wildcard host is resolved here.
7. Budget exhausted → halt the scan, `budget_exhausted`, not sent.
8. Rate limit: sleep until `last_end + 1/rate`.
9. Send via `pinned_connect` with the fixed headers; read at most 64 KB; enforce the
   total deadline between reads.
10. Classify the response: WAF signature → halt (`blocked`); 429/503 → wait
    `Retry-After` (default 30 s, > 120 s → halt) and retry, third consecutive → halt
    (`throttled`); fifth consecutive 403 (unless `forbidden_ok`) → halt (`blocked`);
    otherwise `response`.

Network errors map to `timeout`, `tls_error` or `error` outcomes; they are
measurement errors, never findings, and they are **not retried**.

### Step 11 — Response collection and signal analysis

Response analysis is described per check in [checks/](checks/README.md). Common
rules: only prefixes of the body are inspected, only names/enums/booleans/numbers are
kept, and the body is discarded as soon as the `Exchange` goes out of scope.

### Step 12 — Evidence capture

`transport.collecting(transport, saved.append)` wraps steps 7–9. On normal exit,
`KeyboardInterrupt` or any exception it calls `sink(transport.evidence())`, so the
request journal and budget are never lost. On interrupt or error the transport is
halted (`interrupted` or `error`) and the scan is incomplete.

### Step 13 — Evaluation and classification

`cli.run_active`:

```text
findings = [a0_1.evaluate(variants)] + [c.evaluate(survey) for c in SURVEY_CHECKS]
defects  = [c.evaluate(survey) for c in DEFECT_CHECKS]
vulns    = [c.evaluate(survey) for c in VULN_CHECKS] if active_vuln else []
cov      = coverage.for_survey(survey)
```

If the scan was interrupted or failed, every measured finding is replaced by a
`not_measured` finding with the reason `skan uzildi — …`, and `cov` is cleared.
Partial results are therefore never presented as conclusions.

### Step 14 — Serialization

`render_table(...)` or `render_json(...)` (with `--json`; informational messages then
go to stderr so stdout is pure JSON). Structure: [result-classification.md](result-classification.md#5-json-output).

### Step 15 — Reporting and exit code

Output goes to stdout only; nothing is written to disk
(`tests/test_cli.py::test_nothing_is_stored_on_disk`). Exit codes are computed by
`cli.py::exit_code` and the interrupt/error branches; see
[configuration.md](configuration.md#4-exit-codes).

## 3. Steps that do not exist

| Step | Status |
|---|---|
| Configuration file or environment variables for the active scanner | `NOT IMPLEMENTED` |
| Authorization file, token, or proof of ownership | `NOT IMPLEMENTED` (decision AD-2: deliberately not required) |
| Crawling beyond the home page's links | `NOT IMPLEMENTED` (AD-12: depth 1) |
| Form discovery or POST submission | `NOT IMPLEMENTED`; `--allow-forms` is `PLANNED` |
| Retry on timeout or network error | `NOT IMPLEMENTED` (only 429/503 are retried) |
| Persistence or upload of results | `NOT IMPLEMENTED` (stdout only; by design) |
| Running from the API or a background worker | Prevented by design |
