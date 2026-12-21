# Sergak Active Scanner

Technical documentation for the active phase of Sergak, implemented in the
separate `sergak-active` package (`sergak-active/`, Python package `sergak_active`).

This documentation describes the implementation at plugin version **0.12.0**,
active rules **`active-rules-v5`**, core `sergak` **0.5.0** and core rules
**`rules-v2.3.1`** (code at repository commit `66549a4`; the documentation itself is
versioned in the commit that adds or changes these files). References of the form
`path::symbol` and relative links in these files are checked by
`sergak-active/tests/test_docs_refs.py`. The source code is the primary
reference. Where the code, tests, help text, the package README, or
`review/DECISIONS.md` disagree, the disagreement is recorded in
[discrepancies.md](discrepancies.md); this documentation does not silently pick one side.

Conventions used throughout:

| Marker | Meaning |
|---|---|
| `NOT IMPLEMENTED` | The repository contains no code for this behaviour. |
| `PLANNED` | A decision record or open-items list names it as future work; no code exists. |
| `UNVERIFIED` | A claim that could not be confirmed from the code or a test. |
| `path::symbol` | A repository-relative file and a function, class or constant in it. |

## 1. What the Active Scanner is

The Active Scanner is the `sergak active` command. Unlike the passive scanner
(`sergak passive`), which issues one ordinary page load plus TLS and DNS
lookups, the active scanner sends **additional, purpose-built HTTP requests**
to a target the operator has explicitly placed in scope, and it can optionally
send **payloads** into existing URL query parameters.

It is a **local command-line tool only**. The hosted Sergak API and its
background worker refuse to start if the plugin is installed
(`api/sergak_api/passive.py::check_image`, `::assert_passive`), so the web
application at sergak.dev cannot run active scans. See
[safety-and-authorization.md](safety-and-authorization.md#2-the-active-scanner-is-excluded-from-the-server).

## 2. How it differs from the Passive Scanner

| Aspect | Passive (`sergak passive`) | Active (`sergak active`) |
|---|---|---|
| Package | core `sergak` | plugin `sergak-active` (loaded through the `sergak.checks` entry point) |
| Requests | Home page fetch, HTTP probe, TLS handshake, DNS queries | Up to `--budget` HTTP requests (default 150, maximum 500), `GET`/`HEAD`/`OPTIONS` only |
| Payloads | None | None by default; with `--active-vuln`, payloads in existing GET parameters |
| Consent | None required | Mandatory: `--i-understand` or typing `ha` at an interactive prompt |
| Scope | Single target | Explicit `--scope` host list; every request is gated |
| Output | `Report` with `schema_version` 4, P/E/T scores | Plugin-specific JSON or table (no `schema_version`) |
| Runs on the server | Yes (API worker) | No (server refuses to start with the plugin installed) |
| Scoring | P, E, T (`sergak.scoring`) | A0 results plus a separate `T_cov(page)` metric; A1 and A2 results are listed separately and never enter P/E/T |

## 3. Check families and implementation status

All fifteen checks below exist in code, are registered with the core registry
(`sergak_active/checks/__init__.py`), and have tests.

| ID | Check ID | What it looks at | Status | Default |
|---|---|---|---|---|
| A0.1 | `a0_1_header_consistency` | Security headers across host variants (apex/www × http/https) | Implemented | On |
| A0.2 | `a0_2_inner_page_headers` | Security headers on up to 20 inner pages linked from the home page | Implemented | On |
| A0.3 | `a0_3_error_page_headers` | Security headers on a random not-found path | Implemented | On |
| A0.4 | `a0_4_deep_https_redirect` | `http://` → `https://` redirect on inner paths | Implemented | On |
| A0.5 | `a0_5_cookie_consistency` | Cookie flags consistent across pages | Implemented | On |
| A1.1 | `a1_1_http_methods` | Methods declared in the `Allow` header of an `OPTIONS` response (CWE-650) | Implemented | On |
| A1.2 | `a1_2_cors` | CORS response to a foreign `Origin` (CWE-942) | Implemented | On |
| A1.3 | `a1_3_exposed_files` | Fixed list of 15 service files (`.git/HEAD`, `.env`, …) (CWE-538) | Implemented | On |
| A1.4 | `a1_4_directory_listing` | Auto-index pages on parent directories of discovered paths (CWE-548) | Implemented | On |
| A1.5 | `a1_5_verbose_errors` | Stack traces / debug pages on `GET /%ff` (CWE-209) | Implemented | On |
| A2.1 | `a2_1_reflected_xss` | Reflection context of an inert marker (CWE-79) | Implemented, signal-level | **Off** (`--active-vuln`) |
| A2.2 | `a2_2_sql_injection` | Error, boolean and time-based SQL injection signals (CWE-89) | Implemented, signal-level | **Off** |
| A2.3 | `a2_3_open_redirect` | Redirect to a non-existent probe domain (CWE-601) | Implemented, signal-level | **Off** |
| A2.4 | `a2_4_path_traversal` | `/etc/passwd` or `win.ini` signature after traversal payloads (CWE-22) | Implemented, signal-level | **Off** |
| A2.5 | `a2_5_command_injection` | Time delay after shell `sleep`/`timeout` payloads (CWE-78) | Implemented, signal-level | **Off** |

"Signal-level" means the check never states that a vulnerability exists; it
reports a *signal* together with a *confidence* of `high`, `medium` or `low`
(decision AD-16). See [result-classification.md](result-classification.md).

### Partially implemented

- **Active report schema.** The core defines `sergak/engine.py::ACTIVE_SCHEMA_VERSION = 5`
  for reports with active content (decision AD-15), but `sergak active --json`
  does not produce a core `Report`; its output has no `schema_version` field.
  Adding one is listed as an open item in `review/DECISIONS.md` entry 97.
- **Confirmation by re-measurement (AD-13).** Baseline and repeated measurement
  exist only in the time-based paths (A2.2 time, A2.5). A2.1, A2.3 and A2.4 decide
  from a single response per payload.

### Planned (no code)

- **POST/form testing behind `--allow-forms`** (decisions AD-11 and AD-17): `PLANNED`,
  `NOT IMPLEMENTED`. The flag does not exist and the transport rejects every method
  except `GET`, `HEAD` and `OPTIONS`.
- **`schema_version` in the active JSON output**: `PLANNED` (DECISIONS entry 97).

### Not supported

Authenticated scanning (no cookies or credentials are ever sent), crawling beyond
links on the home page, JavaScript execution, DOM-based or stored XSS, out-of-band
(blind) detection, discovery or invention of parameter names, POST bodies,
running active scans from the web application.

## 4. High-level workflow

```mermaid
flowchart LR
    A["sergak active URL plus scope flag"] --> B["Parse scope and target<br/>offline"]
    B --> C["Warning and consent"]
    C --> D["Validate rate, budget, timeout"]
    D --> E["ScopeGate.start<br/>resolve and pin IPs"]
    E --> F["A0.1 host variants"]
    F --> G["survey.collect<br/>home page, error page, inner paths,<br/>A1 probes, optional A2 probes"]
    G --> H["Evaluate checks"]
    H --> I["T_cov page"]
    I --> J["Table or JSON on stdout"]
```

Every network request in every step passes through one object,
`sergak_active/transport.py::ActiveTransport`. Details: [architecture.md](architecture.md)
and [execution-flow.md](execution-flow.md).

## 5. Requirements

- Python ≥ 3.10 (`sergak-active/pyproject.toml`).
- Core `sergak==0.5.0`, pinned exactly; it brings `certifi` (TLS trust store used
  by `transport.py::default_ssl_context`) and `publicsuffixlist` (wildcard scope
  validation in `scope.py::Scope.parse`).
- No other runtime dependency. No database, no configuration file.

Installation from the repository (as used by CI, `.github/workflows/tests.yml`):

```bash
python -m pip install -e . -e ./sergak-active
```

Do not install the plugin into an environment that runs the Sergak API or worker:
they will refuse to start (intended).

## 6. Invocation

```bash
# A0 and A1 only (no payloads); interactive confirmation is requested
sergak active https://example.uz --scope example.uz,www.example.uz

# Non-interactive, JSON on stdout
sergak active https://example.uz --scope example.uz,www.example.uz --i-understand --json

# Additionally run the A2 payload checks against a local lab
sergak active http://127.0.0.1:8080 --scope 127.0.0.1 --allow-private --i-understand --active-vuln
```

All options, defaults and exit codes: [configuration.md](configuration.md).

## 7. Authorization and safety (summary)

- An explicit `--scope` list is mandatory; the target must be in it; `www.` and
  subdomains are never implied.
- Every request is checked against the scope and a port policy, and is sent to the
  IP address pinned at scan start (DNS rebinding protection).
- Private, loopback, link-local and reserved addresses are refused unless
  `--allow-private` is given.
- Only `GET`, `HEAD`, `OPTIONS`; no request bodies; no free-form headers.
- Default 2 requests/s, one connection at a time, 150 requests per scan; hard caps
  5 requests/s, 500 requests, 30 s timeout.
- The scan stops on WAF block pages, repeated 429/503 or five consecutive 403s.
- Consent is required for every run. **Consent cannot be verified**: the tool
  cannot know whether the operator is authorized.

Important gaps documented in [safety-and-authorization.md](safety-and-authorization.md):
no exclusion of state-changing endpoints or sensitive parameters, the stacked SQL Server
delay payload (a second statement), A2.5 payloads that execute `sleep` on a
vulnerable host, and no masking of query values in the output.

## 8. Output

`sergak active` prints either a human-readable table (default) or one JSON document
(`--json`) to stdout and writes nothing to disk. Results are grouped as:

- **A0 findings** (`findings`): consistency checks, standard core `Finding` format.
- **`coverage`**: `T_cov(page)`, a coverage metric over page-level controls; it is
  **not** the passive `T`.
- **A1 defects** (`a1_findings`), with CWE.
- **A2 vulnerability signals** (`a2_findings`), with CWE and confidence, only with
  `--active-vuln`.
- **`active`**: scope, pinned IPs, the full request journal, and budget state.

Interpretation, statuses and the JSON layout: [result-classification.md](result-classification.md).

## 9. Known limitations (summary)

Detection is restricted to query parameters found in `<a href>` links on the home
page (at most 10 URLs), with small, fixed payload sets and per-check parameter caps.
The default budget of 150 requests is not sufficient for the worst case of all A2
checks. Accuracy (precision/recall) has **not** been measured against any ground
truth. Full list: [limitations.md](limitations.md).

## 10. Documentation map

| Document | Content |
|---|---|
| [architecture.md](architecture.md) | Modules, responsibilities, data models, dependencies on the core |
| [execution-flow.md](execution-flow.md) | Step-by-step trace from the command line to the output |
| [checks/README.md](checks/README.md) | Check catalogue; A0 and A1 family documents |
| [checks/reflected-xss.md](checks/reflected-xss.md) | A2.1 |
| [checks/sqli.md](checks/sqli.md) | A2.2 |
| [checks/open-redirect.md](checks/open-redirect.md) | A2.3 |
| [checks/path-traversal.md](checks/path-traversal.md) | A2.4 |
| [checks/command-injection.md](checks/command-injection.md) | A2.5 |
| [safety-and-authorization.md](safety-and-authorization.md) | Authorization model, safety boundaries, threat model |
| [payload-engineering.md](payload-engineering.md) | Input discovery, parameter mutation, encoding, every payload |
| [result-classification.md](result-classification.md) | Statuses, confidence, evidence, serialization |
| [configuration.md](configuration.md) | CLI reference, defaults, exit codes |
| [testing-and-evaluation.md](testing-and-evaluation.md) | Test suite, lab setup, how detection accuracy could be evaluated |
| [limitations.md](limitations.md) | Limitations and future work |
| [development-guide.md](development-guide.md) | Adding a new active check |
| [discrepancies.md](discrepancies.md) | Disagreements between code, tests, help text and design records |
