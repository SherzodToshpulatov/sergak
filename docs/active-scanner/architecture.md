# Architecture

This document describes the modules of the active scanner, how they depend on each
other and on the Sergak core, and the data models that flow between them.

## 1. Packaging and the plugin boundary

The active scanner is a separate distribution, `sergak-active`
(`sergak-active/pyproject.toml`), that depends on exactly `sergak==0.5.0`.

The core never imports `sergak_active` by name. The only connection is the
entry-point group declared in the plugin's `pyproject.toml`:

```toml
[project.entry-points."sergak.checks"]
active = "sergak_active.checks"
```

`sergak/registry.py::_load` iterates over `entry_points(group="sergak.checks")`
and imports each target module. Importing `sergak_active.checks` imports the
fifteen check modules, whose `@register` decorators add the check classes to the
core registry (`sergak/registry.py::register`). The loaded module object is also
stored in `sergak/registry.py::_PLUGINS`, from which the core CLI obtains the
`run_active` function (`sergak/cli.py::_cmd_active`).

Consequences:

- Without the plugin installed, `sergak active` prints an installation hint and
  exits with code 3 (`sergak/cli.py::_cmd_active`).
- With the plugin installed, the active checks are visible to the core registry,
  which is what the server guard detects (`api/sergak_api/passive.py::check_image`).
- The passive engine never runs active checks: `sergak/engine.py::Engine` filters
  checks by `allowed_phases`, and `Engine.assert_passive_only` raises
  `PolicyViolation` if any `Phase.ACTIVE` check is loaded.

## 2. Component diagram

```mermaid
flowchart TB
    subgraph core["Core package sergak 0.5.0"]
        CCLI["sergak/cli.py<br/>main, _cmd_active"]
        REG["sergak/registry.py<br/>register, available_checks, plugins"]
        BASE["sergak/checks/base.py<br/>Check, Finding, Status, Phase"]
        PCHK["sergak/checks/headers.py etc.<br/>passive checks"]
        SCORE["sergak/scoring.py<br/>score_effectiveness, SERGAK_V2"]
        EVID["sergak/evidence.py<br/>Evidence, ActiveEvidence"]
        TGT["sergak/target.py<br/>parse, Target"]
        NG["sergak/collectors/netguard.py<br/>is_forbidden_ip"]
        RL["sergak/collectors/ratelimit.py<br/>resolve_ips, DEFAULT_CLOCK"]
        ENG["sergak/engine.py<br/>finding_to_dict, Engine"]
    end
    subgraph plugin["Plugin package sergak_active 0.12.0"]
        CHKS["checks/__init__.py<br/>run_active, imports a0_1..a2_5"]
        PCLI["cli.py<br/>run_active, prepare, build_transport,<br/>render_table, render_json"]
        SCOPE["scope.py<br/>Scope, ScopeGate"]
        RES["resolver.py<br/>system_resolver"]
        TR["transport.py<br/>ActiveTransport"]
        A01["checks/a0_1.py<br/>HeaderConsistencyCheck.measure"]
        SURV["survey.py<br/>collect, Survey, *Probe"]
        LINKS["links.py<br/>extract_paths, extract_parametrized,<br/>set_param"]
        RULES["rules/__init__.py<br/>active-rules-v5"]
        CORE["core_rules.py<br/>assess_headers, passive_findings"]
        COV["coverage.py<br/>for_survey, T_cov page"]
        CHK["checks/a0_2..a2_5.py<br/>evaluate(survey)"]
    end
    CCLI -->|entry point| REG
    REG -->|imports| CHKS
    CCLI -->|run_active| CHKS
    CHKS --> PCLI
    PCLI --> SCOPE
    PCLI --> RES
    PCLI --> TR
    PCLI --> A01
    PCLI --> SURV
    PCLI --> CHK
    PCLI --> COV
    PCLI --> ENG
    RES --> RL
    SCOPE --> NG
    SCOPE --> TGT
    TR --> SCOPE
    TR --> EVID
    TR --> RL
    A01 --> TR
    A01 --> CORE
    SURV --> TR
    SURV --> LINKS
    SURV --> RULES
    SURV --> CORE
    CORE --> PCHK
    CORE --> REG
    COV --> SCORE
    COV --> CORE
    CHK --> BASE
    CHK --> SURV
    CHK --> RULES
```

## 3. Component responsibilities

| Module | Key symbols | Responsibility | Network access |
|---|---|---|---|
| `sergak/cli.py` (core) | `main`, `_cmd_active`, `ACTIVE_DESCRIPTION`, `ACTIVE_EPILOG` | Defines the `active` subcommand and its options, then hands control to the plugin | No |
| `sergak_active/checks/__init__.py` | `run_active` | Entry-point target; imports all check modules; lazy wrapper around `cli.run_active` | No |
| `sergak_active/cli.py` | `run_active`, `prepare`, `has_consent`, `build_transport`, `render_table`, `render_json`, `a2_findings_json`, `exit_code` | Orchestration: scope, consent, limits, measurement, evaluation, output, exit code | Only through the transport |
| `sergak_active/interactive.py` | `run`, `collect`, `render` | Interactive mode (0.12.0): asks questions, shows the built command, runs it through the core parser and `run_active` after confirmation | No |
| `sergak_active/scope.py` | `normalize_host`, `Scope`, `ScopeGate`, `PinnedHost`, exception classes | Scope parsing and membership; one-time DNS resolution and pinning; private-address policy | No own DNS; uses the injected resolver |
| `sergak_active/resolver.py` | `system_resolver` | Wraps core `resolve_ips`, orders IPv4 first | DNS (via core) |
| `sergak_active/transport.py` | `ActiveTransport`, `pinned_connect`, `Exchange`, `Fetch`, `validate_limits`, `waf_signature`, `collecting` | The only code that opens sockets. Enforces method allow-list, scope, ports, pinning, rate, budget, timeout, body cap, redirect policy, throttling and block detection; keeps the request journal | **Yes** |
| `sergak_active/checks/a0_1.py` | `variant_urls`, `measure_variant`, `HeaderConsistencyCheck` | A0.1: measures host variants itself (through the transport) and evaluates them | Only through the transport |
| `sergak_active/survey.py` | `collect`, `Survey`, `Page`, `HttpProbe`, `OptionsProbe`, `CorsProbe`, `BodyProbe`, `ParamProbe`, `SqliProbe`, `RedirectProbe`, `TraversalProbe`, `CmdInjProbe`, `_measure_*` | Single measurement layer for A0.2–A0.5, A1.1–A1.5 and A2.1–A2.5. Produces metadata only; never creates `Finding` objects | Only through the transport |
| `sergak_active/links.py` | `extract_paths`, `extract_parametrized`, `query_params`, `param_value`, `set_param` | Static HTML link extraction from the home page; query-parameter mutation | No |
| `sergak_active/rules/__init__.py` | `ACTIVE_RULES_VERSION`, signature tables, payload tables, classifiers | The plugin's own detection rules (A1, A2), versioned as `active-rules-vN` | No |
| `sergak_active/core_rules.py` | `assess_headers`, `assess_cookies`, `passive_findings`, `comparable`, `PAGE_CONTROL_IDS` | Builds synthetic `Evidence` from one response and runs the **core** passive checks on it, so A0 reuses core rules instead of copying them | No |
| `sergak_active/coverage.py` | `consistency`, `t_cov_page`, `for_survey` | Computes `c_k` and `T_cov(page)` using the core `score_effectiveness` | No |
| `sergak_active/checks/a0_2.py` … `a2_5.py` | `*Check.evaluate(survey)`, `hits` | Turn survey metadata into core `Finding` objects | No |
| `sergak_active/probes/__init__.py` | — | Empty skeleton module (docstring only) | No |

`tests/test_transport.py::test_no_other_network_code_in_package` and
`tests/test_links.py::test_module_has_no_network_code` assert that network code
exists only in `transport.py`.

## 4. How the scanner receives targets

1. `sergak/cli.py::main` parses `url` and `--scope` (`--scope` is `required=True`).
2. `sergak_active/cli.py::prepare` calls `Scope.parse(args.scope)` and
   `sergak/target.py::parse(args.url)`, then rejects the run if the target host is
   not in scope.
3. `target.parse` normalizes the host (lower case, IDNA, trailing dot removed,
   canonical IP form) and computes `Target.start_url`: for a standard port it is
   **always `https://<host>/`**, even if the user typed `http://`; for an explicit
   non-standard port it keeps the given scheme and port. The path of the given URL
   is ignored.

## 5. URL and parameter discovery

All discovery is static and works on the home page body only
(`survey.py::collect`, after the home-page fetch):

- **Inner paths** (A0.2, A0.4, A1.4): `links.py::extract_paths` parses `<a href>`
  and the first `<base href>` with `html.parser.HTMLParser`, keeps same-origin
  in-scope URLs, drops query and fragment, skips static file extensions and
  duplicates, and returns at most 20 (`MAX_PATHS`).
- **Parameterized URLs** (A2): `links.py::extract_parametrized` uses the same
  parser but keeps URLs that **have** a query string; at most 10 (`MAX_PARAM_URLS`),
  deduplicated by full URL.
- Only the first 64 KB (`MAX_HTML_BYTES`) of HTML is parsed. JavaScript, forms,
  `<script>`, `<img>` and other tags are ignored.

Details in [payload-engineering.md](payload-engineering.md).

## 6. How checks are selected and executed

Selection is static, in `sergak_active/cli.py`:

| Group | Constant | When evaluated |
|---|---|---|
| A0.1 | instantiated directly (`HeaderConsistencyCheck`) | Always |
| A0.2–A0.5 | `SURVEY_CHECKS` | Always |
| A1.1–A1.5 | `DEFECT_CHECKS` | Always |
| A2.1–A2.5 | `VULN_CHECKS` | Only if `--active-vuln` |

The registry contains all fifteen checks regardless of flags; the CLI decides which
to measure and evaluate. Measurement and evaluation are separated:

- **Measurement**: `HeaderConsistencyCheck.measure(transport, target, variants)`
  and `survey.collect(transport, target, survey, active_vuln=...)` send requests
  and store metadata.
- **Evaluation**: `HeaderConsistencyCheck.evaluate(variants)` and
  `<Check>.evaluate(survey)` are pure functions of that metadata and return core
  `Finding` objects. They perform no I/O.

The core `Check.run(evidence)` method is implemented by every active check as
`return self.unmeasured(...)`: active checks cannot be evaluated from stored
passive evidence (`tests/test_plugin.py::test_active_check_is_not_evaluated_from_stored_evidence`).

## 7. How HTTP requests are constructed

`ActiveTransport.request(method, url, *, body=None, origin=None, forbidden_ok=False)`:

- `method` must be in `ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS"}`; `body` must
  be `None`. Violations raise `ValueError` (caller error, not a measurement error).
- The URL is parsed by `ActiveTransport._parse`: `http`/`https` only, no userinfo,
  host normalized by `scope.normalize_host`.
- Fixed headers: `Host`, `User-Agent: Sergak-Active/<version> (+https://sergak.dev/scanner)`,
  `Accept: */*`, `Accept-Encoding: identity`, `Connection: close`. The only optional
  header is `Origin` (A1.2), validated to be exactly `scheme://host[:port]`.
- No cookies, `Authorization`, or other headers can be added.
- The connection goes to the pinned IP (`pinned_connect`); for HTTPS the TLS SNI and
  certificate verification use the host name, with the `certifi` trust store.

Request URLs carrying payloads are built by `links.py::set_param`, which re-encodes
the whole query with `urllib.parse.urlencode`.

## 8. How responses are analyzed

The transport returns an `Exchange` (status, headers, body ≤ 64 KB, elapsed time).
Analysis happens in `survey.py` and `rules/__init__.py`:

- Header-based analysis reuses core passive checks (`core_rules.assess_headers`).
- Body-based analysis inspects only a prefix: the first 4096 bytes (`HEAD_BYTES`)
  for A1 signatures, SQL error signatures, traversal signatures and client-side
  redirect patterns; the first 64 KB for the A2.1 marker search.
- Time-based analysis uses `Exchange.elapsed` with `rules.time_confirmed`.

Analysis functions return **names, enums, booleans or numbers** only; the body is
not stored (decision AD-7). `tests/test_a1_bodies.py::test_no_module_keeps_a_body_field`
and the per-check `*_has_no_body_field` tests pin this.

## 9. How findings are generated

Each `evaluate` method follows the same pattern (see the A2 check modules):

1. `survey.no_baseline(check, survey)` returns a ready `Finding` if the home page was
   not measured or was not a 2xx page.
2. If the survey section is `None` (stage not reached or A2 disabled), the check is
   `not_measured`.
3. If any probe produced a signal/defect: `Status.MISCONFIGURED` with `quality = 0.0`.
4. If there were no candidates: `Status.NOT_APPLICABLE`.
5. If no probe was measured: `Status.NOT_MEASURED`.
6. Otherwise: `Status.OK` with `quality = 1.0`.

`Finding.phase` is `Phase.ACTIVE`; `Finding.probe_ids` lists the journal IDs of the
requests the finding is based on.

## 10. How results are returned

`cli.run_active` writes either `render_table(...)` or `render_json(...)` to stdout.
Nothing is persisted: there is no file output, no database write, and the API does
not accept active results. The frontend page `/hisobot` can display an active JSON
file locally in the browser (`frontend/src/pages/LocalReport.jsx`); it does not
upload it.

## 11. Data models

### Transport level (`transport.py`)

| Model | Fields | Notes |
|---|---|---|
| `RawResponse` | `status`, `headers`, `body`, `truncated` | Connector return value |
| `Exchange` | `probe_id`, `probe_ids`, `method`, `url`, `outcome`, `status`, `headers`, `body`, `truncated`, `ip`, `error`, `elapsed_ms` | One `request()` result; `measured` is `outcome == "response"`; body and headers live only in memory |
| `Fetch` | `exchanges`, `outcome`, `error` | Manually followed redirect chain (`fetch()`) |
| Journal entry (`dict`) | `id`, `method`, `url`, `host`, `ip`, `port`, `sent`, `outcome`, `status`, `bytes`, `truncated`, `started_at`, `elapsed_ms`, `error`, optional `origin` | One per attempt, sent or not; becomes `ActiveEvidence.probes` |

`Exchange.outcome` values: `response`, `out_of_scope`, `port_policy`,
`budget_exhausted`, `throttled`, `blocked`, `timeout`, `tls_error`, `error`,
`stopped`, plus `interrupted` (journal only) and `redirect_limit` (`Fetch` only).

### Core evidence (`sergak/evidence.py::ActiveEvidence`)

`scope` (hosts, wildcards, pinned IPs, `allow_private`), `probes` (the journal),
`budget` (`limit`, `used`, `rate`, `timeout`, `complete`, `stop_reason`). Produced by
`ActiveTransport.evidence()`.

### Survey level (`survey.py`)

| Model | Used by | Stored fields (no bodies) |
|---|---|---|
| `Survey` | all survey checks | `home`, `chain`, `error`, `pages`, `http`, `http_skipped`, `links`, `baseline_findings`, `options`, `cors`, `verbose_error`, `dirs`, `files`, `params`, `sqli`, `redirects`, `traversal`, `cmdinj` |
| `Page` | A0.2, A0.3, A0.5, A1.4 | state, status, location, seven security headers, core results, cookie **names**, `q`, `weakened`, `stronger`, `listing` |
| `HttpProbe` | A0.4 | state (`redirect_https`, `content`, `other`), status, location |
| `OptionsProbe` | A1.1 | state, status, declared methods |
| `CorsProbe` | A1.2 | origin, ACAO and ACAC values |
| `BodyProbe` | A1.3–A1.5 | status, size, signature name, matched, positive, reused |
| `ParamProbe` | A2.1 | parameter, status, `html`, `context`, `confidence` |
| `SqliProbe` | A2.2 | parameter, status, `suspicious`, `confidence`, `methods`, `db`, `error_signature` |
| `RedirectProbe` | A2.3 | parameter, status, `mechanism`, `confidence` |
| `TraversalProbe` | A2.4 | parameter, status, `matched`, `signature`, `confidence` |
| `CmdInjProbe` | A2.5 | parameter, status, `suspicious`, `confidence`, `variant`, `baseline_ms`, `payload_ms` |

A `None` value for `Survey.params`, `.sqli`, `.redirects`, `.traversal` or `.cmdinj`
means "stage not reached or A2 disabled"; an empty list means "stage ran, no
candidates".

### Results (`sergak/checks/base.py`)

`Finding` (`check_id`, `name`, `status`, `quality`, `observed`, `issues`,
`recommendation`, `cwe`, `owasp`, `phase`, `probe_ids`) and `Status`
(`ok`, `misconfigured`, `missing`, `not_applicable`, `not_measured`).

## 12. Dependencies on other Sergak components

| Core component | Used for | Where |
|---|---|---|
| Registry (`sergak/registry.py`) | Check registration, plugin discovery, access to core passive checks | `checks/*.py`, `core_rules.py`, `cli.py` |
| Check model (`sergak/checks/base.py`) | `Check`, `Finding`, `Status`, `Phase` | all checks |
| Passive checks (`sergak/checks/headers.py`, …) | Header and cookie rules for A0 | `core_rules.py` |
| Scoring (`sergak/scoring.py`) | `score_effectiveness`, `SERGAK_V2` for `T_cov(page)` | `coverage.py` |
| Target parsing (`sergak/target.py`) | Target and host normalization | `cli.py`, `scope.py` |
| Network guard (`sergak/collectors/netguard.py`) | `is_forbidden_ip`, the single definition of "internal address" | `scope.py` |
| Rate-limit module (`sergak/collectors/ratelimit.py`) | `resolve_ips` (DNS), `DEFAULT_CLOCK` (sleep/monotonic) | `resolver.py`, `transport.py` |
| Evidence (`sergak/evidence.py`) | `ActiveEvidence`, `Evidence` (synthetic, for core rules) | `transport.py`, `core_rules.py` |
| Engine (`sergak/engine.py`) | `finding_to_dict` for JSON | `cli.py` |
| `sergak.RULES_VERSION` | Reported as `rules_version` | `cli.py` |

Not used by the active scanner: the core HTTP collector (`collectors/http.py`, which
uses `httpx`), the core retry module (`collectors/retry.py`), the TLS and DNS
collectors, the research pool, the configuration file loader (`sergak/config.py`),
and the API/worker.
