# Configuration and CLI reference

The active scanner is configured **only through command-line options**. There is no
configuration file (the core `--config`/`sergak.toml` applies to `sergak passive`
only) and the plugin reads no environment variables.

## 1. Command

```text
sergak active [-h] [--scope HOSTLAR] [--i-understand] [--allow-private]
              [--rate N] [--budget N] [--timeout S] [--json] [--active-vuln]
              [url]
```

`url` and `--scope` are optional for the parser only: without a URL and without any
flag, on a terminal, the command starts the interactive mode (section 1.1). In every
other case both are required, as before.

Defined in `sergak/cli.py::main` (subparser `active`); executed by
`sergak_active/cli.py::run_active`. The usage line above is the actual output of
`sergak active --help` with plugin 0.12.0. Help text is in Uzbek.

### 1.1 Interactive mode (plugin 0.12.0, DECISIONS entry 99)

`sergak active` with no URL and no flags, when stdin and stdout are both terminals,
asks for target, scope, scan type (A0+A1 or with A2), general consent, separate A2
consent, private-address permission, budget and JSON output
(`sergak_active/interactive.py::collect`). It then shows the full command and, after
confirmation, parses it with the core parser (`sergak/cli.py::build_parser`) and runs
it through `sergak_active/cli.py::run_active`. The interactive mode only builds
arguments: scope parsing, consent, `validate_limits` and `ScopeGate` apply exactly as
for a typed command.

| Situation | Exit code |
|---|---|
| Not a terminal (pipe, CI, script) | 2, with a usage hint; no question is asked |
| Ctrl+C before the scan starts | 130 |
| EOF, consent not given, or final answer `n` | 3 |
| Scan started | the codes of `run_active` (section 4) |

Tests: `sergak-active/tests/test_interactive.py`.

## 2. Arguments and options

| Option | Required | Type | Default | Limits | Effect |
|---|---|---|---|---|---|
| `url` | yes | string | — | `http`/`https`, no user-info | Target. The path is ignored. On standard ports the scan always starts at `https://<host>/`, even for `http://` input; an explicit non-standard port keeps its scheme (`sergak/target.py::parse`) |
| `--scope HOSTLAR` | yes | comma-separated hosts | — | Host names or IPs without scheme, path or port; `*.domain` wildcard for one label, not on IPs or public suffixes | Hosts that may receive requests. The target must be listed |
| `--i-understand` | no | flag | off | — | Consent without the interactive prompt |
| `--allow-private` | no | flag | off | — | Permit private, loopback, link-local and reserved addresses |
| `--rate N` | no | float | 2 | 0 < N ≤ 5 | Requests per second (measured from the end of the previous request) |
| `--budget N` | no | int | 150 | 1 ≤ N ≤ 500 | Maximum requests sent in the scan, including redirect hops and 429/503 retries |
| `--timeout S` | no | float | 10 | 0 < S ≤ 30 | Per-request timeout (connect, each read, and a total deadline) |
| `--json` | no | flag | off | — | JSON on stdout; status messages move to stderr |
| `--active-vuln` | no | flag | off | — | Enable A2 payload checks (A2.1–A2.5) |

Limit values outside the range are **rejected** with exit code 2; they are never
clamped (`transport.py::validate_limits`).

Fixed values that cannot be configured:

| Setting | Value | Constant |
|---|---|---|
| Parallel connections | 1 | lock in `ActiveTransport` |
| Response body read | 64 KB | `transport.MAX_BODY_BYTES` |
| Redirect hops for the home page | 5 | `transport.MAX_REDIRECTS` |
| Default `Retry-After` | 30 s | `transport.DEFAULT_RETRY_AFTER` |
| Longest accepted `Retry-After` | 120 s | `transport.MAX_RETRY_AFTER` |
| Consecutive 429/503 before stopping | 3 | `transport.MAX_CONSECUTIVE_THROTTLED` |
| Consecutive 403 before stopping | 5 | `transport.MAX_CONSECUTIVE_403` |
| Allowed ports | 80, 443, target's explicit port | `cli.py::build_transport` |
| Inner paths | 20 | `links.MAX_PATHS` |
| Parameterized URLs | 10 | `links.MAX_PARAM_URLS` |
| A2.1 probes | 30 | `survey.MAX_PARAM_PROBES` |
| A2.2–A2.5 parameters | 5 each | `survey.MAX_SQLI_PARAMS`, `MAX_REDIRECT_PARAMS`, `MAX_TRAVERSAL_PARAMS`, `MAX_CMDINJ_PARAMS` |
| Sleep duration | 3 s | `rules.SQL_SLEEP_SECONDS`, `CMD_SLEEP_PAYLOADS` |
| Time threshold | 2.5 s or 3 × baseline std | `rules.TIME_THRESHOLD`, `rules.time_confirmed` |
| User-Agent | `Sergak-Active/<version> (+https://sergak.dev/scanner)` | `transport.USER_AGENT` |

## 3. Examples

All examples use the syntax accepted by the current CLI.

```bash
# A0 + A1, interactive confirmation (type: ha)
sergak active https://example.uz --scope example.uz,www.example.uz

# Non-interactive JSON
sergak active https://example.uz --scope example.uz,www.example.uz --i-understand --json > report.json

# Apex and one-level subdomains
sergak active https://example.uz --scope 'example.uz,*.example.uz' --i-understand

# Local laboratory on a non-standard port, with A2 enabled and a larger budget
sergak active http://127.0.0.1:8080 --scope 127.0.0.1 --allow-private \
    --i-understand --active-vuln --budget 500

# Slower and more patient scan
sergak active https://example.uz --scope example.uz --i-understand --rate 1 --timeout 20
```

The redirect `> report.json` is done by the shell; the tool itself writes nothing to
disk.

## 4. Exit codes

| Code | Meaning | Source |
|---|---|---|
| 0 | At least one check produced a result (any status other than `not_measured`) and the scan was complete | `cli.py::exit_code` |
| 1 | Unexpected exception during the scan; partial results are printed first, then the core prints `Xato: …` | `cli.py::run_active` re-raises; `sergak/cli.py::main` catches `Exception` |
| 2 | Refused before scanning: invalid scope, target out of scope, invalid target, private address without `--allow-private`, DNS failure, limit out of range. Also argparse errors such as a missing `--scope` | `cli.py::Refused`, argparse |
| 3 | No consent; plugin not installed; or every check is `not_measured` | `cli.py::run_active`, `sergak/cli.py::_cmd_active`, `cli.py::exit_code` |
| 4 | Some result exists but the scan was incomplete (budget, block, throttling, measurement errors, out-of-scope redirects) | `cli.py::exit_code` |
| 130 | Interrupted with Ctrl+C; partial results printed | `cli.py::EXIT_INTERRUPTED` |

Exit codes 1 and 130 are not listed in the `--help` epilog
([discrepancies.md](discrepancies.md#d9-help-text-and-readme-omissions)).

## 5. Output streams

| Stream | Table mode | JSON mode |
|---|---|---|
| stdout | Status lines (`plagin topildi`, scope, pinned IPs, transport limits) and the result table | Exactly one JSON document |
| stderr | Warnings, consent prompt, refusals, completeness notices | Warnings, consent prompt, refusals, status lines, notices |

## 6. Error behaviour

- Errors before consent (scope or target syntax) are reported without any network
  access (`tests/test_cli.py::test_refused_before_consent_and_dns`).
- DNS resolution happens only after consent
  (`tests/test_cli.py::test_cli_uses_system_resolver_only_after_consent`).
- Measurement errors during the scan never abort it; they produce `not_measured`
  results and an incomplete scan.
- An exception inside the plugin aborts the scan, prints what was collected (all
  measured findings downgraded to `not_measured`), and propagates.
