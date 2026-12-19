# A2.5 Command injection signal

## A. Overview

| | |
|---|---|
| Check ID | `a2_5_command_injection` |
| Class | `sergak_active/checks/a2_5.py::CommandInjectionCheck` |
| Measurement | `sergak_active/survey.py::_measure_cmdinj`, `::_cmdinj_baseline`, `::_candidate_params` |
| Rules | `rules/__init__.py`: `CMD_PARAMS`, `looks_like_cmd_arg`, `is_cmd_param`, `CMD_SLEEP_PAYLOADS`, `FORBIDDEN_CMD_TOKENS`, `time_confirmed`, `TIME_BASELINE_REQUESTS`, `TIME_PAYLOAD_REQUESTS` |
| Category | OS command injection |
| CWE | CWE-78 |
| Status | Implemented; opt-in; signal-level; time-based only |

**Purpose.** Detect parameters that are passed to an operating-system shell.

**Threat model.** An attacker executes arbitrary commands with the privileges of the
web application.

**Why this check is more intrusive than the others.** On a vulnerable host, every
confirming request **executes a process** (`sleep` or `timeout`) on the server. The
check does not read the command's output, but it does rely on server-side execution.
It is the only A2 check whose success condition is code execution.

## B. Detection methodology

- **Inputs**: query parameters of URLs linked from the home page.
- **Candidate selection** (`is_cmd_param`): the lower-cased name is in `CMD_PARAMS`
  (`cmd`, `exec`, `command`, `run`, `ping`, `host`, `ip`, `domain`, `func`, `action`,
  `do`, `task`) **or** the value matches `^[\w.\-/]{1,64}$`
  (`looks_like_cmd_arg`). The value rule accepts almost any simple value: `q=salom`,
  `lang=uz` and `id=5` are all candidates (verified by calling `is_cmd_param`). In
  practice the first five parameters with a single-token value are tested
  (`MAX_CMDINJ_PARAMS = 5`).
- **Method**: `GET`, redirects not followed.
- **Mutation**: each payload is **appended** to the original value
  (`host=127.0.0.1` → `host=127.0.0.1;sleep 3`).
- **Baseline**: 3 requests with the unmodified URL; **shared by all parameters of the
  same URL** (cached in a per-run dictionary). If the baseline cannot be measured, the
  parameter is `not_measured` and so are the other parameters of that URL.
- **Payload rounds**: for each of 6 variants, 3 requests; the first variant whose
  timings satisfy `time_confirmed` ends testing of that parameter.
- **Decision**: `time_confirmed(baseline, payload)` — median of the payload timings
  greater than the baseline median plus `max(2.5 s, 3 × population standard deviation
  of the baseline)`. Same function as A2.2.
- **Confidence**: always `medium` (`CmdInjProbe.confidence = "medium"`), never `high`:
  a delay alone does not prove that the shell interpreted the metacharacter, and
  network or server jitter can produce delays.

## C. Payload engineering

| Variant | Payload (appended) | Sent as | Shell construct | Expected effect if vulnerable |
|---|---|---|---|---|
| `semicolon` | `;sleep 3` | `%3Bsleep+3` | Command separator (POSIX) | Response ≈ 3 s slower |
| `pipe` | `\|sleep 3` | `%7Csleep+3` | Pipe | Same |
| `subshell` | `$(sleep 3)` | `%24%28sleep+3%29` | Command substitution | Same |
| `backtick` | `` `sleep 3` `` | `%60sleep+3%60` | Legacy command substitution | Same |
| `background` | `& sleep 3` | `%26+sleep+3` | Background operator (POSIX) / separator (cmd.exe) | Same |
| `windows_timeout` | `& timeout /t 3 /nobreak` | `%26+timeout+%2Ft+3+%2Fnobreak` | cmd.exe separator + `timeout` | Same |

Design constraints, pinned by tests:

- Only delay commands; no command output is read or stored
  (`test_command_output_is_never_read_or_stored`).
- `FORBIDDEN_CMD_TOKENS` (`cat`, `id`, `whoami`, `ls`, `dir`, `type`, `ping`, `curl`,
  `wget`, `nc`, `bash`, `sh`, `python`, `rm`, `del`, `>`, `<`, `chmod`, `&&`) are
  absent (`test_only_sleep_timeout_payloads_no_other_command`, `test_ping_is_never_used`).
  `ping` is excluded because it generates network traffic from the target.
- Every delay is at most 3 s (`test_sleep_never_exceeds_three_seconds`).

Limitations of the payload set:

- Contexts inside quotes (`"…$INPUT…"`) are reached only by `$(…)` and backticks.
- The Windows `timeout` command is commonly reported to exit immediately when its
  standard input is redirected, which is typical for processes spawned by web
  servers; the Windows variant may therefore not delay. This is `UNVERIFIED`: no test
  or lab in the repository exercises a Windows target.
- No PowerShell-specific variant.

## D. Detection algorithm

```text
candidates = first 5 (url, name) where is_cmd_param(name, value)
baselines = {}
for (url, name) in candidates:
    probe = CmdInjProbe(url, name)
    if url not in baselines:
        baselines[url] = ([elapsed(GET url) for 3 times], None)
                         or (None, "<cause>: baseline o'lchanmadi — <error>")
    base, why = baselines[url]
    if base is None or len(base) < 2:
        probe.reason = why; continue                               # stays not_measured
    probe.state = response                                         # counts as measured from here on
    probe.baseline_ms = median(base)
    for variant, payload in CMD_SLEEP_PAYLOADS:
        times = [elapsed(GET set_param(url, name, orig + payload)) for 3 times]
        if any request unmeasured:
            probe.reason = "<cause>: payload (<variant>) o'lchanmadi — <error>"; break
            # timeout -> "timeout: sleep payload javobi --timeout (N s) dan oshdi — ..."
            # observed adds "baseline tez, payload timeout — qo'lda tekshirish tavsiya
            # etiladi"; status and confidence unchanged (no signal)
        if time_confirmed(base, times):
            probe.confidence = medium; probe.variant = variant
            probe.payload_ms = median(times); break
evaluate: misconfigured if any signal; not_applicable / not_measured / ok
```

## E. False positives and false negatives

**False positives:** latency spikes affecting all three payload requests of one
variant but none of the three baseline requests; applications that are slow for
unusual input regardless of the characters (for example a timeout on DNS lookup of an
invalid host name built from the value). The relative threshold only mitigates jitter
that was visible in the baseline.

**False negatives:**

- Asynchronous execution (the command runs after the response is sent).
- Filtering of the specific metacharacters sent.
- Windows targets where `timeout` does not delay (see above).
- A delay that pushes the response beyond `--timeout`: the request becomes a
  measurement error and the parameter is not confirmed.
- **Partially measured parameters are reported as "no delay".** Once the baseline has
  been measured the parameter counts as measured; if later payload requests are not
  sent (budget) or fail, the check still reports `ok` for it. With a budget of 36 on
  the test harness, a parameter with zero payload requests was reported as
  `ok` / `kechikish yo'q`; only the scan-level `complete: false` revealed the gap
  ([discrepancies.md](../discrepancies.md#d5-partially-measured-a2-parameters-are-reported-as-no-signal)).

## F. Safety controls and suitability

| Control | Behaviour |
|---|---|
| Requests | Baseline 3 per URL + up to 18 per parameter; ≤ 105 total |
| Delay per request | ≤ 3 s requested; the confirming variant causes three delayed requests |
| Rate, parallelism, timeout | Scan-wide; one request at a time |
| Scope, redirects | In scope only; not followed |
| Data handling | Only timings (ms medians), variant name and confidence are stored |
| State change | The appended payload changes the value received by the application; if the application acts on it, the action is performed |
| Server-side execution | **Yes, on vulnerable hosts** (`sleep`/`timeout`); `& sleep 3` also starts the original command in the background on POSIX shells |

**Suitability.** Because success means process execution on the target and the
candidate filter selects almost every simple parameter, this check is appropriate
for controlled laboratory targets and for systems where the operator has explicit
authorization for intrusive testing. This is a recommendation; the code does not
restrict A2.5 differently from the other A2 checks.

## G. Testing

| Test file | Tests |
|---|---|
| `tests/test_a2_cmdinj.py` (22 collected cases) | `test_sleep_delay_is_medium_confidence_never_high`, `test_confidence_is_never_high_for_any_variant`, `test_jitter_only_is_not_confirmed`, `test_unstable_server_relative_threshold_rejects`, `test_sanitized_param_is_ok`, `test_baseline_shared_per_url`, `test_separate_urls_get_separate_baselines`, `test_only_sleep_timeout_payloads_no_other_command`, `test_ping_is_never_used`, `test_sleep_never_exceeds_three_seconds`, `test_command_output_is_never_read_or_stored`, `test_cmdinj_probe_has_no_body_field`, `test_candidate_selection`, `test_no_candidate_params_is_not_applicable`, `test_param_limit_is_five`, `test_budget_exhaustion_marks_not_measured`, `test_default_budget_fits_a_small_scan`, `test_cmdinj_does_not_change_coverage`, `test_cli_table_shows_a2_5`, `test_cli_json_a2_5`, `test_run_without_transport_is_unmeasured`, `test_a2_5_over_a_real_socket_with_real_delay` |

The real-socket test uses a 127.0.0.1 server that sleeps 0.4 s and replaces
`time_confirmed` with a 0.25 s threshold, so it checks the plumbing, not the 2.5 s
threshold against real network jitter.

**Untested:** Windows targets, real shells, partial measurement classification,
asynchronous execution.
