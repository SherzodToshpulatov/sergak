# Limitations and future work

All items describe the implementation at plugin 0.12.0 / `active-rules-v5`.

## 1. Detection limitations

- **Signals, not proof.** No A2 check confirms exploitability; confidence levels are
  qualitative and uncalibrated.
- **A2.1** (v2) tells escaped from raw output by the context's decisive metacharacter;
  it has no RCDATA handling (a raw `<` in `<title>` is `high`), treats comments as an
  unquoted attribute and does not analyse JavaScript strings beyond raw `<`/quotes
  ([checks/reflected-xss.md](checks/reflected-xss.md#e-false-positives-and-false-negatives)).
- **A2.2** covers single-quoted string contexts with one tautology pair; numeric and
  other contexts are not covered; no time payload for SQLite or Oracle; the boolean
  test compares only status and length.
- **A2.3** sends two payloads without encoding or parser-confusion variants;
  client-side redirects are searched in the first 4 KB only.
- **A2.4** uses four-level traversal chains and two target files; appended extensions
  and absolute paths are not handled.
- **A2.5** is time-based only, depends on synchronous execution, and its Windows
  variant may not delay in non-interactive contexts (`UNVERIFIED`).
- Body inspection uses prefixes (4 KB for signatures, 64 KB for markers).
- A1.1 reads a declaration and does not check that methods work.

## 2. Coverage limitations

- Inputs come only from `<a href>` links on the **home page**: at most 20 paths and
  10 parameterized URLs; no crawling beyond depth 1 (AD-12).
- Only query parameters of GET URLs; no forms, POST bodies, JSON APIs, headers,
  cookies or path segments. `--allow-forms` is `PLANNED`, `NOT IMPLEMENTED`.
- No JavaScript execution; single-page applications whose links are built by scripts
  expose no inputs.
- No authentication; everything behind a login is unreachable.
- Per-check caps: A2.1 30 pairs; A2.2–A2.5 5 parameters each.

## 3. Performance limitations

- Strictly sequential (parallelism 1), default 2 requests/s.
- Worst case A0 + A1 + A2 = 334 requests before retries; with the default budget of
  150 the later A2 stages are frequently not measured. Use `--budget 500` with
  `--active-vuln`.
- Time-based checks add up to 3 s per delayed request; a 429/503 can add 30–120 s of
  waiting per occurrence.

## 4. Safety limitations

- Consent is self-declared; interactive `ha` enables A2 without `--i-understand`.
- No exclusion of state-changing endpoints or sensitive parameters.
- SQL always-true and time conditions are appended with `AND` since F3 (0.13.0.dev0): they
  apply only to rows the original value already selects, so they no longer broaden a
  statement or sleep once per row. They still reach state-changing GET endpoints, and the
  stacked SQL Server delay runs a second statement.
- A2.5 executes `sleep`/`timeout` on vulnerable hosts.
- Full request URLs (including original query values) are stored unmasked in the output.
- No `SIGTERM` handling; server-side work started by a payload is never cancelled.
- See [safety-and-authorization.md](safety-and-authorization.md#9-threat-model).

## 5. Reporting limitations

- A0 and A1 checks return `ok` when at least one probe was measured, even if others
  were not; A2 checks no longer do (D5 resolved,
  [discrepancies.md](discrepancies.md#d5-partially-measured-a2-parameters-are-reported-as-no-signal)).
- No severity, no deduplication across checks, no `schema_version` in the JSON.
- Human-readable strings are in Uzbek only.

## 6. Environmental limitations

- Time-based decisions depend on network and server jitter between the scanner and
  the target; three baseline samples estimate it.
- WAFs, CDNs and rate limiters can stop the scan (by design) or alter responses.
- IPv4 is preferred when pinning; a host reachable only over IPv6 from the scanning
  machine works only if no IPv4 address is returned.
- One pinned IP per host: load-balanced hosts are measured through one backend address.

## 7. Scientific evaluation limitations

- No ground-truth dataset, no precision/recall/F1, no comparison with another scanner
  ([testing-and-evaluation.md](testing-and-evaluation.md#4-level-3--detection-evaluation)).
- Tests use purpose-built handlers that encode the same assumptions as the
  implementation.

## 8. Future work (recommendations, not implemented)

| Area | Recommendation |
|---|---|
| XSS context analysis | Send a second, non-executing probe with `<`, `"`, `'` around the marker to observe encoding; add JavaScript, comment and RCDATA contexts |
| SQLi analysis | Numeric-context payloads; content-similarity comparison instead of length |
| Reporting | Add `schema_version` (DECISIONS entry 97) and a separate `reason_code` with it. Done: precise reasons (D6), partially measured A2 parameters as `not_measured` (D5) |
| Parameter discovery | GET forms, inner pages, sitemap; opt-in POST testing (`--allow-forms`, AD-11) |
| Safety | Exclusion lists for sensitive parameter names and state-changing endpoints; masking of query values in output; stricter A2 opt-in matching AD-18; per-check opt-in for A2.5 |
| Authentication | Opt-in session support for authorized tests |
| Lab coverage | Built: `testbed/` (Juice Shop, DVWA, thirteen synthetic nginx targets — eight of them the T_cov(page) stand — DECISIONS entries 98 and 100). Live runs and results do not exist yet |
| Accuracy evaluation | Evaluator and ground truth built (`testbed/evaluate.py`, `testbed/ground_truth.json`); measured precision/recall await the live runs |
| Tool comparison | Reproducible OWASP ZAP comparison on the same reachable inputs |
| Local Agent | `UNVERIFIED`: no "Local Agent" component exists in the repository; any integration would be new design work |
