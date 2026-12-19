# Result classification

## 1. Terms

| Term | Meaning in Sergak Active |
|---|---|
| **Probe** | One measurement unit in the survey (`Page`, `ParamProbe`, `SqliProbe`, …). May consist of several HTTP requests |
| **Request journal entry** | One HTTP attempt, sent or not, with a stable ID such as `p0042` (`ActiveEvidence.probes`) |
| **Check result** | One core `Finding` per check, produced by `evaluate()` |
| **Defect** | An A1 finding with status `misconfigured` |
| **Signal** | An A2 finding with status `misconfigured`, plus a confidence level. A signal is **not** a confirmed vulnerability (decision AD-16) |

There is exactly one `Finding` per check per run. Individual parameters, files or
pages are listed inside it (`observed`, `issues`) and, for A2, in a structured list
(`reflections`, `injections`, `redirects`, `traversals`, `commands`).

## 2. Statuses

The active scanner uses the core `sergak/checks/base.py::Status` enum and no other
status values:

| Status | Generic meaning | A0 | A1 | A2 |
|---|---|---|---|---|
| `ok` | Measured, no problem | Consistent | No defect | No signal |
| `misconfigured` | Measured, problem (`quality < 1`) | Inconsistent (`quality` = consistent share) | Defect (`quality` = 0) | Signal (`quality` = 0) |
| `missing` | Control absent | A0.4 only: no path redirects to HTTPS | Not used | Not used |
| `not_applicable` | Nothing to test | e.g. no inner links | e.g. no `Allow` header, no parent directories | No candidate parameter |
| `not_measured` | Measurement failed or stage not reached | Errors, budget, block, out-of-scope redirect | Same | Same, or A2 disabled when evaluated programmatically |

Statuses such as `CONFIRMED`, `SUSPECTED`, `INCONCLUSIVE`, `NOT_TESTED` or `ERROR`
**do not exist**. The closest equivalents: a signal with confidence ≈ "suspected";
`not_measured` ≈ "inconclusive / not tested". Transport errors are request outcomes
(`timeout`, `tls_error`, `error`, …) in the journal, never finding statuses.
`SqliProbe.suspicious` and `CmdInjProbe.suspicious` are internal fields: for A2.2 it
only decides whether the time stage runs; for A2.5 it is set together with the signal.

### Labels in the table output

`cli.py` maps statuses to verdict words:

| Status | A0 (`VERDICT`) | A1 (`DEFECT_VERDICT`) | A2 (`VULN_VERDICT`) |
|---|---|---|---|
| `ok` | `PASS` | `TOZA` (clean) | `TOZA` |
| `misconfigured` | `FAIL` | `NUQSON` (defect) | `SIGNAL` |
| `missing` | `FAIL` | `NUQSON` | `SIGNAL` |
| `not_measured` | `O'LCHANMADI` | `O'LCHANMADI` | `O'LCHANMADI` |
| `not_applicable` | `TAALLUQLI EMAS` | `TAALLUQLI EMAS` | `TAALLUQLI EMAS` |

## 3. Confidence

Only A2 has confidence. Levels: `high` > `medium` > `low` (`rules.CONFIDENCE_RANK`).

| Check | Per-parameter confidence | Finding-level confidence (`a2_findings[].confidence`) |
|---|---|---|
| A2.1 | `high` (`html_text`), `low` (`attribute`) | `high` if any high, else `low` |
| A2.2 | `medium` (error), `high` (boolean or time); strongest of the methods | strongest over parameters |
| A2.3 | `high` (`location`), `medium` (`meta_js`) | `high` if any high, else `medium` |
| A2.4 | `high` | `high` |
| A2.5 | `medium` (always) | `medium` |

Confidence is `null` when there is no signal. Confidence is derived from the kind of
evidence, not from statistics across runs; no calibration against ground truth exists.

## 4. Reading `ok` correctly

For A2.1–A2.5 (since the D5 fix, `survey.py::settle` and each check's `evaluate`):

- **Parameter (probe).** A parameter is measured only when **every planned stage**
  was measured. A stage the algorithm skips on purpose is not planned (for example,
  the A2.2 time stage for a parameter that is not suspicious, or the remaining
  payloads after a confirmed signal). If there is no signal and a planned request
  was not measured, the probe is `not_measured`; its `reason` names the cause in the
  D6 format (`<cause>: <stage> o'lchanmadi — …`). A signal found in measured
  responses stands even if a later request was not measured.
- **Check.** Priority: (1) any parameter with a signal → `misconfigured`, even if
  others are `not_measured`; (2) no signal and any parameter `not_measured` →
  `not_measured` (issue `"<k>/<n> parametr to'liq o'lchanmadi: …"`); (3) every
  parameter fully measured, no signal → `ok`. `observed` lists every parameter.
- An `ok` from A2 is therefore a complete negative for the parameters it lists.
  A0 and A1 checks keep their own rules; for the scan as a whole read `complete` and
  `stop_reason`.
- Tests: `sergak-active/tests/test_a2_partial.py`.
- For A2, "no signal" never means "not vulnerable": it means the specific payloads did
  not trigger the specific detection rule.

## 5. JSON output

`cli.py::render_json` produces one object (no `schema_version`; not a core `Report`):

| Key | Content |
|---|---|
| `plugin_version` | `sergak_active.__version__` (`0.12.0`) |
| `rules_version` | Core rules (`rules-v2.3.1`); A0 depends on them |
| `active_rules_version` | Plugin rules (`active-rules-v5`); A1 and A2 depend on them |
| `target` | `requested`, `host`, `port` |
| `complete`, `stop_reason` | Scan completeness; `stop_reason` such as `budget_exhausted`, `blocked`, `throttled`, `interrupted`, `error`, `redirect_limit` |
| `variants` | A0.1 host variants: state, status, location, five headers, core results |
| `survey` | All survey metadata (`Survey.to_dict()`), including `params`, `sqli`, `redirects`, `traversal`, `cmdinj` |
| `coverage` | `label` (`T_cov(page)`), `scope` (`page_controls`), `profile`, `E`, `E_act`, `t_cov_page`, `c`, `variants`, `reason` |
| `findings` | A0 findings (`finding_to_dict`), `phase: "active"`, `probe_ids` |
| `a1_findings` | A1 findings with `cwe` |
| `a2_findings` | A2 findings (empty without `--active-vuln`), each with `confidence` and a structured list |
| `active` | `ActiveEvidence`: `scope` (hosts, wildcards, pinned, allow_private), `probes` (journal), `budget` |

Structured A2 lists:

| Check | Key | Item fields |
|---|---|---|
| A2.1 | `reflections` | `parameter`, `url`, `context`, `confidence`, `cwe` |
| A2.2 | `injections` | `parameter`, `url`, `methods`, `confidence`, `db`, `cwe` |
| A2.3 | `redirects` | `parameter`, `url`, `mechanism`, `confidence`, `cwe` |
| A2.4 | `traversals` | `parameter`, `url`, `signature`, `confidence`, `cwe` |
| A2.5 | `commands` | `parameter`, `url`, `variant`, `confidence`, `cwe` |

Example `a2_findings` item, produced from a local 127.0.0.1 test stand during this
documentation work (trimmed):

```json
{
  "check_id": "a2_1_reflected_xss",
  "name": "Aks etgan XSS signali (A2.1)",
  "status": "misconfigured",
  "quality": 0.0,
  "observed": ["q (http://example.uz:43891/search?q=salom) — HTTP 200, html: reflection html_text (ishonch yuqori)"],
  "issues": ["q (http://example.uz:43891/search?q=salom): marker filtrlanmagan HTML matnida qaytdi — ishonch yuqori (CWE-79)"],
  "recommendation": "Foydalanuvchi kiritgan qiymatni javobga chiqarishdan oldin kontekstga mos kodlang (HTML-escape); …",
  "cwe": "CWE-79",
  "owasp": "",
  "phase": "active",
  "probe_ids": ["p0025", "p0026"],
  "confidence": "high",
  "reflections": [{"parameter": "q", "url": "http://example.uz:43891/search?q=salom",
                   "context": "html_text", "confidence": "high", "cwe": "CWE-79"}]
}
```

Human-readable strings (`name`, `observed`, `issues`, `recommendation`) are in Uzbek.

## 6. Evidence

| Evidence | Where |
|---|---|
| Which requests a finding used | `Finding.probe_ids` → `active.probes[].id` |
| What each request was | `active.probes[]`: method, full URL, host, pinned IP, port, sent, outcome, status, bytes, truncated, start time, elapsed ms, error, origin |
| What was measured | `survey` sections (metadata only) |
| Why something is a problem | `Finding.issues` |
| What was observed | `Finding.observed` |

Response bodies are never part of the evidence (AD-7).

## 7. CWE mapping

| Check | CWE | Constant |
|---|---|---|
| A1.1 | CWE-650 | `rules.CWE_HTTP_METHODS` |
| A1.2 | CWE-942 | `rules.CWE_CORS` |
| A1.3 | CWE-538 | `rules.CWE_EXPOSED_FILES` |
| A1.4 | CWE-548 | `rules.CWE_DIRECTORY_LISTING` |
| A1.5 | CWE-209 | `rules.CWE_VERBOSE_ERRORS` |
| A2.1 | CWE-79 | `rules.CWE_REFLECTED_XSS` |
| A2.2 | CWE-89 | `rules.CWE_SQL_INJECTION` |
| A2.3 | CWE-601 | `rules.CWE_OPEN_REDIRECT` |
| A2.4 | CWE-22 | `rules.CWE_PATH_TRAVERSAL` |
| A2.5 | CWE-78 | `rules.CWE_COMMAND_INJECTION` |

A0 checks have no CWE. The `owasp` field is empty for all active checks.

## 8. Severity

`NOT IMPLEMENTED`. There is no severity, CVSS or risk score. Ordering in the output is
fixed by check ID, not by importance.

## 9. Deduplication

- Parameterized URLs are deduplicated by full URL; parameter names by name within a
  URL. The same parameter name on two different URLs is tested and reported twice.
- Inner paths are deduplicated by path.
- Each check yields one finding; there is no cross-check deduplication (a parameter
  can appear in A2.1, A2.2 and A2.5 results at the same time).

## 10. How results are exposed

| Channel | Available |
|---|---|
| CLI table (stdout) | Yes |
| CLI JSON (`--json`, stdout) | Yes |
| Files written by the tool | No |
| Sergak API / database | No (server refuses the plugin) |
| Frontend | Local viewer `/hisobot` reads a JSON file in the browser only (`frontend/src/local-report.js`, `frontend/src/pages/LocalReport.jsx`); it recognizes the active format by `plugin_version` + `active_rules_version` |

## 11. Relation to P/E/T

- The passive report's **P** (nominal coverage), **E** (effective protection) and
  **T** = (P − E) / P are computed only by `sergak passive`. `sergak active` does not
  compute or modify them.
- A1 and A2 results never enter P, E, T or `T_cov(page)` (decision AD-9; asserted by
  `tests/test_a1.py::test_a1_findings_do_not_enter_e_e_act_or_t_cov`,
  `tests/test_a2.py::test_a2_findings_do_not_change_coverage`,
  `tests/test_a2_sqli.py::test_sqli_does_not_change_coverage`,
  `tests/test_a2_redirect_traversal.py::test_a2_3_a2_4_do_not_change_coverage`,
  `tests/test_a2_cmdinj.py::test_cmdinj_does_not_change_coverage`).
- A0 contributes to a separate metric, `T_cov(page)` = (E − E_act) / E over page-level
  controls of the home page, where E_act discounts each control by its consistency
  `c_k` across inner pages and the error page. Its scope is labelled
  `page_controls` because TLS and DNS controls are excluded; it is therefore not
  numerically comparable with the passive T. See
  [checks/a0-consistency.md](checks/a0-consistency.md#t_covpage--coverage-metric).
