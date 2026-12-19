# Development guide: adding an active check

This guide follows the conventions of the existing checks. Read
[architecture.md](architecture.md) first.

## 1. Rules of the codebase

| Rule | Reason / enforcement |
|---|---|
| All network access goes through `ActiveTransport` | `tests/test_transport.py::test_no_other_network_code_in_package` |
| Measurement (`survey.py` or a `measure` method) is separate from evaluation (`evaluate`) | Evaluation must be pure and testable without a network |
| Never store response bodies or matched text; store names, enums, booleans, numbers | AD-7; per-check `*_has_no_body_field` tests |
| Measurement errors are `not_measured`, never a defect or signal | Core principle; AD-6 |
| A1/A2 results never enter P/E/T or `T_cov(page)` | AD-9; coverage-independence tests |
| A2 checks run only with `--active-vuln` | AD-18 |
| A2 checks report a signal with confidence, never "vulnerability found" | AD-16 |
| Test only existing GET parameters; never invent names | AD-17 |
| Rule changes bump `ACTIVE_RULES_VERSION` (`active-rules-vN`) | AD-10 |
| Core rules (`rules-v2.x`) and the core package stay unchanged | Plugin depends on `sergak==0.5.0` |
| Tests must not reach the network | `tests/conftest.py::no_network` |

## 2. Extension points

| Extension point | Location |
|---|---|
| Check base class and result model | `sergak/checks/base.py::Check`, `::Finding`, `::Status`, `::Phase` |
| Registration | `sergak/registry.py::register` (decorator) |
| Plugin module list | `sergak_active/checks/__init__.py` (imports and `__all__`) |
| Detection rules, payloads, CWE constants | `sergak_active/rules/__init__.py` |
| Measurement | `sergak_active/survey.py` (probe dataclass, `Survey` field, `_measure_*`, `collect`) |
| Parameter source | `sergak_active/links.py::extract_parametrized`, `survey.py::_candidate_params` |
| Request execution | `ActiveTransport.request` (no redirects) or `.fetch` (in-scope redirects) |
| Baseline guard | `survey.py::no_baseline` |
| CLI grouping and output | `sergak_active/cli.py`: `SURVEY_CHECKS` / `DEFECT_CHECKS` / `VULN_CHECKS`, `TITLES`, `_survey_rows`, `_vuln_confidence`, `a2_findings_json` |

## 3. Step by step (A2 example)

1. **Rules** (`rules/__init__.py`): add the CWE constant, candidate predicate,
   payload tuple, and a classifier that returns a name/enum/bool. Add a
   forbidden-token tuple if the payloads must never contain certain strings. Bump
   `ACTIVE_RULES_VERSION`.
2. **Probe model** (`survey.py`): a dataclass with `url`, `parameter`, `state`,
   `status`, the decision fields, `reason`, `probe_ids`, a `measured` property, a
   `signal` property and `to_dict()`. No `body` field.
3. **Survey field**: add `Survey.<name>: list | None = None` and include it in
   `Survey.to_dict()`.
4. **Measurement**: write `_measure_<name>(transport, home_body, home_url, in_scope)`
   using `_candidate_params(..., predicate, limit)` and `transport.request("GET",
   set_param(url, name, value))`. Record `ex.probe_ids`; on `not ex.measured` set
   the reason with `_stage_reason(ex, transport, stage)` and stop; finish with
   `settle(probe, missed)` so that a parameter with an unmeasured planned stage and no
   signal is `not_measured` (D5). In the check, use the A2 priority (signal →
   `misconfigured`; any not measured → `not_measured`; else `ok`) and
   `unmeasured_line` / `unmeasured_issue` from `survey.py`.
5. **Wire into `collect`** inside `if active_vuln:` after the existing stages.
6. **Check module** (a new file in `sergak-active/sergak_active/checks/`, named like
   the existing `a2_1.py` … `a2_5.py`): subclass `Check`, `@register`, set
   `check_id`, `name`, `phase = Phase.ACTIVE`, `recommendation`, `cwe`; implement
   `run()` as unmeasured and `evaluate(survey)` with the common decision sequence;
   export `hits(survey)`.
7. **Plugin list**: import the module in `checks/__init__.py` and add it to `__all__`.
8. **CLI** (`cli.py`): add the class to `VULN_CHECKS`, a `TITLES` entry, rows in
   `_survey_rows`, a branch in `_vuln_confidence`, and a branch in `a2_findings_json`.
9. **Versions**: bump `sergak_active/__init__.py::__version__` and
   `sergak-active/pyproject.toml` `version`.
10. **Tests**: see section 5; update the tests that pin the check list and versions
    (`tests/test_plugin.py` lists all active check IDs and asserts 15 checks and the
    module list; `tests/test_a2.py` lists A2 check IDs; several files assert
    `active-rules-v5`).
11. **Documentation**: the package README, this documentation set, and a new entry in
    `review/DECISIONS.md`.

## 4. Minimal illustrative example

The following is **illustrative pseudocode** in the style of the project. It is not a
check that exists, and it is not meant to be added as is.

```python
# rules/__init__.py (illustrative)
CWE_EXAMPLE = "CWE-000"
EXAMPLE_PARAMS = frozenset({"example"})
EXAMPLE_PAYLOADS = (("plain", "sgk-example"),)

def is_example_param(name, value):
    return name.lower() in EXAMPLE_PARAMS

def example_signature(body) -> str | None:
    head = _head(body)                     # first 4096 bytes, latin-1
    return "example_sig" if "EXAMPLE-SIGNATURE" in head else None
```

```python
# survey.py (illustrative)
@dataclass
class ExampleProbe:
    url: str
    parameter: str
    state: str = NOT_MEASURED
    status: int | None = None
    signature: str | None = None
    confidence: str | None = None
    reason: str | None = None
    probe_ids: list = field(default_factory=list)

    @property
    def measured(self): return self.state != NOT_MEASURED
    @property
    def signal(self): return self.confidence is not None
    def to_dict(self): ...

def _measure_example(transport, home_body, home_url, in_scope) -> list:
    out = []
    for url, name in _candidate_params(home_body, home_url, in_scope, is_example_param, 5):
        probe, ids = ExampleProbe(url=url, parameter=name), []
        for _, payload in EXAMPLE_PAYLOADS:
            ex = transport.request("GET", set_param(url, name, payload))
            ids.extend(ex.probe_ids)
            if not ex.measured:
                probe.reason = _unmeasured(ex)
                break
            probe.state, probe.status = RESPONSE, ex.status
            sig = example_signature(ex.body)
            if sig:
                probe.signature, probe.confidence = sig, "medium"
                break
        probe.probe_ids = ids
        out.append(probe)
    return out
```

```python
# checks/a2_x.py (illustrative)
@register
class ExampleCheck(Check):
    check_id = "a2_x_example"
    name = "Example signal (A2.x)"
    phase = Phase.ACTIVE
    recommendation = "..."
    cwe = CWE_EXAMPLE

    def run(self, evidence):
        return self.unmeasured("active check: measured only by `sergak active --active-vuln`")

    def evaluate(self, survey):
        f = no_baseline(self, survey)
        if f is not None:
            return f
        probes = survey.example
        if probes is None:
            return self.unmeasured("A2 disabled")
        signals = [p for p in probes if p.signal]
        if signals:
            f = self.finding(present=True, quality=0.0, issues=[...])
        elif not probes:
            f = self.finding(present=False, applicable=False, issues=["no candidate"])
        elif not any(p.measured for p in probes):
            f = self.unmeasured("no parameter measured")
        else:
            f = self.finding(present=True, quality=1.0)
        f.probe_ids = [i for p in probes for i in p.probe_ids]
        return f
```

## 5. Tests to write

Follow `tests/test_a2_cmdinj.py` as the most recent template:

| Test | Purpose |
|---|---|
| Signal on a vulnerable handler, with the expected confidence | Positive path |
| No signal on a safe handler | Negative path |
| Candidate selection and limit | Predicate and cap |
| No candidates → `not_applicable` | Applicability |
| Budget exhaustion → `not_measured`, unsent journal entries | Completeness |
| Probe dataclass has no `body` field; JSON/table contain no body marker | AD-7 |
| Payload invariants (forbidden tokens, maximum delay) | Safety |
| Coverage unchanged with and without the check | AD-9 |
| `run()` without transport is `not_measured` | Phase isolation |
| CLI table and JSON contain the new check | Output |
| One real-socket test on `127.0.0.1` | Transport integration |

Use `FakeClock` for timing, `FakeResolver` for DNS, and `PathSite`-style connectors
for responses. Never call a real external host.

## 6. Running the suites

```bash
python -m pip install -e ".[dev]" -e ./sergak-active
python -m pytest -q sergak-active/tests          # plugin
python -m pytest -q tests                        # core (separate environment without the plugin)
```

The core and API test environments must not contain the plugin; the API tests fail
by design if it is installed.
