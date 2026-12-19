# Testing and evaluation

This document separates **software correctness** (does the code do what it is
designed to do?) from **detection effectiveness** (how often are its signals right on
real applications?). The repository has extensive evidence for the first. For the
second it has evaluation infrastructure (`testbed/`) but no live results yet.

## 1. Test environment

- Location: `sergak-active/tests/` (pytest).
- Install and run:

  ```bash
  python -m pip install -e ".[dev]" -e ./sergak-active
  python -m pytest -q sergak-active/tests
  ```

- Network isolation: `sergak-active/tests/conftest.py::no_network` (autouse) patches
  `socket.connect`, `connect_ex`, `sendto` and `getaddrinfo` so that any non-loopback
  connection or DNS lookup fails the test.
- Fakes: `FakeClock` (sleep advances virtual time), `FakeResolver`, fake connectors
  such as `tests/test_a0_family.py::PathSite` that route requests to Python handlers.
- Real-socket tests use a temporary `http.server` on `127.0.0.1`.
- CI (`.github/workflows/tests.yml`): a job "sergak-active (plagin ulanishi)" runs the
  suite; a separate job installs the plugin next to the API and asserts that
  `sergak-api check-image` fails and that the API/worker refuse to start.

State at the documented commit (`66549a4` plus this documentation): **1185 passed**
(903 code tests and 282 documentation-reference cases) in the development
environment, where `sergak_api` is installed. Without `sergak_api`,
`tests/test_server_guard.py` is skipped; it runs in the CI guard job.

## 2. Level 1 — unit tests

"Functions" counts `def test_…` definitions; "collected" counts the cases pytest
runs, including parametrizations (`pytest --collect-only`).

| Area | Test file(s) | Functions | Collected |
|---|---|---|---|
| Scope parsing and membership | `test_scope.py` | 9 | 37 |
| DNS pinning, private-address policy | `test_scope_gate.py` | 19 | 54 |
| Transport: methods, headers, limits, rate, budget, redirects, throttling, WAF, journal | `test_transport.py` | 56 | 123 |
| Link extraction | `test_links.py` | 13 | 13 |
| Plugin wiring, passive isolation | `test_plugin.py` | 8 | 28 |
| A0.1 | `test_a0_1.py` | 27 | 30 |
| A0.2–A0.5, `T_cov(page)` | `test_a0_family.py` | 55 | 57 |
| A1.1, A1.2 | `test_a1.py` | 30 | 55 |
| A1.3–A1.5, signature tables | `test_a1_bodies.py` | 50 | 205 |
| A2.1 and A2 infrastructure | `test_a2.py` | 29 | 29 |
| A2.2 | `test_a2_sqli.py` | 24 | 24 |
| A2.3, A2.4 | `test_a2_redirect_traversal.py` | 27 | 27 |
| A2.5 | `test_a2_cmdinj.py` | 22 | 22 |
| A2.2/A2.5 not-measured reasons (D6) | `test_a2_reasons.py` | 16 | 25 |
| A2.1–A2.5 partial measurement and check priority (D5) | `test_a2_partial.py` | 10 | 34 |
| CLI behaviour, consent, exit codes, output | `test_cli.py` | 32 | 52 |
| Interactive mode | `test_interactive.py` | 23 | 61 |
| Documentation references (`path::symbol`, relative links and anchors in `docs/active-scanner/`) | `test_docs_refs.py` | 4 | one case per reference or link (282 at this commit) |
| Server guard | `test_server_guard.py` | 4 | 4 (skipped without `sergak_api`) |

Coverage of the topics requested for unit testing:

| Topic | Covered by |
|---|---|
| Payload generation | marker format; forbidden SQL keywords; sleep ≤ 3 s; read-only traversal tokens; command token allow-list |
| Request construction | `test_transport.py::test_only_get_head_and_options`, `::test_origin_is_the_only_extra_header`, `::test_user_agent` |
| Response parsing | signature tables (`test_a1_bodies.py`), reflection contexts, boolean fingerprints, `Location` parsing |
| Signal detection | per-check tests listed in each check document |
| Classification | `ok`/`misconfigured`/`not_applicable`/`not_measured` paths for each check |
| Safety controls | scope, pinning, private addresses, limits, redirect policy, WAF/throttle stops, no bodies stored, no disk writes |

## 3. Level 2 — integration tests

| Kind | Present? | Evidence |
|---|---|---|
| End-to-end CLI against a fake site | Yes | `test_cli_e2e.py` (5 cases), `test_cli.py` |
| Local HTTP stand on 127.0.0.1 with real sockets and real delays | Yes | `test_transport_localhost.py` (16 cases), `test_family_e2e.py` (2 cases), and one `*_over_a_real_socket*` test per A2 module |
| TLS with real certificates on localhost | Yes | `test_transport_localhost.py::test_tls_sni_and_certificate_use_host_name_while_connecting_to_ip` |
| OWASP Juice Shop | Infrastructure only | `testbed/docker-compose.yml`; no live run yet |
| DVWA | Infrastructure only | `testbed/docker-compose.yml` (DVWA A without, DVWA B with authentication); no live run yet |
| Other deliberately vulnerable applications or containers | Infrastructure only | Thirteen synthetic nginx targets (`testbed/synthetic/`, `testbed/nginx/synthetic.conf`), eight of them the T_cov(page) stand (`testbed/docs/methodology.md` §13); no live run yet |

The local stands are purpose-built Python handlers that implement exactly the
behaviour a test expects. They verify plumbing and decision logic, not behaviour
against real frameworks, databases or shells. Two real-socket A2 tests
(A2.2, A2.5) replace `time_confirmed` with a 0.25 s threshold to keep the test fast.

## 4. Level 3 — detection evaluation

**No detection results exist yet.** The evaluation infrastructure is in `testbed/`
(DECISIONS entry 98): a labelled ground truth (`testbed/ground_truth.json`), an
independent evaluator (`testbed/evaluate.py`), direct and seeded scan modes, and a
methodology (`testbed/docs/methodology.md`). Its structural and evaluator tests run in
CI; live scans need a Docker machine and have not been run. There is no measured
precision or recall and no comparison with another scanner. OWASP ZAP and
Nikto are mentioned in `review/DECISIONS.md` only as analogies for design decisions.

Passing unit tests does not establish real-world accuracy: the tests define the
expected behaviour with the same assumptions as the implementation (for example, the
A2.1 test site reflects input without escaping, so the case of a correctly escaping
site is never exercised).

### 4.1 Evaluation method

The method below was written before `testbed/` existed. `testbed/docs/methodology.md`
is the authoritative, implemented version (outcome classes, denominators, the
`inconclusive` class for partially measured parameters).

1. **Ground truth.** Build or select targets with documented, labelled instances:
   for each (URL, parameter, vulnerability class) a label *vulnerable* or *not
   vulnerable*. Include deliberately safe counterparts (escaped output, prepared
   statements, allow-listed redirects, canonicalized paths, no shell) because false
   positives can only be measured on negatives.
2. **Unit of counting.** One (URL, parameter, check) triple. Only triples the scanner
   can reach (linked from the home page with a query string) belong to the
   *reachable* population; report recall separately for the reachable population and
   for all labelled instances.
3. **Counting rules.** TP: signal on a vulnerable triple. FP: signal on a
   non-vulnerable triple. FN: no signal on a vulnerable triple. TN: no signal on a
   non-vulnerable triple. A `not_measured` triple is counted separately, not as a
   negative.
4. **Metrics.** Precision = TP / (TP + FP); Recall = TP / (TP + FN);
   F1 = 2 · P · R / (P + R). Report per check and per confidence level
   (`high`/`medium`/`low`), because confidence levels are meant to differ in
   precision.
5. **Repetitions.** Repeat each scan several times (time-based checks are
   stochastic) and report the variation.
6. **Comparison** (possible future work): run OWASP ZAP or another scanner on the same
   targets with a configuration restricted to the same inputs, and compare on the same
   triples.

### 4.2 Reproducibility record

For any evaluation, record:

| Item | Source |
|---|---|
| Target application, version, configuration, database, OS | Lab notes |
| Scanner versions | `plugin_version`, `rules_version`, `active_rules_version` in the JSON |
| Command line | Including `--rate`, `--budget`, `--timeout`, `--active-vuln`, `--scope` |
| Scope and pinned IPs | `active.scope` |
| Authentication state | Always unauthenticated (the scanner sends no cookies) |
| Network environment | Same host, LAN or Internet; latency and jitter |
| Completeness | `complete`, `stop_reason`, per-probe `reason` |
| Repetition count and results of each repetition | Lab notes |
| Ground-truth definition and labels | Lab notes |
