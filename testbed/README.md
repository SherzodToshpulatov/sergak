# Sergak active-scanner evaluation testbed

A reproducible laboratory for measuring what `sergak active` detects, what it misses,
and why. The testbed is evaluation infrastructure only: it does not modify the scanner,
its rules or its detection logic, and the evaluator compares saved scanner output with an
independent ground truth from outside the scanner (decision AD-19).

**Current version in this repository:** plugin `sergak-active` 0.13.0
(`active-rules-v6`), core `sergak` 0.5.0 (`rules-v2.4`). The published experiments below
were made with the versions listed there; they are not results of any other version.

## Published experiments

Live runs against local Docker containers. Each directory holds the summary, the evaluator
output, the metadata and the raw scans.

| Experiment | Experiment ID | Target groups | `sergak-active` | Active rules | Core rules |
|---|---|---|---|---|---|
| [`tcov-2026-12-20`](published/tcov-2026-12-20/) | `exp-20261220T064614Z-5ecb28` | `synthetic` | 0.12.0 | `active-rules-v5` | `rules-v2.3.1` |
| [`v1-baseline-2026-12-20`](published/v1-baseline-2026-12-20/) | `exp-20261220T075830Z-221a35` | `dvwa-noauth`, `juice-shop` | 0.12.0 | `active-rules-v5` | `rules-v2.3.1` |
| [`v2-2026-12-22`](published/v2-2026-12-22/) | `exp-20261222T053203Z-7a8140` | `dvwa-noauth`, `juice-shop` | 0.13.0 | `active-rules-v6` | `rules-v2.4` |
| [`v2-2026-12-22/synthetic-regression`](published/v2-2026-12-22/synthetic-regression/) | `exp-20261222T055020Z-c5e199` | `synthetic` | 0.13.0 | `active-rules-v6` | `rules-v2.4` |
| [`holdout-2026-12-22`](published/holdout-2026-12-22/) | `exp-20261222T114256Z-2bc99a` | `vulnerableapp` | 0.13.0 | `active-rules-v6` | `rules-v2.4` |

| Document | Content |
|---|---|
| [docs/methodology.md](docs/methodology.md) | Research design, evaluation modes, outcome classes, metric definitions and denominators, budget limitation, known limitations |
| [docs/ground-truth-schema.md](docs/ground-truth-schema.md) | Ground-truth file format and the cases it contains |
| [results/README.md](results/README.md) | Layout of an experiment directory |

## Contents

| Path | Purpose |
|---|---|
| `docker-compose.yml` | Juice Shop, DVWA A (authentication disabled) + MariaDB, DVWA B (authentication required), three seed proxies, one synthetic nginx container |
| `ground_truth.json` | Targets, seeds, positive cases, declared negatives, A0/A1 expectations, exclusions |
| `seed.py` | Generates the seed-proxy nginx configuration and `seeds/seeds.json` from the ground truth |
| `nginx/` | Shared `nginx.conf`, synthetic targets (`synthetic.conf`), header snippets, generated seed proxies |
| `synthetic/` | Static files of the thirteen synthetic targets (eight of them form the T_cov(page) stand) |
| `run_experiment.py` | Runs the live scans on the Docker PC and records metadata (standard library only) |
| `evaluate.py` | Independent evaluator: saved scans + ground truth → `evaluation.json`, `summary.md` (standard library only) |
| `tests/` | Unit, contract and structural tests (no Docker, no network) |

## Architecture

```mermaid
flowchart LR
    subgraph PC["Docker PC (loopback only)"]
        S["sergak active<br/>(unmodified)"]
        subgraph C["docker compose"]
            JS["juice-shop :3000"]
            DA["dvwa-noauth :8081<br/>DVWA A"]
            DB["dvwa-auth :8083<br/>DVWA B"]
            SJ["seed-juice-shop<br/>:3101-3102"]
            SA["seed-dvwa-noauth<br/>:8111-8116"]
            SB["seed-dvwa-auth<br/>:8121-8125"]
            SY["synthetic<br/>:8201-8213"]
        end
    end
    S -- "direct mode" --> JS
    S -- "direct mode" --> DA
    S -- "direct mode" --> DB
    S -- "seeded mode" --> SJ --> JS
    S -- "seeded mode" --> SA --> DA
    S -- "seeded mode" --> SB --> DB
    S -- "A0/A1 and negatives" --> SY
    S --> R["results/EXPERIMENT_ID/scans/*.json"]
    R --> E["evaluate.py + ground_truth.json"]
    E --> O["evaluation.json, summary.md"]
```

- **Direct mode** scans the application origin. Sergak extracts candidate parameters
  itself (home-page `<a href>` links only, at most 10 URLs) and then tests them.
- **Seeded mode** scans a seed-proxy port. The proxy answers `GET /` with a static page
  containing exactly one link (a ground-truth URL) and forwards every other request
  unchanged to the application. Sergak's candidate input is replaced; its detection
  engine, scope checks and request behaviour are not. Details:
  [docs/methodology.md](docs/methodology.md#2-direct-and-seeded-evaluation).

## Division of work

| Step | Without Docker (development machine, CI) | Docker host |
|---|---|---|
| Compose file, nginx configuration, ground truth, evaluator, tests | Created | Used as committed |
| Structural tests, evaluator unit tests, scanner-contract tests | **Run** (also in the CI job `testbed`) | Optional |
| `docker compose config` | **Run** in the CI job `testbed` (syntax only; CI starts no testbed container) | Run |
| `docker compose up`, live scans, evaluation, results | Not possible | See the status by target group |

Status of the live experiments by target group ("Run" = part of a published experiment):

| Target group | Status | Published experiments |
|---|---|---|
| `synthetic` | Run | `tcov-2026-12-20`, `v2-2026-12-22/synthetic-regression` |
| `dvwa-noauth` (DVWA A) | Run | `v1-baseline-2026-12-20`, `v2-2026-12-22` |
| `juice-shop` | Run | `v1-baseline-2026-12-20`, `v2-2026-12-22` |
| `vulnerableapp` (holdout) | Run | `holdout-2026-12-22` |
| `dvwa-auth` (DVWA B) | **NOT RUN** | — |

# Part A — development machine (no Docker)

```bash
python testbed/seed.py --check            # generated seed files are current
python -m pytest -q testbed/tests         # evaluator, ground truth, seeds, synthetic, contract
```

`tests/test_compose.py` needs PyYAML and `tests/test_scanner_contract.py` needs the
plugin; both are skipped when the dependency is missing, unless
`TESTBED_REQUIRE_YAML=1` / `TESTBED_REQUIRE_PLUGIN=1` is set (the CI job sets both). `tests/test_legacy_renegotiation.py`
needs `tlslite-ng==0.8.2` (test-only, LGPL-2.1, not shipped): it starts a loopback
TLS 1.2 server without RFC 5746 support and checks the rules-v2.4 legacy retry of the
real HTTP and TLS collectors (DECISIONS.md, 103); `TESTBED_REQUIRE_TLSLITE=1` turns
the skip into a failure (set in CI). Install
the plugin only in a separate virtual environment, never in an environment that
runs the Sergak API or worker (they refuse to start when the plugin is present).

# Part B — live experiment on the Docker PC

## B.1 Prerequisites

| Requirement | Version / note |
|---|---|
| Docker Engine | 24 or newer (recommended) |
| Docker Compose plugin | v2.20 or newer is recommended (not a verified minimum); profiles and digest-pinned images are used |
| Python | 3.10 or newer (`sergak-active` requirement; the evaluator uses the standard library only) |
| Sergak | Current: core `sergak` 0.5.0 (`rules-v2.4`) and `sergak-active` 0.13.0 (`active-rules-v6`) from this repository. To repeat a published experiment, use the version listed for it under [Published experiments](#published-experiments) |
| CPU architecture | amd64 recommended: `vulnerables/web-dvwa` (DVWA B) is amd64-only and runs under emulation elsewhere |
| Network | Ports 3000, 3101–3102, 8081, 8083, 8111–8116, 8121–8125 and 8201–8213 free on the bind address. Internet access is needed only to pull images. |

Install Sergak in a dedicated virtual environment:

```bash
git clone <this repository> sergak && cd sergak
python3 -m venv .venv-testbed
. .venv-testbed/bin/activate
python -m pip install -e . -e ./sergak-active
sergak active --help | head -3          # the plugin is found
```

## B.2 Configuration

```bash
cp testbed/.env.example testbed/.env
# Edit testbed/.env: set DVWA_DB_PASSWORD and DVWA_DB_ROOT_PASSWORD to local values.
# Keep TESTBED_BIND=127.0.0.1 unless the scanner runs on another host of an
# isolated laboratory network.
```

`testbed/.env` is ignored by git. The database publishes no port and is reachable only
from the DVWA A container on the internal `dvwa-backend` network.

## B.3 Hosts configuration

Only the `split-www` target needs host names (A0.1 compares the apex and the `www`
variant of one host). Both names must resolve to the address the `synthetic` service
publishes port 8201 on. Determine that address from the running environment instead
of assuming it:

```bash
docker compose -f testbed/docker-compose.yml --profile synthetic up -d synthetic
docker compose -f testbed/docker-compose.yml port synthetic 8201
# prints e.g. 127.0.0.1:8201 -> the address is the part before the colon
```

Then add one line to `/etc/hosts` (administrator rights required), using that address:

```text
<address>  split.sergak.test www.split.sergak.test
```

`.test` is a reserved top-level domain (RFC 6761) and never resolves on the public
Internet. `run_experiment.py` refuses to scan a host name that does not resolve or
that resolves to a non-private address.

Wait until the container is healthy before scanning: `docker compose ... ps` must show
`healthy`, or start it with `up -d --wait synthetic`.

**systemd-resolved: use the upstream resolver for the scan.** With `systemd-resolved`
(`nameserver 127.0.0.53` in `/etc/resolv.conf`) the `/etc/hosts` line is also served as a
DNS answer. The passive scan then finds an A record for `split.sergak.test`, treats DNS
as reliable and rates SPF, DMARC and CAA as `missing` instead of `not_measured`. The
passive E of `split-www` becomes 40.0 and the evaluator reports
`Passive E ... FAIL; distinct values [40.0, 50.0]`. T_cov(page) is not affected. This is a
known scanner limitation
([D20](../docs/active-scanner/discrepancies.md#d20-dns-controls-are-penalised-for-a-name-bound-to-loopback)).

Run the experiment in a private mount namespace in which `/etc/resolv.conf` is the list
of upstream servers. `/etc/hosts` still works there, and the system configuration is not
changed:

```bash
unshare -rm sh -c 'mount --bind /run/systemd/resolve/resolv.conf /etc/resolv.conf && exec "$@"' sh \
  python testbed/run_experiment.py --groups synthetic --modes direct --repeat 3 --evaluate
```

This variant without `sudo` has been checked only with `--dry-run` (no scan was sent),
plus a separate check that the scanner's DNS collector finds no address for the name.

If unprivileged user namespaces are disabled, or Docker itself needs `sudo`, use the
following variant (virtual environment activated; the new results directory then belongs
to root). The `sudo` variant was tested in a full experiment on 2026-12-23 (24/24 `MATCH`,
passive E `PASS [50.0]`):

```bash
sudo unshare -m sh -c 'mount --bind /run/systemd/resolve/resolv.conf /etc/resolv.conf && exec "$@"' sh \
  env PATH="$PATH" PYTHONDONTWRITEBYTECODE=1 \
  python testbed/run_experiment.py --groups synthetic --modes direct --repeat 3 --evaluate
```

The DNS queries for the `.test` names go to the upstream server in this setup; it must
answer that they do not exist.

**Which method the published run used.** `published/tcov-2026-12-20/` used neither of
these. Both names were mapped to 127.0.0.1 inside the scanner process only (a
`socket.getaddrinfo` override); `/etc/hosts` and the system resolver were not touched
(`metadata.json` → `host_resolution`). DNS therefore had no address for the name, and the
passive E was 50.0. A repetition from a fresh clone of `tcov-lab-2026-12` on 2026-12-23
gave 24/24 `MATCH` with both setups: passive E `FAIL [40.0, 50.0]` with `/etc/hosts` and
`systemd-resolved`, `PASS [50.0]` with `/etc/hosts` and the upstream resolver.

## B.4 Startup

```bash
docker compose -f testbed/docker-compose.yml --profile all pull
docker compose -f testbed/docker-compose.yml --profile all config --quiet   # syntax check
docker compose -f testbed/docker-compose.yml --profile all up -d
docker compose -f testbed/docker-compose.yml --profile all ps                # wait for "healthy"
```

Individual groups can be started with `--profile juice-shop`, `--profile dvwa-noauth`,
`--profile dvwa-auth` or `--profile synthetic`.

**DVWA A database initialisation (once per fresh volume).** DVWA must create its
tables before the vulnerable pages work. With authentication disabled, DVWA's CSRF
token check on `setup.php` is bypassed (DVWA 502ac15, `dvwaPage.inc.php::checkToken`),
so the following request is sufficient; alternatively open
`http://127.0.0.1:8081/setup.php` in a browser and press *Create / Reset Database*:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' \
  --data 'create_db=Create+%2F+Reset+Database' http://127.0.0.1:8081/setup.php
```

**DVWA B (authentication required)** needs no preparation for the coverage
measurement. Optionally initialise its database at `http://127.0.0.1:8083/setup.php`
so that its login page behaves normally. Do **not** log in on behalf of the scanner:
the point of DVWA B is to measure what an unauthenticated scanner cannot reach.

**Preflight checks** (expected results in comments; these are ordinary requests to
the local containers):

```bash
docker compose -f testbed/docker-compose.yml exec dvwa-noauth \
  grep -c "getenv('DISABLE_AUTHENTICATION')" /var/www/html/config/config.inc.php   # 1
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8081/                    # 200 (no login redirect)
curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' http://127.0.0.1:8083/    # 302 .../login.php
curl -s http://127.0.0.1:8111/ | grep -o 'href="[^"]*"'                            # the seed link
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:3000/                    # 200
curl -s -D - -o /dev/null http://127.0.0.1:8206/ | grep -i x-sergak-testbed        # consistent
curl -s -o /dev/null -w '%{http_code}\n' -X OPTIONS http://127.0.0.1:8208/         # 204
curl -s -o /dev/null -w '%{http_code}\n' http://split.sergak.test:8201/            # 200
curl -s -D - -o /dev/null http://127.0.0.1:8210/blog/post-1.html | grep -ci content-security-policy  # 0 (S1)
curl -s -D - -o /dev/null http://127.0.0.1:8212/page-1.html | grep -i content-security-policy    # ... 'unsafe-inline' (S5)
curl -s -D - -o /dev/null http://127.0.0.1:8213/page-2.html | grep -i set-cookie                 # sgk_sid=1 without HttpOnly (S7)
```

## B.5 Scans

`--allow-private` is required because every target is on a loopback address. It only
lifts the scanner's refusal to contact private, loopback and reserved addresses; it does
not bypass the `--scope` check, the port policy or the consent requirement. Use it only
for these explicitly authorised local laboratory targets.

**Budget.** Use `--budget 500` (the scanner maximum) for the initial experiment. It is
a recommendation, not a guarantee that every parameter is tested: per-check parameter
caps still apply, and the scanner reports a parameter whose remaining requests were
cut off by the budget as "no signal". The evaluator classifies such parameters as
`INCONCLUSIVE` or `NOT_TESTED`, never as clean negatives
([methodology §6](docs/methodology.md#6-budget-and-incomplete-scans)).

**Recommended: the experiment runner** (creates a new, never-overwritten directory
`testbed/results/<experiment-id>/` with raw scans, stderr logs, a manifest and
metadata):

```bash
python testbed/run_experiment.py --dry-run          # print the 29 commands (+ 8 passive), send nothing
python testbed/run_experiment.py --evaluate         # all targets, both modes, then evaluate
```

Subsets:

```bash
python testbed/run_experiment.py --groups dvwa-noauth --modes seeded     # DVWA A, seeded
python testbed/run_experiment.py --groups dvwa-noauth --modes direct     # DVWA A, direct
python testbed/run_experiment.py --groups dvwa-auth                      # DVWA B, both modes
python testbed/run_experiment.py --groups juice-shop
python testbed/run_experiment.py --groups synthetic                      # A0/A1 and negatives
python testbed/run_experiment.py --groups synthetic --modes direct --repeat 3   # T_cov(page) stand
```

For the eight T_cov(page) targets the runner also records
`sergak passive <url> --json --allow-private` (GET only) so that the evaluator can
check that the passive E does not change
([methodology §13](docs/methodology.md#13-t_covpage-stand)).

This stand was run on 2026-12-20 against the real synthetic nginx container: 24 of 24
T_cov(page) units `MATCH`, order `PASS`, repetitions `IDENTICAL`, passive E `PASS`
(single value 50.0). The archived run (summary, evaluator output, metadata, raw scans)
is in [`published/tcov-2026-12-20/`](published/tcov-2026-12-20/README.md). It covers
only the eight synthetic targets — not real sites, not A2 detection.

**Individual commands** (what the runner executes; all options exist in the current
CLI, `sergak active --help`):

```bash
# Direct mode — the scanner extracts candidate parameters itself
sergak active http://127.0.0.1:3000 --scope 127.0.0.1 --allow-private --i-understand --json --budget 500 --active-vuln   # Juice Shop
sergak active http://127.0.0.1:8081 --scope 127.0.0.1 --allow-private --i-understand --json --budget 500 --active-vuln   # DVWA A (auth disabled)
sergak active http://127.0.0.1:8083 --scope 127.0.0.1 --allow-private --i-understand --json --budget 500 --active-vuln   # DVWA B (auth required)

# Seeded mode — one scan per seed port (see testbed/seeds/seeds.json)
sergak active http://127.0.0.1:8111 --scope 127.0.0.1 --allow-private --i-understand --json --budget 500 --active-vuln   # DVWA A, sqli ?id=
sergak active http://127.0.0.1:8121 --scope 127.0.0.1 --allow-private --i-understand --json --budget 500 --active-vuln   # DVWA B, sqli ?id=
sergak active http://127.0.0.1:3101 --scope 127.0.0.1 --allow-private --i-understand --json --budget 500 --active-vuln   # Juice Shop, search ?q=

# Synthetic targets (A0/A1; the consistent site also carries the A2 negatives)
sergak active http://split.sergak.test:8201 --scope split.sergak.test,www.split.sergak.test --allow-private --i-understand --json --budget 500
sergak active http://127.0.0.1:8206 --scope 127.0.0.1 --allow-private --i-understand --json --budget 500 --active-vuln
sergak active http://127.0.0.1:8210 --scope 127.0.0.1 --allow-private --i-understand --json --budget 500   # T_cov S1
```

Redirect stdout to a file per scan; scanner messages go to stderr. A manual run can be
evaluated only after writing a `manifest.json` in the format of
[results/README.md](results/README.md); the runner does this automatically.

**Timing-sensitivity variant (separate experiment).** DVWA's `users` table has five
rows and the A2.2 payload `' OR SLEEP(3)-- -` may sleep once per row (about 15 s),
longer than the default 10 s timeout. The baseline experiment keeps the default;
for the sensitivity analysis run, as a separate experiment ID,
`python testbed/run_experiment.py --groups dvwa-noauth --modes seeded --timeout 30`
([methodology §6](docs/methodology.md#sql-injection-timing-sensitivity)).

Expected duration: the default rate is 2 requests/s, so a full A2 scan of one seed
URL takes several minutes; time-based A2.2 and A2.5 payloads add delays of 3 s per
confirming request. The whole plan (29 scans) can take more than an hour.

## B.6 Evaluation

```bash
python testbed/evaluate.py testbed/results/<experiment-id>           # writes evaluation.json, summary.md
python testbed/evaluate.py testbed/results/<experiment-id> --stdout  # print the summary only
python testbed/evaluate.py testbed/results/<experiment-id> --force   # re-evaluate (overwrites the two files)
```

The evaluator reads only the saved files and needs neither Docker nor the network.

## B.7 Cleanup

```bash
docker compose -f testbed/docker-compose.yml --profile all down -v --remove-orphans
# -v removes the DVWA database volume (sergak-testbed_dvwa-db-data).
# Remove the /etc/hosts line added in B.3 when the laboratory is no longer needed.
```

## B.8 Results and reproducibility

Each experiment directory (`testbed/results/<experiment-id>/`) contains:

| File | Content |
|---|---|
| `metadata.json` | Experiment ID, start and finish time (UTC), Sergak versions (from the first scan output), testbed version, ground-truth SHA-256, SHA-256 of every configuration file, declared image digests, running images and health as reported by `docker compose ps`, scan configuration (budget, rate, timeout, groups, modes), DVWA modes, warnings |
| `manifest.json` | One record per scan: target, seed, repetition, exact command, scope, exit code, timestamps, output paths; for T_cov(page) targets also the passive command, exit code and output path |
| `ground_truth.json`, `seeds.json` | Copies of the ground truth and of the seeds supplied to the scanner |
| `scans/<scan-id>.json` | Raw scanner output, including the full request journal and per-parameter probe states (the candidate-observation and test evidence) |
| `scans/<scan-id>.stderr.txt` | Scanner messages and warnings |
| `scans/<scan-id>.passive.json`, `.passive.stderr.txt` | Passive scan of a T_cov(page) target (`sergak passive --json`) |
| `evaluation.json`, `summary.md` | Evaluator output |

The results directory is ignored by git. Archive each experiment directory unchanged;
re-running the runner always creates a new directory.

## Known limitations of this testbed

Full list: [docs/methodology.md §11](docs/methodology.md#11-known-limitations-and-open-questions).
The most important:

- The published results are limited to the five runs listed under
  [Published experiments](#published-experiments) (three repetitions each) and to the
  scanner versions given there.
- Not measured in any published run: DVWA B (authentication required; its five positive
  cases have no published outcome), detection behind a login, and real websites. No other
  scanner was compared.
- The v2 rule fixes were derived from and measured on the same targets, so the v2 result
  is optimistic. The holdout is a single application.
- The ground truth is small (13 positive cases, 5 of them inaccessible by design; 28
  declared negative units, 25 of them on one static synthetic site).
- Seeded mode measures detection only. Candidate observation in direct mode is
  inferred from the A2 stage lists: it shows that a parameter was queued, not that it
  was requested, and it is reported as possibly truncated at 10 candidate URLs.
- The legacy DVWA image is amd64-only and its exact source revision is unverified.
- The Compose version minimum is a recommendation, not a verified requirement. (The
  Juice Shop healthcheck, nginx's `/%ff` handling and the MySQL error text of DVWA A under
  PHP 8 were confirmed by the published runs.)
- The testbed tests have no network-blocking guard. One of them,
  `tests/test_legacy_renegotiation.py`, opens sockets on loopback only.
- The Mermaid diagram above has not been rendered or visually validated.
