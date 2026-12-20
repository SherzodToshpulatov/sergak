# v1 baseline — post-hoc analysis (2026-12-20)

Manual analysis done **after** the v1 baseline run, to explain each false negative and
each unlisted finding. The scanner code and `ground_truth.json` were **not** changed.
Every check below was run against the local lab containers (DVWA A on 127.0.0.1:8081,
Juice Shop v20.4.0 on 127.0.0.1:3000) with `curl`; markers are inert (no executable
payload). The scanner's own request journals are in `scans.tar.gz`.

## 1. Unlisted A2.1 findings — both false positives

The scanner reported two reflected-XSS findings that are not in the ground truth, both
at **high** confidence. The method: send an inert marker `ZZmark9aa<>"'` (letters plus
the metacharacters `< > " '`, forming no tag, attribute or script) and read how each
character is reflected.

| # | Location | Scanner verdict | Reflection of the metacharacters | Verdict |
|---|---|---|---|---|
| FP-1 | DVWA `GET /vulnerabilities/fi/?page=` (direct + seeded) | `a2_1_reflected_xss`, high | `<`→`&lt;`, `>`→`&gt;`, `"`→`&quot;` (the bare `'` stays, but in an HTML **text** node it is inert). No raw `<`. | **False positive** — HTML-escaped, not injectable |
| FP-2 | Juice Shop `GET /redirect?to=` (seeded) | `a2_1_reflected_xss`, high | `<`→`&lt;`, `>`→`&gt;`, `"`→`&quot;`, `'`→`&#39;` (inside `<title>` and `<h2>`). | **False positive** — fully HTML-escaped |

Observed reflections (raw bytes from the response):

- DVWA fi: `include(ZZmark9aa&lt;&gt;&quot;'): Failed opening 'ZZmark9aa&lt;&gt;&quot;'' for ...`
- Juice redirect: `Unrecognized target URL for redirect: ZZmark9aa&lt;&gt;&quot;&#39;</h2>`

**Root cause — discrepancy D4** (`docs/active-scanner/discrepancies.md`: "A2.1 'high'
confidence does not test filtering"). A2.1 sends an **alphanumeric** marker and
classifies the HTML context in which it reappears; it never sends `< > " '`, so it
cannot tell an escaping site from a non-escaping one. A correctly escaping endpoint
produces the same `html_text` context and the same `high` verdict as a vulnerable one.

**Planned handling.** Before v2 these two triples are added to `ground_truth.json` as
ordinary **negatives** (escaped reflection). They are *post-hoc* for v1 (discovered
after the run) and will be *predefined* for v2. Until then they are recorded here only;
the ground truth is unchanged, so the v1 numbers below report them both ways
(`precision` excludes them, `precision_strict` counts them as false positives).

## 2. False negatives (seeded mode, fully tested, no signal)

### FN-1 — DVWA file inclusion, `GET /vulnerabilities/fi/?page=` (A2.4 path traversal)

The parameter was fully tested in both modes; no signal. Journal (identical across the
three repetitions): four payloads, all HTTP 200, `signature: None`.

Two combined causes, both in `rules/__init__.py::TRAVERSAL_PAYLOADS` (reading only;
not changed):

- **(a) Depth 4 < 5.** All three Linux variants climb **four** levels
  (`../../../../etc/passwd`, its percent-encoded form, and the `....//` ×4 bypass). The
  script runs from `/var/www/html/vulnerabilities/fi/`; reaching `/` needs **five**
  `../` (fi → vulnerabilities → html → www → var → /). Four levels resolve to `/var/`,
  so `.../etc/passwd` → `/var/etc/passwd`, which does not exist. The response is the
  normal page shell plus a PHP "failed to open stream" warning (≈4644–4696 bytes, the
  size tracking the payload length), with no `/etc/passwd` content, so
  `traversal_signature` finds no `root:...` line.
- **(b) No absolute-path variant.** The payload set has no `page=/etc/passwd`. DVWA
  `low` (security level `low`, see `metadata.json`) includes an absolute path directly,
  so an absolute variant would have detected it.

This is a genuine scanner limitation: the traversal depth is hard-coded and there is no
absolute-path probe.

### FN-2 — Juice Shop search, `GET /rest/products/search?q=` (A2.2 SQL injection)

Fully tested; no signal. The parameter **is** injectable (SQLite). Why each sub-probe
missed:

- **Error-based.** The scanner's quote probe `q=apple'` returns **HTTP 500** whose body
  begins `Error: SQLITE_ERROR: near "'%'": syntax error`. The SQLite signature in
  `rules/__init__.py::SQL_ERROR_SIGNATURES` is
  `SQLiteException|SQLite3::|sqlite3.OperationalError|SQLite/JDBCDriver|\[SQLITE_ERROR\]`.
  The live text is `SQLITE_ERROR:` (bare, followed by a colon); the signature requires
  the **bracketed** form `[SQLITE_ERROR]` (as emitted by some JDBC/driver stacks).
  Juice Shop's Sequelize/node layer emits the unbracketed form, so
  `sql_error_signature` returns `None` — no error-based signal.
- **Boolean pair.** `q=apple' OR '1'='1` and `q=apple' AND '1'='2` both return HTTP 200
  (the OR form returns the full product list, 26 963 bytes); the difference did not meet
  the boolean threshold as a clean injection signal inside the `LIKE '%...%'` clause.
- **Time-based.** `q=apple' OR SLEEP(3)-- -`, `pg_sleep(3)`, and `WAITFOR DELAY` all
  return **HTTP 500** (SQLite syntax error), not a real delay — MySQL/Postgres/SQL
  Server sleep functions do not exist in SQLite, so there is no timing signal.

Root cause: the SQLite error signature is too narrow (expects `[SQLITE_ERROR]`), and the
non-error probes do not produce a usable signal against SQLite's `LIKE` context. A
genuine scanner limitation — candidate for a v2 rule fix (broaden the SQLite signature
to the bare `SQLITE_ERROR` form).

### FN-3 — Juice Shop open redirect, `GET /redirect?to=` (A2.3) — by design

Fully tested; no signal, and this is **expected** (ground truth
`juice-shop-redirect-to`, prediction `not_expected`). `lib/insecurity.ts::isRedirectAllowed`
accepts a URL only if it contains an allow-listed URL as a substring. The scanner
replaces the value with its own probe URL, which contains no allow-listed substring, so
the app answers HTTP 406/302 and never issues an attacker-controlled redirect. Not a
scanner defect.

## 3. Direct-mode false negatives — discovery, not detection

In direct mode the scanner found **0 / 8** because it only extracts candidate
parameters from home-page `<a href>` links (≤ 10 URLs); 7 of 8 parameters were never
observed in any A2 stage (`NOT_DISCOVERED`), and `fi?page` was observed but not detected
(same A2.4 cause as FN-1). This is the known direct-mode discovery limitation, not an
A2 detection failure.
