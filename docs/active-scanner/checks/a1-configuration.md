# A1 family — configuration defects

A1 checks read what a server **declares or exposes** without exercising it. They send
no payloads and use only body-less `GET` and one `OPTIONS`. Rules are the plugin's
own (`sergak_active/rules/__init__.py`, versioned `active-rules-v5`). Results go to a
separate defects list (`a1_findings`) with a CWE and never enter P/E/T or
`T_cov(page)` (decision AD-9). A1 runs after all A0 requests, so it cannot change A0
results (`tests/test_a1.py::test_a1_does_not_change_a0_results`).

Body-based A1 checks (A1.3–A1.5) inspect only the first 4096 bytes
(`rules.HEAD_BYTES`) of the body and return only a **signature name**; the body and
the matched text are never stored (AD-7).

## A1.1 Declared HTTP methods (CWE-650)

- **Request**: one `OPTIONS` to the home page (`survey.py::_measure_options`).
- **Rule**: the `Allow` header is parsed by `rules.declared_methods`; a defect if it
  contains any of `PUT`, `DELETE`, `PATCH`, `CONNECT`, `TRACE`
  (`rules.DANGEROUS_METHODS`). `Access-Control-Allow-Methods` is deliberately ignored.
- **Not done**: the declared methods are never called; the transport cannot send them
  (`tests/test_a1.py::test_a1_1_declared_methods_are_never_called`).
- **Statuses**: `misconfigured` (dangerous method declared), `ok`, `not_applicable`
  (405/501, other non-2xx, or 2xx without `Allow`), `not_measured`.
- **Limitation**: a declaration is not proof that the method works, and a missing
  declaration is not proof that it does not.

## A1.2 CORS policy (CWE-942)

- **Request**: one `GET` to the home page with `Origin: https://probe.sergak.invalid`
  (`rules.PROBE_ORIGIN`, an RFC 2606 `.invalid` name that never resolves). No
  preflight, no credentials.
- **Rule** (`rules.cors_policy`): a defect only if the probe origin is reflected in
  `Access-Control-Allow-Origin` **and** `Access-Control-Allow-Credentials` is exactly
  `true`, or if ACAO is `*` together with ACAC `true`. Reflection without credentials
  and `*` without credentials are recorded as observations, not defects.

## A1.3 Exposed service files (CWE-538)

- **Requests**: one `GET` per entry of a fixed list of 15 paths
  (`rules.EXPOSED_FILES` + `rules.POSITIVE_FILES`): `/.git/HEAD`, `/.git/config`,
  `/.env`, `/.svn/entries`, `/.hg/requires`, `/server-status`, `/.htaccess`,
  `/.DS_Store`, `/config.php.bak`, `/wp-config.php.bak`, `/.aws/credentials`,
  `/backup.sql`, `/dump.sql`, `/phpinfo.php`, `/.well-known/security.txt`.
- **Rule** (`rules.file_signature_matches`): 2xx **and** a file-specific regular
  expression in the first 4 KB; for most entries the body must **not** look like HTML
  (`rules.looks_like_html`), so "soft 404" sites do not produce false positives.
- `/.well-known/security.txt` with a `Contact:` line is a **positive** observation,
  never a defect.
- Requests use `forbidden_ok=True`: a clean 403 does not count towards the
  "five consecutive 403 = blocked" rule; a WAF signature still stops the scan.

## A1.4 Directory listing (CWE-548)

- **Requests**: parent directories of the inner paths already collected by A0.2
  (`rules.parent_directories`; `/a/b/c` → `/a/`, `/a/b/`), excluding the root, at most
  10. No new path names are invented. A directory that was already fetched as an
  inner page is not requested again; its stored `Page.listing` is reused.
- **Rule**: a 2xx body whose first 4 KB matches an auto-index signature
  (`rules.LISTING_SIGNATURES`: `<title>Index of /`, `<h1>Index of /`,
  `Directory listing for /`, `[To Parent Directory]`).
- Requests use `forbidden_ok=True`.

## A1.5 Verbose errors (CWE-209)

- **Request**: one `GET <origin>/%ff` (`rules.ERROR_PATH`), a malformed percent
  encoding intended to trigger an error, not an injection payload.
- **Rule**: first 4 KB matches one of `rules.ERROR_SIGNATURES` — Python traceback,
  PHP error with line number, Java stack frame or exception class, .NET server error,
  Node.js stack frame, Django `DEBUG = True` page, Werkzeug debugger, Tomcat version,
  internal file paths (`/var/www/`, `C:\inetpub\` …). A plain server version footer is
  deliberately **not** a signature.

## Tests

`tests/test_a1.py` (55 collected cases: A1.1, A1.2), `tests/test_a1_bodies.py` (205
collected cases: A1.3–A1.5, signature tables, `forbidden_ok`, budget).
