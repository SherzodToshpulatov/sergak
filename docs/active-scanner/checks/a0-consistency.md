# A0 family — consistency checks

The A0 family answers one question: **does the protection that the passive scan sees
on the final home page also hold elsewhere on the same site?** A0 sends no payloads:
only body-less `GET` requests to URLs the site itself exposes (host variants, linked
inner pages, one random not-found path).

A0 has no detection rules of its own. Every response is turned into a synthetic
`Evidence` object and evaluated by the **core** passive checks through
`sergak_active/core_rules.py` (`assess_headers`, `assess_cookies`,
`passive_findings`). A change to a core rule therefore changes A0 results too
(`tests/test_a0_1.py::test_core_rule_change_is_followed`,
`tests/test_a0_family.py::test_a0_2_core_rule_change_is_followed`).

Two control sets are used (`core_rules.py`):

| Constant | Controls | Used by |
|---|---|---|
| `A0_1_CHECK_IDS` | `csp`, `hsts`, `xfo`, `xcto`, `referrer` | A0.1 |
| `PAGE_CONTROL_IDS` | `csp`, `clickjacking`, `xcto`, `referrer`, `permissions`, `coop`, `hsts` | A0.2, A0.3, `T_cov(page)` |

Common page states (`survey.py`): `page` (2xx, compared), `redirect` (to an in-scope
URL, not compared), `error_page` (4xx/5xx, or 3xx without `Location`), and
`not_measured` (measurement error, budget, block, or a redirect **out of** scope —
the latter also marks the scan incomplete).

## A0.1 Header consistency across host variants

- **Check ID** `a0_1_header_consistency`; no CWE.
- **Requests**: one `GET /` per variant from `checks/a0_1.py::variant_urls`: `https`/`http` ×
  apex/`www` on standard ports (4), the given scheme and port × apex/`www` on an
  explicit port (2), a single variant for an IP target. Variants outside the scope
  are **not sent**; they are recorded as `not_measured` with the hint to add them to
  `--scope`. Redirects are not followed.
- **Evaluation** (`HeaderConsistencyCheck.evaluate`): among variants in state `page`,
  each of the five controls is "same" if all variants have an identical core
  `(status, q)`. `quality = same / 5`.
- **Statuses**: `ok` (all five identical), `misconfigured` (some differ),
  `not_applicable` (fewer than two pages and nothing unmeasured),
  `not_measured` (fewer than two pages because of unmeasured variants).
- **Measured in the CLI before the survey**, via `HeaderConsistencyCheck.measure`.

## A0.2 Inner page headers

- **Check ID** `a0_2_inner_page_headers`.
- **Requests**: up to 20 inner paths from `links.py::extract_paths` on the home page
  (same origin, in scope, query and fragment removed, static files skipped), one `GET`
  each on the home page's origin; redirects not followed.
- **Evaluation**: for each compared page, `survey.py::compare_to_home` computes
  `q = (compared − weakened) / compared` over the seven page controls, where a
  control is *weakened* if the page's core `q` is lower than the home page's.
  **Only weakening is a defect**; a stronger inner page is recorded as an
  observation. `Finding.quality` is the minimum page `q`.
- **Statuses**: `ok`, `misconfigured`, `not_applicable` (no links, or no link yields a
  page), `not_measured` (no page measured), plus `survey.no_baseline` outcomes.

## A0.3 Error page headers

- **Check ID** `a0_3_error_page_headers`.
- **Request**: one `GET <origin>/sergak-<16 random hex>` (`secrets.token_hex(8)`).
- **Evaluation**: same comparison as A0.2 on the error response (any non-redirect
  status, including a "soft 404" 200). A redirect means "no separate error page" →
  `not_applicable`.

## A0.4 HTTPS redirect on inner paths

- **Check ID** `a0_4_deep_https_redirect`.
- **Requests**: for each inner path, one `GET http://<host><path>`; only when the home
  page is HTTPS on the standard port (otherwise `Survey.http_skipped` →
  `not_applicable`).
- **States** (`HttpProbe`): `redirect_https` (in-scope `https://` Location),
  `content` (2xx over HTTP — defect), `other` (4xx/5xx, ignored), `not_measured`
  (error, or a redirect out of scope or to `http://`, which is not followed).
- **Evaluation**: `quality = redirects / (redirects + content)`; if no path redirects
  but some serve content the status is `missing`.

## A0.5 Cookie flag consistency

- **Check ID** `a0_5_cookie_consistency`.
- **Requests**: none; reuses the `Set-Cookie` headers of the home page and the A0.2
  pages (`Page.cookies`, filled by `core_rules.assess_cookies`).
- **Evaluation**: cookie names set on at least two pages must receive the same core
  `CookieCheck` result everywhere; `quality = consistent names / shared names`.
- **Privacy**: only cookie **names** and core issues are stored, never values
  (`tests/test_a0_family.py::test_a0_5_cookie_values_never_appear`).

## T_cov(page) — coverage metric

Computed by `sergak_active/coverage.py::for_survey` (decision AD-8):

```text
c_k        = share of compared variants (inner pages + error page) whose q_k >= q_k(home)
             (1.0 if the control was not comparable anywhere)
E          = score_effectiveness(core findings of the home page, SERGAK_V2).E
E_act      = same, with each finding's quality multiplied by c_k
T_cov(page)= (E - E_act) / E, rounded to 2 decimals; None if E == 0
```

`E` and `E_act` are computed by the core `sergak.scoring.score_effectiveness`; the
plugin does not reimplement the scoring formula. The scope label is always
`"page_controls"`: TLS and DNS controls are not part of the synthetic page evidence,
so `T_cov(page)` is **not comparable with the passive `T`** and never replaces it.
If the scan is interrupted, `T_cov(page)` is not computed.

## Tests

`tests/test_a0_1.py` (30 collected cases), `tests/test_a0_family.py` (57),
`tests/test_family_e2e.py` (2, local stand), `tests/test_links.py` (13).
