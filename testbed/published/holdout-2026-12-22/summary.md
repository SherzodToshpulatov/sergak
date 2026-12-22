# Sergak testbed evaluation — exp-20261222T114256Z-2bc99a

Evaluator 1.2.0; ground truth holdout-vulnerableapp-1.0.0 (sha256 b8f6bef55dcf…).

All numbers below are computed from saved scan output. A '—' means the denominator is zero. Definitions: testbed/docs/methodology.md.

## Scans

Timeout is read from each scan's `active.budget.timeout`; '—' means the field was absent or invalid.

| scan | exit | complete | stop reason | budget used/limit | timeout (s) | error |
|---|---|---|---|---|---|---|
| vulnerableapp-direct | 0 | True | — | 2/500 | 30 | — |
| vulnerableapp-direct--r2 | 0 | True | — | 2/500 | 30 | — |
| vulnerableapp-direct--r3 | 0 | True | — | 2/500 | 30 | — |
| vulnerableapp-seeded--seed-va-auth-l1-password | 0 | True | — | 77/500 | 30 | — |
| vulnerableapp-seeded--seed-va-auth-l1-password--r2 | 0 | True | — | 77/500 | 30 | — |
| vulnerableapp-seeded--seed-va-auth-l1-password--r3 | 0 | True | — | 77/500 | 30 | — |
| vulnerableapp-seeded--seed-va-auth-l1-username | 0 | True | — | 77/500 | 30 | — |
| vulnerableapp-seeded--seed-va-auth-l1-username--r2 | 0 | True | — | 77/500 | 30 | — |
| vulnerableapp-seeded--seed-va-auth-l1-username--r3 | 0 | True | — | 77/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cachepoison-l1-banner | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cachepoison-l1-banner--r2 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cachepoison-l1-banner--r3 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cachepoison-l2-banner | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cachepoison-l2-banner--r2 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cachepoison-l2-banner--r3 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cachepoison-l5-banner | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cachepoison-l5-banner--r2 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cachepoison-l5-banner--r3 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l1-ipaddress | 0 | True | — | 53/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l1-ipaddress--r2 | 0 | True | — | 53/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l1-ipaddress--r3 | 0 | True | — | 53/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l2-ipaddress | 0 | True | — | 53/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l2-ipaddress--r2 | 0 | True | — | 53/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l2-ipaddress--r3 | 0 | True | — | 53/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l3-ipaddress | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l3-ipaddress--r2 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l3-ipaddress--r3 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l4-ipaddress | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l4-ipaddress--r2 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l4-ipaddress--r3 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l5-ipaddress | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l5-ipaddress--r2 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l5-ipaddress--r3 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l6-ipaddress | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l6-ipaddress--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l6-ipaddress--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l7-ipaddress | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l7-ipaddress--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l7-ipaddress--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l8-ipaddress | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l8-ipaddress--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-cmdinj-l8-ipaddress--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l1-returnto | 0 | True | — | 58/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l1-returnto--r2 | 0 | True | — | 58/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l1-returnto--r3 | 0 | True | — | 58/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l10-returnto | 0 | True | — | 58/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l10-returnto--r2 | 0 | True | — | 58/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l10-returnto--r3 | 0 | True | — | 58/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l11-returnto | 4 | False | blocked | 29/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l11-returnto--r2 | 4 | False | blocked | 29/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l11-returnto--r3 | 4 | False | blocked | 29/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l12-returnto | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l12-returnto--r2 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l12-returnto--r3 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l2-returnto | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l2-returnto--r2 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l2-returnto--r3 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l3-returnto | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l3-returnto--r2 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l3-returnto--r3 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l4-returnto | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l4-returnto--r2 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l4-returnto--r3 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l5-returnto | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l5-returnto--r2 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l5-returnto--r3 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l6-returnto | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l6-returnto--r2 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l6-returnto--r3 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l7-returnto | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l7-returnto--r2 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l7-returnto--r3 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l8-returnto | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l8-returnto--r2 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l8-returnto--r3 | 0 | True | — | 59/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l9-returnto | 0 | True | — | 58/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l9-returnto--r2 | 0 | True | — | 58/500 | 30 | — |
| vulnerableapp-seeded--seed-va-redirect-3xx-l9-returnto--r3 | 0 | True | — | 58/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-blind-l1-id | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-blind-l1-id--r2 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-blind-l1-id--r3 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-blind-l2-id | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-blind-l2-id--r2 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-blind-l2-id--r3 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-blind-l3-id | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-blind-l3-id--r2 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-blind-l3-id--r3 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-blind-l4-id | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-blind-l4-id--r2 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-blind-l4-id--r3 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-blind-l5-id | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-blind-l5-id--r2 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-blind-l5-id--r3 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l1-id | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l1-id--r2 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l1-id--r3 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l2-id | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l2-id--r2 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l2-id--r3 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l3-id | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l3-id--r2 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l3-id--r3 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l4-id | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l4-id--r2 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l4-id--r3 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l5-id | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l5-id--r2 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l5-id--r3 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l6-id | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l6-id--r2 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l6-id--r3 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l7-id | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l7-id--r2 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-error-l7-id--r3 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l1-id | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l1-id--r2 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l1-id--r3 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l2-id | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l2-id--r2 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l2-id--r3 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l3-id | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l3-id--r2 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l3-id--r3 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l4-id | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l4-id--r2 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l4-id--r3 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l5-id | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l5-id--r2 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l5-id--r3 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l6-id | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l6-id--r2 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l6-id--r3 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l7-id | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l7-id--r2 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l7-id--r3 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l8-id | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l8-id--r2 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l8-id--r3 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l9-id | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l9-id--r2 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-sqli-union-l9-id--r3 | 0 | True | — | 64/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l1-filename | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l1-filename--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l1-filename--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l10-filename | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l10-filename--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l10-filename--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l11-filename | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l11-filename--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l11-filename--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l12-filename | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l12-filename--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l12-filename--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l13-filename | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l13-filename--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l13-filename--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l14-filename | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l14-filename--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l14-filename--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l15-filename | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l15-filename--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l15-filename--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l2-filename | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l2-filename--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l2-filename--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l3-filename | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l3-filename--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l3-filename--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l4-filename | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l4-filename--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l4-filename--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l5-filename | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l5-filename--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l5-filename--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l6-filename | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l6-filename--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l6-filename--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l7-filename | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l7-filename--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l7-filename--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l8-filename | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l8-filename--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l8-filename--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l9-filename | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l9-filename--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-traversal-l9-filename--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l1-src | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l1-src--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l1-src--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l2-src | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l2-src--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l2-src--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l3-src | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l3-src--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l3-src--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l4-src | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l4-src--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l4-src--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l5-src | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l5-src--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l5-src--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l6-src | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l6-src--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l6-src--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l7-src | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l7-src--r2 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-img-l7-src--r3 | 0 | True | — | 57/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-tag-l1-value | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-tag-l1-value--r2 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-tag-l1-value--r3 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-tag-l2-value | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-tag-l2-value--r2 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-tag-l2-value--r3 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-tag-l3-value | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-tag-l3-value--r2 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-tag-l3-value--r3 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-tag-l4-value | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-tag-l4-value--r2 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-tag-l4-value--r3 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-tag-l5-value | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-tag-l5-value--r2 | 0 | True | — | 52/500 | 30 | — |
| vulnerableapp-seeded--seed-va-xss-tag-l5-value--r3 | 0 | True | — | 52/500 | 30 | — |

## A2 metrics — direct mode

| threshold | positives | TP | FN det. | FN disc. | not access. | not tested | inconcl. | errors | FP | TN | unlisted | precision | precision (strict) | primary recall | observation / ingestion rate | lower-bound recall | F1 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| high | 46 | 0 | 0 | 0 | 0 | 46 | 0 | 0 | 0 | 0 | 0 | — | — | — | — | 0.00 | — |
| high+medium | 46 | 0 | 0 | 0 | 0 | 46 | 0 | 0 | 0 | 0 | 0 | — | — | — | — | 0.00 | — |
| any | 46 | 0 | 0 | 0 | 0 | 46 | 0 | 0 | 0 | 0 | 0 | — | — | — | — | 0.00 | — |

Primary recall in direct mode is `recall_end_to_end`. The rate column is the candidate-observation rate: a parameter counts as observed once it is extracted from a home-page link and queued by an A2 check, which does not prove that a request was sent.

## A2 metrics — seeded mode

| threshold | positives | TP | FN det. | FN disc. | not access. | not tested | inconcl. | errors | FP | TN | unlisted | precision | precision (strict) | primary recall | observation / ingestion rate | lower-bound recall | F1 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| high | 46 | 6 | 40 | 0 | 0 | 0 | 0 | 0 | 0 | 26 | 0 | 1.00 | 1.00 | 0.13 | 1.00 | 0.13 | 0.23 |
| high+medium | 46 | 11 | 35 | 0 | 0 | 0 | 0 | 0 | 0 | 26 | 5 | 1.00 | 0.69 | 0.24 | 1.00 | 0.24 | 0.39 |
| any | 46 | 11 | 35 | 0 | 0 | 0 | 0 | 0 | 0 | 26 | 5 | 1.00 | 0.69 | 0.24 | 1.00 | 0.24 | 0.39 |

Primary recall in seeded mode is `recall_detection_on_tested`. The rate column is the seed ingestion rate: the share of supplied seeds whose parameters all reached an A2 stage. Neither rate is a detection measure.

## Positive cases (threshold: any)

Observed = extracted from a home-page link and queued by an A2 check; tested = at least one response for the case's check; measurement = full / partial / unreached / error.

| case | target | check | observed | tested | measurement | outcome | reason |
|---|---|---|---|---|---|---|---|
| va-auth-l1-password | vulnerableapp-direct | a2_2_sql_injection | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-auth-l1-username | vulnerableapp-direct | a2_2_sql_injection | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-cachepoison-l1-banner | vulnerableapp-direct | a2_1_reflected_xss | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-cachepoison-l2-banner | vulnerableapp-direct | a2_1_reflected_xss | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-cmdinj-l1-ipaddress | vulnerableapp-direct | a2_5_command_injection | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-cmdinj-l2-ipaddress | vulnerableapp-direct | a2_5_command_injection | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-cmdinj-l3-ipaddress | vulnerableapp-direct | a2_5_command_injection | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-cmdinj-l4-ipaddress | vulnerableapp-direct | a2_5_command_injection | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-cmdinj-l5-ipaddress | vulnerableapp-direct | a2_5_command_injection | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-redirect-3xx-l1-returnto | vulnerableapp-direct | a2_3_open_redirect | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-redirect-3xx-l10-returnto | vulnerableapp-direct | a2_3_open_redirect | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-redirect-3xx-l2-returnto | vulnerableapp-direct | a2_3_open_redirect | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-redirect-3xx-l3-returnto | vulnerableapp-direct | a2_3_open_redirect | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-redirect-3xx-l4-returnto | vulnerableapp-direct | a2_3_open_redirect | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-redirect-3xx-l5-returnto | vulnerableapp-direct | a2_3_open_redirect | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-redirect-3xx-l6-returnto | vulnerableapp-direct | a2_3_open_redirect | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-redirect-3xx-l7-returnto | vulnerableapp-direct | a2_3_open_redirect | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-redirect-3xx-l9-returnto | vulnerableapp-direct | a2_3_open_redirect | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-blind-l1-id | vulnerableapp-direct | a2_2_sql_injection | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-blind-l2-id | vulnerableapp-direct | a2_2_sql_injection | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-error-l1-id | vulnerableapp-direct | a2_2_sql_injection | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-error-l2-id | vulnerableapp-direct | a2_2_sql_injection | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-error-l3-id | vulnerableapp-direct | a2_2_sql_injection | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-error-l4-id | vulnerableapp-direct | a2_2_sql_injection | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-union-l1-id | vulnerableapp-direct | a2_2_sql_injection | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-union-l2-id | vulnerableapp-direct | a2_2_sql_injection | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-traversal-l1-filename | vulnerableapp-direct | a2_4_path_traversal | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-traversal-l10-filename | vulnerableapp-direct | a2_4_path_traversal | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-traversal-l11-filename | vulnerableapp-direct | a2_4_path_traversal | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-traversal-l12-filename | vulnerableapp-direct | a2_4_path_traversal | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-traversal-l2-filename | vulnerableapp-direct | a2_4_path_traversal | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-traversal-l3-filename | vulnerableapp-direct | a2_4_path_traversal | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-traversal-l4-filename | vulnerableapp-direct | a2_4_path_traversal | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-traversal-l5-filename | vulnerableapp-direct | a2_4_path_traversal | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-traversal-l6-filename | vulnerableapp-direct | a2_4_path_traversal | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-traversal-l7-filename | vulnerableapp-direct | a2_4_path_traversal | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-traversal-l8-filename | vulnerableapp-direct | a2_4_path_traversal | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-traversal-l9-filename | vulnerableapp-direct | a2_4_path_traversal | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-xss-img-l1-src | vulnerableapp-direct | a2_1_reflected_xss | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-xss-img-l2-src | vulnerableapp-direct | a2_1_reflected_xss | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-xss-img-l3-src | vulnerableapp-direct | a2_1_reflected_xss | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-xss-img-l4-src | vulnerableapp-direct | a2_1_reflected_xss | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-xss-img-l5-src | vulnerableapp-direct | a2_1_reflected_xss | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-xss-tag-l1-value | vulnerableapp-direct | a2_1_reflected_xss | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-xss-tag-l2-value | vulnerableapp-direct | a2_1_reflected_xss | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-xss-tag-l3-value | vulnerableapp-direct | a2_1_reflected_xss | — | — | — | NOT_TESTED | A2 checks were not enabled in this scan |
| va-auth-l1-password | vulnerableapp-seeded | a2_2_sql_injection | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-auth-l1-username | vulnerableapp-seeded | a2_2_sql_injection | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-cachepoison-l1-banner | vulnerableapp-seeded | a2_1_reflected_xss | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-cachepoison-l2-banner | vulnerableapp-seeded | a2_1_reflected_xss | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-cmdinj-l1-ipaddress | vulnerableapp-seeded | a2_5_command_injection | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence medium |
| va-cmdinj-l2-ipaddress | vulnerableapp-seeded | a2_5_command_injection | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence medium |
| va-cmdinj-l3-ipaddress | vulnerableapp-seeded | a2_5_command_injection | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence medium |
| va-cmdinj-l4-ipaddress | vulnerableapp-seeded | a2_5_command_injection | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence medium |
| va-cmdinj-l5-ipaddress | vulnerableapp-seeded | a2_5_command_injection | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence medium |
| va-redirect-3xx-l1-returnto | vulnerableapp-seeded | a2_3_open_redirect | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence high |
| va-redirect-3xx-l10-returnto | vulnerableapp-seeded | a2_3_open_redirect | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence high |
| va-redirect-3xx-l2-returnto | vulnerableapp-seeded | a2_3_open_redirect | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence high |
| va-redirect-3xx-l3-returnto | vulnerableapp-seeded | a2_3_open_redirect | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-redirect-3xx-l4-returnto | vulnerableapp-seeded | a2_3_open_redirect | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-redirect-3xx-l5-returnto | vulnerableapp-seeded | a2_3_open_redirect | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-redirect-3xx-l6-returnto | vulnerableapp-seeded | a2_3_open_redirect | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-redirect-3xx-l7-returnto | vulnerableapp-seeded | a2_3_open_redirect | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-redirect-3xx-l9-returnto | vulnerableapp-seeded | a2_3_open_redirect | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence high |
| va-sqli-blind-l1-id | vulnerableapp-seeded | a2_2_sql_injection | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-sqli-blind-l2-id | vulnerableapp-seeded | a2_2_sql_injection | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-sqli-error-l1-id | vulnerableapp-seeded | a2_2_sql_injection | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-sqli-error-l2-id | vulnerableapp-seeded | a2_2_sql_injection | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence high |
| va-sqli-error-l3-id | vulnerableapp-seeded | a2_2_sql_injection | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-sqli-error-l4-id | vulnerableapp-seeded | a2_2_sql_injection | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-sqli-union-l1-id | vulnerableapp-seeded | a2_2_sql_injection | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-sqli-union-l2-id | vulnerableapp-seeded | a2_2_sql_injection | True | True | full | DISCOVERED_AND_DETECTED | signal, confidence high |
| va-traversal-l1-filename | vulnerableapp-seeded | a2_4_path_traversal | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-traversal-l10-filename | vulnerableapp-seeded | a2_4_path_traversal | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-traversal-l11-filename | vulnerableapp-seeded | a2_4_path_traversal | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-traversal-l12-filename | vulnerableapp-seeded | a2_4_path_traversal | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-traversal-l2-filename | vulnerableapp-seeded | a2_4_path_traversal | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-traversal-l3-filename | vulnerableapp-seeded | a2_4_path_traversal | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-traversal-l4-filename | vulnerableapp-seeded | a2_4_path_traversal | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-traversal-l5-filename | vulnerableapp-seeded | a2_4_path_traversal | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-traversal-l6-filename | vulnerableapp-seeded | a2_4_path_traversal | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-traversal-l7-filename | vulnerableapp-seeded | a2_4_path_traversal | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-traversal-l8-filename | vulnerableapp-seeded | a2_4_path_traversal | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-traversal-l9-filename | vulnerableapp-seeded | a2_4_path_traversal | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-xss-img-l1-src | vulnerableapp-seeded | a2_1_reflected_xss | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-xss-img-l2-src | vulnerableapp-seeded | a2_1_reflected_xss | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-xss-img-l3-src | vulnerableapp-seeded | a2_1_reflected_xss | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-xss-img-l4-src | vulnerableapp-seeded | a2_1_reflected_xss | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-xss-img-l5-src | vulnerableapp-seeded | a2_1_reflected_xss | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-xss-tag-l1-value | vulnerableapp-seeded | a2_1_reflected_xss | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-xss-tag-l2-value | vulnerableapp-seeded | a2_1_reflected_xss | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |
| va-xss-tag-l3-value | vulnerableapp-seeded | a2_1_reflected_xss | True | True | full | DISCOVERED_BUT_NOT_DETECTED | fully tested; no signal |

## Declared negatives (threshold: any)

| unit | target | check | outcome | reason |
|---|---|---|---|---|
| va-cachepoison-l5-banner | vulnerableapp-direct | a2_1_reflected_xss | NOT_TESTED | A2 checks were not enabled in this scan |
| va-cmdinj-l6-ipaddress | vulnerableapp-direct | a2_5_command_injection | NOT_TESTED | A2 checks were not enabled in this scan |
| va-cmdinj-l7-ipaddress | vulnerableapp-direct | a2_5_command_injection | NOT_TESTED | A2 checks were not enabled in this scan |
| va-cmdinj-l8-ipaddress | vulnerableapp-direct | a2_5_command_injection | NOT_TESTED | A2 checks were not enabled in this scan |
| va-redirect-3xx-l11-returnto | vulnerableapp-direct | a2_3_open_redirect | NOT_TESTED | A2 checks were not enabled in this scan |
| va-redirect-3xx-l12-returnto | vulnerableapp-direct | a2_3_open_redirect | NOT_TESTED | A2 checks were not enabled in this scan |
| va-redirect-3xx-l8-returnto | vulnerableapp-direct | a2_3_open_redirect | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-blind-l3-id | vulnerableapp-direct | a2_2_sql_injection | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-blind-l4-id | vulnerableapp-direct | a2_2_sql_injection | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-blind-l5-id | vulnerableapp-direct | a2_2_sql_injection | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-error-l5-id | vulnerableapp-direct | a2_2_sql_injection | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-error-l6-id | vulnerableapp-direct | a2_2_sql_injection | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-error-l7-id | vulnerableapp-direct | a2_2_sql_injection | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-union-l3-id | vulnerableapp-direct | a2_2_sql_injection | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-union-l4-id | vulnerableapp-direct | a2_2_sql_injection | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-union-l5-id | vulnerableapp-direct | a2_2_sql_injection | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-union-l6-id | vulnerableapp-direct | a2_2_sql_injection | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-union-l7-id | vulnerableapp-direct | a2_2_sql_injection | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-union-l8-id | vulnerableapp-direct | a2_2_sql_injection | NOT_TESTED | A2 checks were not enabled in this scan |
| va-sqli-union-l9-id | vulnerableapp-direct | a2_2_sql_injection | NOT_TESTED | A2 checks were not enabled in this scan |
| va-traversal-l13-filename | vulnerableapp-direct | a2_4_path_traversal | NOT_TESTED | A2 checks were not enabled in this scan |
| va-traversal-l14-filename | vulnerableapp-direct | a2_4_path_traversal | NOT_TESTED | A2 checks were not enabled in this scan |
| va-traversal-l15-filename | vulnerableapp-direct | a2_4_path_traversal | NOT_TESTED | A2 checks were not enabled in this scan |
| va-xss-img-l6-src | vulnerableapp-direct | a2_1_reflected_xss | NOT_TESTED | A2 checks were not enabled in this scan |
| va-xss-img-l7-src | vulnerableapp-direct | a2_1_reflected_xss | NOT_TESTED | A2 checks were not enabled in this scan |
| va-xss-tag-l4-value | vulnerableapp-direct | a2_1_reflected_xss | NOT_TESTED | A2 checks were not enabled in this scan |
| va-xss-tag-l5-value | vulnerableapp-direct | a2_1_reflected_xss | NOT_TESTED | A2 checks were not enabled in this scan |
| va-cachepoison-l5-banner | vulnerableapp-seeded | a2_1_reflected_xss | TRUE_NEGATIVE | fully tested; no signal |
| va-cmdinj-l6-ipaddress | vulnerableapp-seeded | a2_5_command_injection | TRUE_NEGATIVE | fully tested; no signal |
| va-cmdinj-l7-ipaddress | vulnerableapp-seeded | a2_5_command_injection | TRUE_NEGATIVE | fully tested; no signal |
| va-cmdinj-l8-ipaddress | vulnerableapp-seeded | a2_5_command_injection | TRUE_NEGATIVE | fully tested; no signal |
| va-redirect-3xx-l11-returnto | vulnerableapp-seeded | a2_3_open_redirect | NOT_TESTED | never measured (stopped); scanner reason: blocked: probe 1/2 o'lchanmadi — skan to'xtagan (blocked): so'rov yuborilmadi |
| va-redirect-3xx-l12-returnto | vulnerableapp-seeded | a2_3_open_redirect | TRUE_NEGATIVE | fully tested; no signal |
| va-redirect-3xx-l8-returnto | vulnerableapp-seeded | a2_3_open_redirect | TRUE_NEGATIVE | fully tested; no signal |
| va-sqli-blind-l3-id | vulnerableapp-seeded | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| va-sqli-blind-l4-id | vulnerableapp-seeded | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| va-sqli-blind-l5-id | vulnerableapp-seeded | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| va-sqli-error-l5-id | vulnerableapp-seeded | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| va-sqli-error-l6-id | vulnerableapp-seeded | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| va-sqli-error-l7-id | vulnerableapp-seeded | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| va-sqli-union-l3-id | vulnerableapp-seeded | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| va-sqli-union-l4-id | vulnerableapp-seeded | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| va-sqli-union-l5-id | vulnerableapp-seeded | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| va-sqli-union-l6-id | vulnerableapp-seeded | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| va-sqli-union-l7-id | vulnerableapp-seeded | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| va-sqli-union-l8-id | vulnerableapp-seeded | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| va-sqli-union-l9-id | vulnerableapp-seeded | a2_2_sql_injection | TRUE_NEGATIVE | fully tested; no signal |
| va-traversal-l13-filename | vulnerableapp-seeded | a2_4_path_traversal | TRUE_NEGATIVE | fully tested; no signal |
| va-traversal-l14-filename | vulnerableapp-seeded | a2_4_path_traversal | TRUE_NEGATIVE | fully tested; no signal |
| va-traversal-l15-filename | vulnerableapp-seeded | a2_4_path_traversal | TRUE_NEGATIVE | fully tested; no signal |
| va-xss-img-l6-src | vulnerableapp-seeded | a2_1_reflected_xss | TRUE_NEGATIVE | fully tested; no signal |
| va-xss-img-l7-src | vulnerableapp-seeded | a2_1_reflected_xss | TRUE_NEGATIVE | fully tested; no signal |
| va-xss-tag-l4-value | vulnerableapp-seeded | a2_1_reflected_xss | TRUE_NEGATIVE | fully tested; no signal |
| va-xss-tag-l5-value | vulnerableapp-seeded | a2_1_reflected_xss | TRUE_NEGATIVE | fully tested; no signal |

## Signals outside the ground truth (manual triage required)

| target | check | endpoint | parameter | confidence | classification |
|---|---|---|---|---|---|
| vulnerableapp-seeded | a2_2_sql_injection | /VulnerableApp/CommandInjection/LEVEL_1 | ipaddress | medium | UNLISTED_FINDING |
| vulnerableapp-seeded | a2_2_sql_injection | /VulnerableApp/CommandInjection/LEVEL_2 | ipaddress | medium | UNLISTED_FINDING |
| vulnerableapp-seeded | a2_2_sql_injection | /VulnerableApp/CommandInjection/LEVEL_3 | ipaddress | medium | UNLISTED_FINDING |
| vulnerableapp-seeded | a2_2_sql_injection | /VulnerableApp/CommandInjection/LEVEL_4 | ipaddress | medium | UNLISTED_FINDING |
| vulnerableapp-seeded | a2_2_sql_injection | /VulnerableApp/CommandInjection/LEVEL_5 | ipaddress | medium | UNLISTED_FINDING |

## Seed accounting (supplied vs. observed vs. tested)

| seed | supplied | observed | ingested | fully tested by |
|---|---|---|---|---|
| seed-va-auth-l1-password | username, password | username, password | True | a2:password, a2:username |
| seed-va-auth-l1-username | username, password | username, password | True | a2:password, a2:username |
| seed-va-cachepoison-l1-banner | banner | banner | True | a2:banner |
| seed-va-cachepoison-l2-banner | banner | banner | True | a2:banner |
| seed-va-cachepoison-l5-banner | banner | banner | True | a2:banner |
| seed-va-cmdinj-l1-ipaddress | ipaddress | ipaddress | True | a2:ipaddress |
| seed-va-cmdinj-l2-ipaddress | ipaddress | ipaddress | True | a2:ipaddress |
| seed-va-cmdinj-l3-ipaddress | ipaddress | ipaddress | True | a2:ipaddress |
| seed-va-cmdinj-l4-ipaddress | ipaddress | ipaddress | True | a2:ipaddress |
| seed-va-cmdinj-l5-ipaddress | ipaddress | ipaddress | True | a2:ipaddress |
| seed-va-cmdinj-l6-ipaddress | ipaddress | ipaddress | True | a2:ipaddress |
| seed-va-cmdinj-l7-ipaddress | ipaddress | ipaddress | True | a2:ipaddress |
| seed-va-cmdinj-l8-ipaddress | ipaddress | ipaddress | True | a2:ipaddress |
| seed-va-redirect-3xx-l1-returnto | returnTo | returnTo | True | a2:returnTo |
| seed-va-redirect-3xx-l10-returnto | returnTo | returnTo | True | a2:returnTo |
| seed-va-redirect-3xx-l11-returnto | returnTo | returnTo | True | a2:returnTo |
| seed-va-redirect-3xx-l12-returnto | returnTo | returnTo | True | a2:returnTo |
| seed-va-redirect-3xx-l2-returnto | returnTo | returnTo | True | a2:returnTo |
| seed-va-redirect-3xx-l3-returnto | returnTo | returnTo | True | a2:returnTo |
| seed-va-redirect-3xx-l4-returnto | returnTo | returnTo | True | a2:returnTo |
| seed-va-redirect-3xx-l5-returnto | returnTo | returnTo | True | a2:returnTo |
| seed-va-redirect-3xx-l6-returnto | returnTo | returnTo | True | a2:returnTo |
| seed-va-redirect-3xx-l7-returnto | returnTo | returnTo | True | a2:returnTo |
| seed-va-redirect-3xx-l8-returnto | returnTo | returnTo | True | a2:returnTo |
| seed-va-redirect-3xx-l9-returnto | returnTo | returnTo | True | a2:returnTo |
| seed-va-sqli-blind-l1-id | id | id | True | a2:id |
| seed-va-sqli-blind-l2-id | id | id | True | a2:id |
| seed-va-sqli-blind-l3-id | id | id | True | a2:id |
| seed-va-sqli-blind-l4-id | id | id | True | a2:id |
| seed-va-sqli-blind-l5-id | id | id | True | a2:id |
| seed-va-sqli-error-l1-id | id | id | True | a2:id |
| seed-va-sqli-error-l2-id | id | id | True | a2:id |
| seed-va-sqli-error-l3-id | id | id | True | a2:id |
| seed-va-sqli-error-l4-id | id | id | True | a2:id |
| seed-va-sqli-error-l5-id | id | id | True | a2:id |
| seed-va-sqli-error-l6-id | id | id | True | a2:id |
| seed-va-sqli-error-l7-id | id | id | True | a2:id |
| seed-va-sqli-union-l1-id | id | id | True | a2:id |
| seed-va-sqli-union-l2-id | id | id | True | a2:id |
| seed-va-sqli-union-l3-id | id | id | True | a2:id |
| seed-va-sqli-union-l4-id | id | id | True | a2:id |
| seed-va-sqli-union-l5-id | id | id | True | a2:id |
| seed-va-sqli-union-l6-id | id | id | True | a2:id |
| seed-va-sqli-union-l7-id | id | id | True | a2:id |
| seed-va-sqli-union-l8-id | id | id | True | a2:id |
| seed-va-sqli-union-l9-id | id | id | True | a2:id |
| seed-va-traversal-l1-filename | fileName | fileName | True | a2:fileName |
| seed-va-traversal-l10-filename | fileName | fileName | True | a2:fileName |
| seed-va-traversal-l11-filename | fileName | fileName | True | a2:fileName |
| seed-va-traversal-l12-filename | fileName | fileName | True | a2:fileName |
| seed-va-traversal-l13-filename | fileName | fileName | True | a2:fileName |
| seed-va-traversal-l14-filename | fileName | fileName | True | a2:fileName |
| seed-va-traversal-l15-filename | fileName | fileName | True | a2:fileName |
| seed-va-traversal-l2-filename | fileName | fileName | True | a2:fileName |
| seed-va-traversal-l3-filename | fileName | fileName | True | a2:fileName |
| seed-va-traversal-l4-filename | fileName | fileName | True | a2:fileName |
| seed-va-traversal-l5-filename | fileName | fileName | True | a2:fileName |
| seed-va-traversal-l6-filename | fileName | fileName | True | a2:fileName |
| seed-va-traversal-l7-filename | fileName | fileName | True | a2:fileName |
| seed-va-traversal-l8-filename | fileName | fileName | True | a2:fileName |
| seed-va-traversal-l9-filename | fileName | fileName | True | a2:fileName |
| seed-va-xss-img-l1-src | src | src | True | a2:src |
| seed-va-xss-img-l2-src | src | src | True | a2:src |
| seed-va-xss-img-l3-src | src | src | True | a2:src |
| seed-va-xss-img-l4-src | src | src | True | a2:src |
| seed-va-xss-img-l5-src | src | src | True | a2:src |
| seed-va-xss-img-l6-src | src | src | True | a2:src |
| seed-va-xss-img-l7-src | src | src | True | a2:src |
| seed-va-xss-tag-l1-value | value | value | True | a2:value |
| seed-va-xss-tag-l2-value | value | value | True | a2:value |
| seed-va-xss-tag-l3-value | value | value | True | a2:value |
| seed-va-xss-tag-l4-value | value | value | True | a2:value |
| seed-va-xss-tag-l5-value | value | value | True | a2:value |
