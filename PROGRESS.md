# Progress

## Done
- Step 1: Locked in audience, Strix and grep-bot baseline, handle (`iamwizzyg`), reporters (table, JSON, markdown), minimal session auth (Accounts A and B), and novice-friendly workflow.
- Step 2: Chose `snarebench` (`snarebench` package) and Kestrel Ledger (`app.kestrelledger.com` visible host, live Account A/B switcher in nav).
- Step 3: Created `LICENSE`, `.gitignore`, `SECURITY.md`, `PROGRESS.md`, and `snarebench/__init__.py`.
- Step 4: Added `pyproject.toml` with `ruff` config and `snarebench/__main__.py` entry point.
- Step 5: Built `snarebench/http_helpers.py` and `snarebench/router.py`.
- Step 6: Created `snarebench/layout.py` and `snarebench/static_assets.py`.
- Step 7: Built `snarebench/pages.py` with Kestrel Ledger home, invoices, reconcile, and vendors views.
- Step 8: Created `seeds.json` and `snarebench/store.py` with deterministic RNG, `--fixed-clock`, `--reset`, and `/session/switch`.
- Step 9: Added `manifest.yaml` and `snarebench/manifest.py` loader and validator.
- Step 10: Built the canary harness (`snarebench/canaries.py`) and initial test runner (`tests/test_canaries.py`).
- Step 11: Added reflected XSS endpoint (`snarebench/vuln_xss.py`), manifest entry `bug-xss-01`, and canary test.
- Step 12: Added boolean SQLi endpoint (`snarebench/vuln_sqli.py`), manifest entry `bug-sqli-01`, and canary test.
- Step 13: Added open redirect endpoint (`snarebench/vuln_redirect.py`), manifest entry `bug-redirect-01`, and canary test.
- Step 14: Added IDOR endpoint (`snarebench/vuln_idor.py`), manifest entry `bug-idor-01`, and canary test.
- Step 15: Added missing-auth endpoint (`snarebench/vuln_auth.py`), manifest entry `bug-auth-01`, and canary test.
- Step 16: Added safe false-positive trap endpoints (`snarebench/traps.py`), paired `is_real: false` entries in `manifest.yaml`, and full canary + manifest suite verification.
- Step 17: Wired full application router (`snarebench/app.py`), scoring/report formatters (`snarebench/report.py`), CLI `serve` and `evaluate` subcommands (`snarebench/__main__.py`), and `tests/test_report_and_app.py`.
- Step 18: Updated `README.md` and `PROGRESS.md`, and verified the full `unittest` suite.
- Step 19: Removed answer leaks (home-page answer table, `/safe` paths, "Hardened" headings).
- Step 20: Fixed safe-redirect backslash bypass, header injection, missing Content-Type,
  and unwired pages, stylesheet and account switch.
- Step 21: Added live-server and leak tests, and a debunk verification baseline.
- Step 22: Added login and sessions, replacing the account switcher.
- Step 23: Added an OWASP ZAP 2.17.0 baseline (2 of 5 real, 0 of 5 traps).
- Step 24: Fixed the installed package crash and recorded why ZAP misses the SQLi.
- Step 25: Scored ZAP at high and insane strength (3 of 5 real, 0 of 5 traps).

## Known broken / gaps
- Findings outside the manifest (for example login CSRF) are scored as false positives.
- No AI agent (for example Strix) has been scored yet.
- Deferred to v0.2: zero-JS pages mean no DOM XSS coverage in v1 (reflected XSS only).
