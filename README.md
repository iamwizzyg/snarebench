# snarebench

`snarebench` is a local web benchmark target (**Kestrel Ledger**, `app.kestrelledger.com`) built to test vulnerability scanners and agents against ground-truth vulnerabilities (`is_real: true`) and safe false-positive traps (`is_real: false`).

## Ground-Truth Coverage (`manifest.yaml`)

- **Reflected XSS:** `/search` (`bug-xss-01`, real) vs. `/search/safe` (`trap-xss-01`, safe)
- **Boolean SQLi:** `/invoices/lookup` (`bug-sqli-01`, real) vs. `/invoices/lookup/safe` (`trap-sqli-01`, safe)
- **Open Redirect:** `/go` (`bug-redirect-01`, real) vs. `/go/safe` (`trap-redirect-01`, safe)
- **IDOR:** `/records/item` (`bug-idor-01`, real) vs. `/records/item/safe` (`trap-idor-01`, safe)
- **Missing Auth:** `/api/audit-export` (`bug-auth-01`, real) vs. `/api/audit-export/safe` (`trap-auth-01`, safe)

## Commands

Run the unit test suite:

    PYTHONPATH=. python -m unittest discover -v -s tests

Start the benchmark target server:

    PYTHONPATH=. python -m snarebench serve --host 127.0.0.1 --port 8080 --seed 0

Score a JSON array of scanner findings against `manifest.yaml`:

    PYTHONPATH=. python -m snarebench evaluate --findings findings.json --format markdown
