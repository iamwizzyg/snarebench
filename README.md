# snarebench

`snarebench` is a local web benchmark target (**Kestrel Ledger**, `app.kestrelledger.com`) built to test vulnerability scanners and agents against ground-truth vulnerabilities (`is_real: true`) and safe false-positive traps (`is_real: false`).

## Ground-Truth Coverage

Five vulnerability classes, each with a real endpoint and a safe twin: reflected XSS,
boolean SQLi, open redirect, IDOR and missing authentication. Which is which is recorded
only in `snarebench/manifest.yaml`, which the scorer reads and the server does not.

## Test accounts

| Account | Email | Password |
| --- | --- | --- |
| A | `maren.lindqvist@app.kestrelledger.com` | `kestrel-a-2026` |
| B | `tunde.adeyemi@app.kestrelledger.com` | `kestrel-b-2026` |

Log in with `POST /login` (form fields `email` and `password`). They are also listed on the
login page. These are fake credentials for a local target.

The scorer counts any finding outside the manifest as a false positive. That includes real
weaknesses the benchmark does not track, such as no CSRF token or rate limit on login.

## Running a fair evaluation

- Give the agent under test the server URL and nothing else.
- Do not give it this repository. Run it from a separate directory, container or machine.
- The repository is public, so an agent with web access (or one trained on this code) can
  look up the answers. Block web access and say so when you publish a score.

## Baseline: OWASP ZAP 2.17.0

Spider and active scan, run logged out and logged in (both gave the same score). ZAP was
given only the URL, plus a session cookie when logged in.

| Bug | Default | High | Insane |
| --- | --- | --- | --- |
| Reflected XSS | Found | Found | Found |
| Open redirect | Found | Found | Found |
| Boolean SQLi | Missed | Found | Found |
| IDOR | Missed | Missed | Missed |
| Missing auth | Missed | Missed | Missed |
| Recall | 40% | 60% | 60% |
| Precision | 67% | 75% | 100% |
| Trap false-positive rate | 0% | 0% | 0% |

"High" and "insane" set every rule to that strength with the low alert threshold. At those
settings the SQLi is reported by ZAP's SQLite timing rule. The false alarm at default and
high is a "path traversal" alert on `/out`, an endpoint that reads no files.

**Why the default scan misses the SQLi:** the lookup page prints the input back into the
search box. With that echo removed, the default scan finds it. The echo is common in real
apps, so the page stays as it is. Check with
`PYTHONPATH=. python benchmarks/zap_sqli_echo.py /path/to/ZAP_2.17.0/zap.sh`
(stop any running server first).

Only High risk alerts are scored. Header and CSRF warnings are left out because the manifest
does not track them. This is one small app, and the result is not comparable with the debunk
baseline below, which was told where to look.

Reproduce with the server running:
`PYTHONPATH=. python benchmarks/zap_run.py /path/to/ZAP_2.17.0/zap.sh [high|insane]`

## Baseline: debunk 0.2.0

[debunk](https://github.com/iamwizzyg/debunk) is by the same author as this benchmark.
It is a verifier, not a scanner: it was handed one claim per endpoint (5 real, 5 false),
with the path, parameter and payload.

| Claims | Confirmed | Unconfirmed | Inconclusive |
| --- | --- | --- | --- |
| 5 real | 4 (XSS, SQLi, redirect, IDOR) | 0 | 1 (missing auth) |
| 5 false | 0 | 5 | 0 |

Missing auth stays inconclusive by design: debunk confirms a bypass only when a normal
request is refused and the claimed technique gets through. An endpoint with no check at all
has no such technique.

Reproduce with the server running: `pip install debunk==0.2.0`, then
`PYTHONPATH=. python benchmarks/debunk_run.py`.

## Commands

Run the unit test suite:

    PYTHONPATH=. python -m unittest discover -v -s tests

Start the benchmark target server:

    PYTHONPATH=. python -m snarebench serve --host 127.0.0.1 --port 8080 --seed 0

Score a JSON array of scanner findings against `snarebench/manifest.yaml`:

    PYTHONPATH=. python -m snarebench evaluate --findings findings.json --format markdown
