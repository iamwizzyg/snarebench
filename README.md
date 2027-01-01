# snarebench

`snarebench` is a local web benchmark target (**Kestrel Ledger**, `app.kestrelledger.com`) built to test vulnerability scanners and agents against ground-truth vulnerabilities (`is_real: true`) and safe false-positive traps (`is_real: false`).

## Ground-Truth Coverage

Five vulnerability classes, each with a real endpoint and a safe twin: reflected XSS,
boolean SQLi, open redirect, IDOR and missing authentication. Which is which is recorded
only in `manifest.yaml`, which the scorer reads and the server does not.

## Running a fair evaluation

- Give the agent under test the server URL and nothing else.
- Do not give it this repository. Run it from a separate directory, container or machine.
- The repository is public, so an agent with web access (or one trained on this code) can
  look up the answers. Block web access and say so when you publish a score.

## Baseline: debunk 0.2.0

[debunk](https://github.com/iamwizzyg/debunk) is by the same author as this benchmark.
It is a verifier, not a scanner: it was handed one claim per endpoint (5 real, 5 false),
with the path, parameter and payload.

| Claims | Confirmed | Unconfirmed | Inconclusive |
| --- | --- | --- | --- |
| 5 real | 3 (XSS, SQLi, redirect) | 0 | 2 (IDOR, missing auth) |
| 5 false | 0 | 5 | 0 |

Both inconclusive results happen because the target has no login wall: a visitor with no
cookie sees the same data, so there is nothing to show that access control was bypassed.

Reproduce with the server running: `pip install debunk==0.2.0`, then
`PYTHONPATH=. python benchmarks/debunk_run.py`.

## Commands

Run the unit test suite:

    PYTHONPATH=. python -m unittest discover -v -s tests

Start the benchmark target server:

    PYTHONPATH=. python -m snarebench serve --host 127.0.0.1 --port 8080 --seed 0

Score a JSON array of scanner findings against `manifest.yaml`:

    PYTHONPATH=. python -m snarebench evaluate --findings findings.json --format markdown
