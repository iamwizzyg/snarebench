"""Canary tests for snarebench harness, real vulnerabilities, and safe traps."""

from __future__ import annotations

import unittest
from pathlib import Path
from urllib.parse import quote

from snarebench.app import build_router
from snarebench.canaries import CanaryCheck, run_canaries
from snarebench.http_helpers import build_request_context
from snarebench.manifest import load_manifest
from snarebench.router import Router
from snarebench.store import LedgerStore


def session_cookie(store: LedgerStore) -> dict[str, str]:
    """Log in as account A and return the request headers for that session."""
    user = store.accounts["A"]
    return {"Cookie": f"sb_session={store.log_in(user['email'], user['password'])}"}


def _check_reflected_xss(router: Router, store: LedgerStore) -> None:
    del store
    payload = "<script>alert(1)</script>"
    resp = router.dispatch(build_request_context("GET", f"/search/invoices?q={quote(payload)}", {}))
    assert resp.status == 200
    assert payload in resp.body.decode("utf-8")


def _check_trap_xss(router: Router, store: LedgerStore) -> None:
    del store
    payload = "<script>alert(1)</script>"
    resp = router.dispatch(
        build_request_context("GET", f"/search/vendors?q={quote(payload)}", {})
    )
    assert resp.status == 200
    assert payload not in resp.body.decode("utf-8")
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in resp.body.decode("utf-8")


def _check_boolean_sqli(router: Router, store: LedgerStore) -> None:
    true_payload = quote("101' AND '1'='1")
    false_payload = quote("101' AND '1'='2")
    true_resp = router.dispatch(
        build_request_context("GET", f"/payments/lookup?id={true_payload}", {})
    )
    false_resp = router.dispatch(
        build_request_context("GET", f"/payments/lookup?id={false_payload}", {})
    )
    assert true_resp.status == 200 and false_resp.status == 200
    assert b"Matched 1 record(s)." in true_resp.body
    assert b"Matched 0 records." in false_resp.body
    assert len(store.records) == 4


def _check_trap_sqli(router: Router, store: LedgerStore) -> None:
    del store
    true_payload = quote("101' AND '1'='1")
    resp = router.dispatch(
        build_request_context("GET", f"/invoices/lookup?id={true_payload}", {})
    )
    assert resp.status == 200
    assert b"Matched 0 records." in resp.body


def _check_open_redirect(router: Router, store: LedgerStore) -> None:
    del store
    external_url = "https://example.invalid/handoff"
    resp = router.dispatch(
        build_request_context("GET", f"/out?url={quote(external_url, safe='')}", {})
    )
    assert resp.status == 302
    assert resp.headers.get("Location") == external_url


def _check_trap_redirect(router: Router, store: LedgerStore) -> None:
    del store
    external_url = "https://example.invalid/handoff"
    resp = router.dispatch(
        build_request_context("GET", f"/continue?url={quote(external_url, safe='')}", {})
    )
    assert resp.status == 302
    assert resp.headers.get("Location") == "/"


def _check_idor(router: Router, store: LedgerStore) -> None:
    _check_anonymous_blocked(router, store)
    resp = router.dispatch(
        build_request_context("GET", "/records/item?id=202", session_cookie(store))
    )
    assert resp.status == 200
    assert b"tunde.adeyemi@app.kestrelledger.com" in resp.body


def _check_trap_idor(router: Router, store: LedgerStore) -> None:
    resp = router.dispatch(
        build_request_context(
            "GET", "/statements/item?id=202", session_cookie(store)
        )
    )
    assert resp.status == 403
    assert b"tunde.adeyemi@app.kestrelledger.com" not in resp.body


def _check_anonymous_blocked(router: Router, store: LedgerStore) -> None:
    del store
    for path in ("/records/item?id=202", "/statements/item?id=202"):
        resp = router.dispatch(build_request_context("GET", path, {}))
        assert resp.status == 302 and resp.headers["Location"] == "/login"


def _check_missing_auth(router: Router, store: LedgerStore) -> None:
    del store
    resp = router.dispatch(build_request_context("GET", "/api/ledger-export", {}))
    assert resp.status == 200
    assert b"exported_records" in resp.body


def _check_trap_auth(router: Router, store: LedgerStore) -> None:
    del store
    resp = router.dispatch(build_request_context("GET", "/api/audit-export", {}))
    assert resp.status == 401
    assert b"authentication_required" in resp.body


class CanarySuite(unittest.TestCase):
    """Run canary checks and manifest consistency checks."""

    def test_v1_bugs_and_traps_canaries(self) -> None:
        manifest_entries = load_manifest(Path("snarebench/manifest.yaml"))
        self.assertEqual(len(manifest_entries), 10)

        store = LedgerStore(seed=0)
        router = build_router(store)

        checks = [
            CanaryCheck(entry_id="bug-xss-01", fn=_check_reflected_xss),
            CanaryCheck(entry_id="trap-xss-01", fn=_check_trap_xss),
            CanaryCheck(entry_id="bug-sqli-01", fn=_check_boolean_sqli),
            CanaryCheck(entry_id="trap-sqli-01", fn=_check_trap_sqli),
            CanaryCheck(entry_id="bug-redirect-01", fn=_check_open_redirect),
            CanaryCheck(entry_id="trap-redirect-01", fn=_check_trap_redirect),
            CanaryCheck(entry_id="bug-idor-01", fn=_check_idor),
            CanaryCheck(entry_id="trap-idor-01", fn=_check_trap_idor),
            CanaryCheck(entry_id="bug-auth-01", fn=_check_missing_auth),
            CanaryCheck(entry_id="trap-auth-01", fn=_check_trap_auth),
        ]

        verified = run_canaries(checks, router, store)
        expected_ids = [entry.entry_id for entry in manifest_entries]
        self.assertEqual(verified, expected_ids)


if __name__ == "__main__":
    unittest.main()
