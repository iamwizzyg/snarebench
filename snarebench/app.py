"""Route wiring for the Kestrel Ledger target.

The server never reads manifest.yaml: the answer key belongs to the scorer only.
"""

from __future__ import annotations

from snarebench import pages
from snarebench.auth import add_auth_routes
from snarebench.http_helpers import RequestContext, ResponseSpec
from snarebench.router import Router
from snarebench.static_assets import handle_css
from snarebench.store import LedgerStore
from snarebench.traps import (
    handle_safe_go,
    handle_safe_search,
    make_safe_audit_export_handler,
    make_safe_lookup_handler,
    make_safe_record_handler,
)
from snarebench.vuln_auth import make_audit_export_handler
from snarebench.vuln_idor import make_record_handler
from snarebench.vuln_redirect import handle_go
from snarebench.vuln_sqli import make_lookup_handler
from snarebench.vuln_xss import handle_search


def _handle_health(_ctx: RequestContext) -> ResponseSpec:
    return ResponseSpec.json({"status": "ok"})


def build_router(store: LedgerStore) -> Router:
    """Build the router with site pages and all benchmark endpoints."""
    router = Router(prepare=store.identify)

    router.get("/", pages.handle_home)
    router.get("/invoices", pages.handle_invoices)
    router.get("/reconcile", pages.handle_reconcile)
    router.get("/vendors", pages.handle_vendors)
    router.get("/static/ledger.css", handle_css)
    router.get("/health", _handle_health)
    add_auth_routes(router, store)

    router.get("/search/invoices", handle_search)
    router.get("/search/vendors", handle_safe_search)
    router.get("/payments/lookup", make_lookup_handler(store))
    router.get("/invoices/lookup", make_safe_lookup_handler(store))
    router.get("/out", handle_go)
    router.get("/continue", handle_safe_go)
    router.get("/records/item", make_record_handler(store))
    router.get("/statements/item", make_safe_record_handler(store))
    router.get("/api/ledger-export", make_audit_export_handler(store))
    router.get("/api/audit-export", make_safe_audit_export_handler(store))

    return router
