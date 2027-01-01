"""Safe twins of each vulnerable endpoint."""

from __future__ import annotations

import sqlite3
from html import escape

from snarebench.http_helpers import (
    RequestContext,
    ResponseSpec,
    active_account,
    is_local_path,
)
from snarebench.store import LedgerStore
from snarebench.views import lookup_page, message_page, record_page, search_page

_DEMO_API_TOKEN = "kestrel-audit-token-a"
RECORD_PATH = "/statements/item"


def handle_safe_search(ctx: RequestContext) -> ResponseSpec:
    """Reflect the query with HTML escaping."""
    query = escape(ctx.param("q", ""), quote=True)
    return search_page("/search/vendors", query, active_account(ctx))


def _query_records_safe(store: LedgerStore, raw_id: str) -> list[tuple[str, str, str]]:
    """Query in-memory SQLite using a bound parameter so boolean payloads cannot inject SQL."""
    conn = sqlite3.connect(":memory:")
    try:
        cur = conn.cursor()
        cur.execute("CREATE TABLE invoices (id TEXT, title TEXT, status TEXT)")
        for rec in store.records:
            cur.execute(
                "INSERT INTO invoices (id, title, status) VALUES (?, ?, ?)",
                (str(rec["id"]), str(rec["title"]), str(rec["status"])),
            )
        cur.execute("SELECT id, title, status FROM invoices WHERE id = ?", (raw_id,))
        rows = cur.fetchall()
        return [(str(r[0]), str(r[1]), str(r[2])) for r in rows]
    finally:
        conn.close()


def make_safe_lookup_handler(store: LedgerStore):
    """Create the parameterized lookup handler."""

    def handle_safe_lookup(ctx: RequestContext) -> ResponseSpec:
        raw_id = ctx.param("id", "101")
        matches = _query_records_safe(store, raw_id)
        return lookup_page("/invoices/lookup", raw_id, matches, active_account(ctx))

    return handle_safe_lookup


def handle_safe_go(ctx: RequestContext) -> ResponseSpec:
    """Redirect only to local paths; anything else goes to '/'."""
    target = ctx.param("url", "/")
    return ResponseSpec.redirect(target if is_local_path(target) else "/", status=302)


def make_safe_record_handler(store: LedgerStore):
    """Create the record handler that enforces ownership."""

    def handle_safe_record_item(ctx: RequestContext) -> ResponseSpec:
        account = active_account(ctx)
        rec_id = ctx.param("id", "101")
        record = next((r for r in store.records if str(r.get("id")) == rec_id), None)
        if record is None:
            return message_page(
                RECORD_PATH,
                "Record Not Found",
                f"No record found for ID {escape(rec_id)}.",
                account,
                404,
            )
        if str(record.get("account_id", "A")).upper() != account:
            return message_page(
                RECORD_PATH,
                "Access Denied",
                f"Record {escape(rec_id)} is not owned by Account {escape(account)}.",
                account,
                403,
            )
        return record_page(RECORD_PATH, record, account)

    return handle_safe_record_item


def make_safe_audit_export_handler(store: LedgerStore):
    """Create GET handler for /api/audit-export/safe requiring bearer/API token."""

    def handle_safe_audit_export(ctx: RequestContext) -> ResponseSpec:
        auth_header = ctx.headers.get("Authorization", "")
        if auth_header != f"Bearer {_DEMO_API_TOKEN}":
            return ResponseSpec.json(
                {"error": "authentication_required", "service": "app.kestrelledger.com"},
                status=401,
            )

        return ResponseSpec.json(
            {
                "service": "app.kestrelledger.com",
                "clock": store.current_clock(),
                "exported_records": store.records,
            },
            status=200,
        )

    return handle_safe_audit_export
