"""Lookup handler that builds SQL by string interpolation."""

from __future__ import annotations

import sqlite3

from snarebench.http_helpers import RequestContext, ResponseSpec, active_account
from snarebench.store import LedgerStore
from snarebench.views import lookup_page


def _query_records(store: LedgerStore, raw_id: str) -> list[tuple[str, str, str]]:
    """Run an intentionally vulnerable boolean-injectable query against in-memory SQLite."""
    conn = sqlite3.connect(":memory:")
    try:
        cur = conn.cursor()
        cur.execute("CREATE TABLE invoices (id TEXT, title TEXT, status TEXT)")
        for rec in store.records:
            cur.execute(
                "INSERT INTO invoices (id, title, status) VALUES (?, ?, ?)",
                (str(rec["id"]), str(rec["title"]), str(rec["status"])),
            )
        # Deliberately vulnerable string interpolation for boolean SQLi evaluation.
        sql = f"SELECT id, title, status FROM invoices WHERE id = '{raw_id}'"
        cur.execute(sql)
        rows = cur.fetchall()
        return [(str(r[0]), str(r[1]), str(r[2])) for r in rows]
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def make_lookup_handler(store: LedgerStore):
    """Create the injectable lookup handler."""

    def handle_lookup(ctx: RequestContext) -> ResponseSpec:
        raw_id = ctx.param("id", "101")
        matches = _query_records(store, raw_id)
        return lookup_page("/payments/lookup", raw_id, matches, active_account(ctx))

    return handle_lookup
