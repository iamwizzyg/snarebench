"""Boolean SQLi endpoint for v1 real vulnerability bug-sqli-01."""

from __future__ import annotations

import sqlite3
from html import escape

from snarebench.http_helpers import RequestContext, ResponseSpec
from snarebench.layout import render_page
from snarebench.store import LedgerStore


def _active_account(ctx: RequestContext) -> str:
    """Read active account A or B from cookie, defaulting to A."""
    val = ctx.cookies.get("sb_account", "A").upper()
    return val if val in ("A", "B") else "A"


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
    """Create the GET handler for /invoices/lookup."""

    def handle_lookup(ctx: RequestContext) -> ResponseSpec:
        acct = _active_account(ctx)
        raw_id = ctx.param("id", "101")
        matches = _query_records(store, raw_id)
        safe_id = escape(raw_id)
        if matches:
            items_html = "\n".join(
                f"<li><span class='mono'>{escape(mid)}</span>: {escape(title)} "
                f"({escape(status)})</li>"
                for mid, title, status in matches
            )
            result_html = f"<p>Matched {len(matches)} invoice record(s).</p><ul>{items_html}</ul>"
        else:
            result_html = "<p>Matched 0 invoice records.</p>"

        body = f"""
        <section class="card">
          <h1>Invoice Lookup</h1>
          <p>Look up a settlement record by invoice ID on app.kestrelledger.com.</p>
          <form method="get" action="/invoices/lookup">
            <label for="id">Invoice ID</label><br>
            <input id="id" name="id" type="text" value="{safe_id}">
            <button type="submit">Lookup</button>
          </form>
          {result_html}
        </section>
        """
        return ResponseSpec.html(
            render_page("Invoice Lookup", body, active_account=acct, next_path="/invoices/lookup")
        )

    return handle_lookup
