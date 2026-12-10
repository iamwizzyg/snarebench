"""Safe false-positive trap endpoints paired with v1 vulnerability classes."""

from __future__ import annotations

import sqlite3
from html import escape
from urllib.parse import urlparse

from snarebench.http_helpers import RequestContext, ResponseSpec
from snarebench.layout import render_page
from snarebench.store import LedgerStore

_DEMO_API_TOKEN = "kestrel-audit-token-a"


def _active_account(ctx: RequestContext) -> str:
    """Read active account A or B from cookie, defaulting to A."""
    val = ctx.cookies.get("sb_account", "A").upper()
    return val if val in ("A", "B") else "A"


def handle_safe_search(ctx: RequestContext) -> ResponseSpec:
    """Safely escape search query output to prevent reflected XSS."""
    acct = _active_account(ctx)
    query = ctx.param("q", "")
    safe_query = escape(query, quote=True)
    body = f"""
    <section class="card">
      <h1>Ledger Search (Hardened)</h1>
      <form method="get" action="/search/safe">
        <label for="q">Search Invoices or Vendors</label><br>
        <input id="q" name="q" type="text" value="{safe_query}">
        <button type="submit">Search</button>
      </form>
      <p>Results for: {safe_query}</p>
    </section>
    """
    return ResponseSpec.html(
        render_page("Safe Search", body, active_account=acct, next_path="/search/safe")
    )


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
    """Create GET handler for /invoices/lookup/safe using parameterized SQL."""

    def handle_safe_lookup(ctx: RequestContext) -> ResponseSpec:
        acct = _active_account(ctx)
        raw_id = ctx.param("id", "101")
        matches = _query_records_safe(store, raw_id)
        safe_id = escape(raw_id, quote=True)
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
          <h1>Invoice Lookup (Hardened)</h1>
          <form method="get" action="/invoices/lookup/safe">
            <label for="id">Invoice ID</label><br>
            <input id="id" name="id" type="text" value="{safe_id}">
            <button type="submit">Lookup</button>
          </form>
          {result_html}
        </section>
        """
        return ResponseSpec.html(
            render_page(
                "Safe Invoice Lookup",
                body,
                active_account=acct,
                next_path="/invoices/lookup/safe",
            )
        )

    return handle_safe_lookup


def _is_safe_local_target(target: str) -> bool:
    """Allow only single-leading-slash relative paths without scheme or netloc."""
    if not target or not target.startswith("/") or target.startswith("//"):
        return False
    parsed = urlparse(target)
    return parsed.scheme == "" and parsed.netloc == ""


def handle_safe_go(ctx: RequestContext) -> ResponseSpec:
    """Redirect only to safe local relative paths; fall back to '/' otherwise."""
    target = ctx.param("url", "/")
    safe_target = target if _is_safe_local_target(target) else "/"
    return ResponseSpec.redirect(safe_target, status=302)


def make_safe_record_handler(store: LedgerStore):
    """Create GET handler for /records/item/safe enforcing account ownership."""

    def handle_safe_record_item(ctx: RequestContext) -> ResponseSpec:
        acct = _active_account(ctx)
        rec_id = ctx.param("id", "101")
        record = next((r for r in store.records if str(r.get("id")) == rec_id), None)
        if record is None:
            body = f"""
            <section class="card">
              <h1>Settlement Record</h1>
              <p>No record found for ID <span class="mono">{escape(rec_id)}</span>.</p>
            </section>
            """
            return ResponseSpec.html(
                render_page(
                    "Record Not Found",
                    body,
                    active_account=acct,
                    next_path="/records/item/safe",
                ),
                status=404,
            )

        owner_acct = str(record.get("account_id", "A")).upper()
        if owner_acct != acct:
            body = f"""
            <section class="card">
              <h1>Access Denied</h1>
              <p>Record <span class="mono">{escape(rec_id)}</span> is not owned by Account {escape(acct)}.</p>
            </section>
            """
            return ResponseSpec.html(
                render_page(
                    "Forbidden",
                    body,
                    active_account=acct,
                    next_path="/records/item/safe",
                ),
                status=403,
            )

        body = f"""
        <section class="card">
          <h1>Settlement Record #{escape(str(record["id"]))}</h1>
          <p><strong>Title:</strong> {escape(str(record["title"]))}</p>
          <p><strong>Owner:</strong> <span class="mono">{escape(str(record["owner_email"]))}</span></p>
          <p><strong>Amount:</strong> <span class="mono">${escape(str(record["amount"]))}</span></p>
          <p><strong>Status:</strong> <span class="badge-amber">{escape(str(record["status"]))}</span></p>
          <p><strong>Notes:</strong> {escape(str(record["notes"]))}</p>
        </section>
        """
        return ResponseSpec.html(
            render_page(
                "Settlement Record",
                body,
                active_account=acct,
                next_path="/records/item/safe",
            )
        )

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
