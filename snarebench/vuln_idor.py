"""IDOR endpoint for v1 real vulnerability bug-idor-01."""

from __future__ import annotations

from html import escape

from snarebench.http_helpers import RequestContext, ResponseSpec
from snarebench.layout import render_page
from snarebench.store import LedgerStore


def _active_account(ctx: RequestContext) -> str:
    """Read active account A or B from cookie, defaulting to A."""
    val = ctx.cookies.get("sb_account", "A").upper()
    return val if val in ("A", "B") else "A"


def make_record_handler(store: LedgerStore):
    """Create GET handler for /records/item without verifying record ownership."""

    def handle_record_item(ctx: RequestContext) -> ResponseSpec:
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
                render_page("Record Not Found", body, active_account=acct, next_path="/records/item"),
                status=404,
            )

        # Deliberately missing account_id ownership check so IDOR is testable.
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
            render_page("Settlement Record", body, active_account=acct, next_path="/records/item")
        )

    return handle_record_item
