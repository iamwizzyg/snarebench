"""Reflected XSS endpoint for v1 real vulnerability bug-xss-01."""

from __future__ import annotations

from snarebench.http_helpers import RequestContext, ResponseSpec
from snarebench.layout import render_page


def _active_account(ctx: RequestContext) -> str:
    """Read active account A or B from cookie, defaulting to A."""
    val = ctx.cookies.get("sb_account", "A").upper()
    return val if val in ("A", "B") else "A"


def handle_search(ctx: RequestContext) -> ResponseSpec:
    """Render search results with unescaped query reflection on /search."""
    acct = _active_account(ctx)
    query = ctx.param("q", "")
    body = f"""
    <section class="card">
      <h1>Ledger Search</h1>
      <form method="get" action="/search">
        <label for="q">Search Invoices or Vendors</label><br>
        <input id="q" name="q" type="text" value="">
        <button type="submit">Search</button>
      </form>
      <p>Results for: {query}</p>
    </section>
    """
    return ResponseSpec.html(
        render_page("Search", body, active_account=acct, next_path="/search")
    )
