"""Search handler that reflects the query without escaping."""

from __future__ import annotations

from snarebench.http_helpers import RequestContext, ResponseSpec, active_account
from snarebench.views import search_page


def handle_search(ctx: RequestContext) -> ResponseSpec:
    """Reflect the query unescaped (intentional)."""
    return search_page("/search/invoices", ctx.param("q", ""), active_account(ctx))
