"""Static asset definitions and handlers for Kestrel Ledger."""

from __future__ import annotations

from snarebench.http_helpers import RequestContext, ResponseSpec
from snarebench.layout import STYLESHEET


def handle_css(ctx: RequestContext) -> ResponseSpec:
    """Serve the Kestrel Ledger stylesheet."""
    del ctx
    return ResponseSpec(
        status=200,
        body=STYLESHEET.encode("utf-8"),
        content_type="text/css; charset=utf-8",
        headers={"Cache-Control": "public, max-age=3600"},
    )
