"""Redirect handler with no destination check."""

from __future__ import annotations

from snarebench.http_helpers import RequestContext, ResponseSpec, header_safe


def handle_go(ctx: RequestContext) -> ResponseSpec:
    """Redirect to any destination (intentional). Header injection is not."""
    target = ctx.param("url", "/") or "/"
    return ResponseSpec.redirect(header_safe(target), status=302)
