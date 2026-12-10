"""Open redirect endpoint for v1 real vulnerability bug-redirect-01."""

from __future__ import annotations

from snarebench.http_helpers import RequestContext, ResponseSpec


def handle_go(ctx: RequestContext) -> ResponseSpec:
    """Redirect directly to the url parameter without checking destination host."""
    target = ctx.param("url", "/")
    if not target:
        target = "/"
    # Deliberately unvalidated redirect target for open redirect evaluation.
    return ResponseSpec.redirect(target, status=302)
