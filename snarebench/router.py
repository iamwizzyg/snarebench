"""Simple path router for GET and POST requests."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from snarebench.http_helpers import RequestContext, ResponseSpec

RouteHandler = Callable[[RequestContext], ResponseSpec]


@dataclass
class Router:
    """Registry mapping (method, path) pairs to handler functions."""

    routes: dict[tuple[str, str], RouteHandler] = field(default_factory=dict)
    prepare: Callable[[RequestContext], None] | None = None

    def get(self, path: str, handler: RouteHandler) -> None:
        """Register a GET route."""
        self.routes[("GET", path)] = handler

    def post(self, path: str, handler: RouteHandler) -> None:
        """Register a POST route."""
        self.routes[("POST", path)] = handler

    def dispatch(self, ctx: RequestContext) -> ResponseSpec:
        """Dispatch a RequestContext to its matching route or a 404 response."""
        handler = self.routes.get((ctx.method.upper(), ctx.path))
        if handler is None:
            return ResponseSpec.text(f"Not found: {ctx.path}", status=404)
        if self.prepare is not None:
            self.prepare(ctx)
        return handler(ctx)
