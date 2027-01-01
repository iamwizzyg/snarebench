"""Request parsing and HTTP response helpers using only the Python standard library."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, quote, urlsplit


@dataclass
class RequestContext:
    """Normalized representation of an incoming HTTP request."""

    method: str
    raw_path: str
    path: str
    query: dict[str, list[str]] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    def param(self, name: str, default: str = "") -> str:
        """Return the first query parameter value for name or default."""
        values = self.query.get(name)
        if not values:
            return default
        return values[0]

    def form_data(self) -> dict[str, list[str]]:
        """Parse URL-encoded form body into a multi-value dictionary."""
        return parse_qs(self.body.decode("utf-8", errors="replace"), keep_blank_values=True)

    def json_data(self) -> object:
        """Parse a UTF-8 JSON request body, returning None if empty or invalid."""
        if not self.body.strip():
            return None
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None


@dataclass
class ResponseSpec:
    """HTTP response payload returned by route handlers."""

    status: int = 200
    body: bytes = b""
    content_type: str = "text/html; charset=utf-8"
    headers: dict[str, str] = field(default_factory=dict)

    @classmethod
    def text(cls, content: str, status: int = 200) -> ResponseSpec:
        """Build a plain-text response."""
        return cls(
            status=status,
            body=content.encode("utf-8"),
            content_type="text/plain; charset=utf-8",
        )

    @classmethod
    def html(cls, content: str, status: int = 200) -> ResponseSpec:
        """Build an HTML response."""
        return cls(
            status=status,
            body=content.encode("utf-8"),
            content_type="text/html; charset=utf-8",
        )

    @classmethod
    def json(cls, payload: object, status: int = 200) -> ResponseSpec:
        """Build a JSON response."""
        raw = json.dumps(payload, indent=2).encode("utf-8")
        return cls(
            status=status,
            body=raw,
            content_type="application/json; charset=utf-8",
        )

    @classmethod
    def redirect(cls, location: str, status: int = 302) -> ResponseSpec:
        """Build a redirect response."""
        return cls(status=status, body=b"", headers={"Location": location})


def build_request_context(
    method: str,
    raw_path: str,
    raw_headers: dict[str, str],
    body: bytes = b"",
) -> RequestContext:
    """Convert raw server fields into a RequestContext."""
    parts = urlsplit(raw_path)
    clean_path = parts.path or "/"
    query = parse_qs(parts.query, keep_blank_values=True)
    headers = {k.lower(): v for k, v in raw_headers.items()}
    cookies: dict[str, str] = {}
    cookie_header = headers.get("cookie", "")
    if cookie_header:
        jar = SimpleCookie()
        jar.load(cookie_header)
        for key, morsel in jar.items():
            cookies[key] = morsel.value
    return RequestContext(
        method=method.upper(),
        raw_path=raw_path,
        path=clean_path,
        query=query,
        cookies=cookies,
        headers=headers,
        body=body,
    )


def active_account(ctx: RequestContext) -> str:
    """Read the active account (A or B) from the cookie, defaulting to A."""
    value = ctx.cookies.get("sb_account", "A").upper()
    return value if value in ("A", "B") else "A"


def is_local_path(target: str) -> bool:
    """True only for same-site paths that no browser reads as another host.

    Browsers treat a backslash like a slash and drop tabs and newlines, so
    backslashes, whitespace, control and non-ASCII characters are all refused.
    """
    if not target.startswith("/") or target.startswith("//") or "\\" in target:
        return False
    return all("!" <= char <= "~" for char in target)


def header_safe(value: str) -> str:
    """Percent-encode anything that could break out of an HTTP header."""
    return quote(value, safe="!#$%&'()*+,-./:;=?@[]_~\\")
