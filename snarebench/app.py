"""Application assembly wiring Kestrel Ledger pages, real bugs, and safe traps."""

from __future__ import annotations

from pathlib import Path

from snarebench.http_helpers import RequestContext, ResponseSpec
from snarebench.layout import render_page
from snarebench.manifest import load_manifest
from snarebench.router import Router
from snarebench.store import LedgerStore
from snarebench.traps import (
    handle_safe_go,
    handle_safe_search,
    make_safe_audit_export_handler,
    make_safe_lookup_handler,
    make_safe_record_handler,
)
from snarebench.vuln_auth import make_audit_export_handler
from snarebench.vuln_idor import make_record_handler
from snarebench.vuln_redirect import handle_go
from snarebench.vuln_sqli import make_lookup_handler
from snarebench.vuln_xss import handle_search


def _active_account(ctx: RequestContext) -> str:
    """Read active account A or B from cookie, defaulting to A."""
    val = ctx.cookies.get("sb_account", "A").upper()
    return val if val in ("A", "B") else "A"


def build_router(
    store: LedgerStore,
    manifest_path: Path | None = None,
) -> tuple[Router, list]:
    """Build a Router with core routes, real v1 bugs, and safe traps."""
    entries = load_manifest(manifest_path) if manifest_path is not None else load_manifest()
    router = Router()

    def handle_index(ctx: RequestContext) -> ResponseSpec:
        acct = _active_account(ctx)
        rows_html = "\n".join(
            f"<tr>"
            f"<td class='mono'>{entry.entry_id}</td>"
            f"<td class='mono'>{entry.path}</td>"
            f"<td>{entry.entry_class}</td>"
            f"<td>{'REAL' if entry.is_real else 'TRAP'}</td>"
            f"<td>{entry.expected_signal}</td>"
            f"</tr>"
            for entry in entries
        )
        body = f"""
        <section class="card">
          <h1>Kestrel Ledger — Snarebench Target</h1>
          <p>Active session account: <strong>Account {acct}</strong> on <span class="mono">app.kestrelledger.com</span>.</p>
          <p>Manifest items loaded: <strong>{len(entries)}</strong> ({sum(1 for e in entries if e.is_real)} real bugs, {sum(1 for e in entries if not e.is_real)} safe traps).</p>
        </section>
        <section class="card">
          <h2>Ground-Truth Manifest Routes</h2>
          <table>
            <thead>
              <tr><th>ID</th><th>Path</th><th>Class</th><th>Kind</th><th>Expected Signal</th></tr>
            </thead>
            <tbody>{rows_html}</tbody>
          </table>
        </section>
        """
        return ResponseSpec.html(
            render_page("Kestrel Ledger", body, active_account=acct, next_path="/")
        )

    def handle_session_switch(ctx: RequestContext) -> ResponseSpec:
        target_acct = ctx.param("account", "A").upper()
        if target_acct not in ("A", "B"):
            target_acct = "A"
        next_path = ctx.param("next", "/")
        if not next_path.startswith("/") or next_path.startswith("//"):
            next_path = "/"
        resp = ResponseSpec.redirect(next_path, status=302)
        resp.headers["Set-Cookie"] = f"sb_account={target_acct}; Path=/"
        return resp

    def handle_health(_ctx: RequestContext) -> ResponseSpec:
        return ResponseSpec.json(
            {
                "status": "ok",
                "service": "snarebench",
                "clock": store.current_clock(),
                "entries": len(entries),
            },
            status=200,
        )

    router.get("/", handle_index)
    router.get("/health", handle_health)
    router.get("/session/switch", handle_session_switch)

    router.get("/search", handle_search)
    router.get("/search/safe", handle_safe_search)
    router.get("/invoices/lookup", make_lookup_handler(store))
    router.get("/invoices/lookup/safe", make_safe_lookup_handler(store))
    router.get("/go", handle_go)
    router.get("/go/safe", handle_safe_go)
    router.get("/records/item", make_record_handler(store))
    router.get("/records/item/safe", make_safe_record_handler(store))
    router.get("/api/audit-export", make_audit_export_handler(store))
    router.get("/api/audit-export/safe", make_safe_audit_export_handler(store))

    return router, entries
