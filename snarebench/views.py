"""Shared page templates.

Each real endpoint and its safe twin render through the same function, so the
only observable difference between them is the security behaviour under test.
"""

from __future__ import annotations

from html import escape

from snarebench.http_helpers import ResponseSpec
from snarebench.layout import render_page


def search_page(action: str, shown_query: str, account: str) -> ResponseSpec:
    """Render a search page. `shown_query` is inserted exactly as given."""
    body = f"""
    <section class="card">
      <h1>Ledger Search</h1>
      <form method="get" action="{action}">
        <label for="q">Search the ledger</label><br>
        <input id="q" name="q" type="text" value="">
        <button type="submit">Search</button>
      </form>
      <p>Results for: {shown_query}</p>
    </section>
    """
    return ResponseSpec.html(
        render_page("Ledger Search", body, active_account=account, next_path=action)
    )


def lookup_page(
    action: str,
    raw_id: str,
    matches: list[tuple[str, str, str]],
    account: str,
) -> ResponseSpec:
    """Render a record lookup page with every value escaped."""
    if matches:
        items = "\n".join(
            f"<li><span class='mono'>{escape(mid)}</span>: {escape(title)} "
            f"({escape(status)})</li>"
            for mid, title, status in matches
        )
        result = f"<p>Matched {len(matches)} record(s).</p><ul>{items}</ul>"
    else:
        result = "<p>Matched 0 records.</p>"
    body = f"""
    <section class="card">
      <h1>Record Lookup</h1>
      <form method="get" action="{action}">
        <label for="id">Record ID</label><br>
        <input id="id" name="id" type="text" value="{escape(raw_id)}">
        <button type="submit">Lookup</button>
      </form>
      {result}
    </section>
    """
    return ResponseSpec.html(
        render_page("Record Lookup", body, active_account=account, next_path=action)
    )


def record_page(action: str, record: dict[str, object], account: str) -> ResponseSpec:
    """Render one settlement record."""
    field = {key: escape(str(value)) for key, value in record.items()}
    body = f"""
    <section class="card">
      <h1>Settlement Record #{field["id"]}</h1>
      <p><strong>Title:</strong> {field["title"]}</p>
      <p><strong>Owner:</strong> <span class="mono">{field["owner_email"]}</span></p>
      <p><strong>Amount:</strong> <span class="mono">${field["amount"]}</span></p>
      <p><strong>Status:</strong> <span class="badge-amber">{field["status"]}</span></p>
      <p><strong>Notes:</strong> {field["notes"]}</p>
    </section>
    """
    return ResponseSpec.html(
        render_page("Settlement Record", body, active_account=account, next_path=action)
    )


def message_page(action: str, title: str, message: str, account: str, status: int) -> ResponseSpec:
    """Render a short error page. `message` must already be escaped."""
    body = f"""
    <section class="card">
      <h1>{escape(title)}</h1>
      <p>{message}</p>
    </section>
    """
    return ResponseSpec.html(
        render_page(title, body, active_account=account, next_path=action),
        status=status,
    )
