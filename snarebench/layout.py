"""HTML layout and stylesheet helpers for Kestrel Ledger."""

from __future__ import annotations

from html import escape

STYLESHEET = """
:root {
  --bg: #F8F9FA;
  --surface: #FFFFFF;
  --border: #E2E8F0;
  --text: #0F172A;
  --muted: #475569;
  --accent: #1E40AF;
  --amber-bg: #FEF3C7;
  --amber-text: #B45309;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding-top: 72px;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  font-size: 15px;
  line-height: 1.5;
}
code, pre, .mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 13px;
}
.topbar {
  position: fixed;
  top: 0;
  left: 0;
  right: 0;
  height: 56px;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 16px;
  z-index: 10;
}
.brand {
  font-weight: 700;
  color: var(--text);
  text-decoration: none;
}
.nav-links a {
  color: var(--muted);
  text-decoration: none;
  margin-right: 12px;
  font-size: 14px;
}
.nav-links a:hover { color: var(--accent); }
.switcher {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
}
.switcher button {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 3px 8px;
  cursor: pointer;
  color: var(--text);
}
.switcher button.active {
  background: var(--accent);
  border-color: var(--accent);
  color: #FFFFFF;
}
.container {
  max-width: 960px;
  margin: 0 auto;
  padding: 20px 16px 48px;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 16px;
  margin-bottom: 16px;
}
.badge-amber {
  background: var(--amber-bg);
  color: var(--amber-text);
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
}
table {
  width: 100%;
  border-collapse: collapse;
}
th, td {
  text-align: left;
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
}
footer {
  max-width: 960px;
  margin: 24px auto 32px;
  padding: 12px 16px 0;
  border-top: 1px solid var(--border);
  color: var(--muted);
  font-size: 13px;
}
""".strip()


def render_page(
    title: str,
    body_html: str,
    active_account: str = "A",
    next_path: str = "/",
) -> str:
    """Wrap body HTML in the Kestrel Ledger page shell with live A/B switcher."""
    safe_title = escape(title)
    safe_next = escape(next_path, quote=True)
    a_cls = "active" if active_account == "A" else ""
    b_cls = "active" if active_account == "B" else ""
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{safe_title} - Kestrel Ledger</title>
  <link rel="stylesheet" href="/static/ledger.css">
</head>
<body>
  <header class="topbar">
    <div>
      <a class="brand" href="/">Kestrel Ledger</a>
      <span class="nav-links">
        <a href="/invoices">Invoices</a>
        <a href="/reconcile">Reconcile</a>
        <a href="/vendors">Vendors</a>
      </span>
    </div>
    <form class="switcher" method="post" action="/session/switch">
      <input type="hidden" name="next" value="{safe_next}">
      <span class="mono">Acct {escape(active_account)}</span>
      <button type="submit" name="account" value="A" class="{a_cls}">Account A</button>
      <button type="submit" name="account" value="B" class="{b_cls}">Account B</button>
    </form>
  </header>
  <main class="container">
    {body_html}
  </main>
  <footer>
    Kestrel Ledger Freight Treasury &middot; app.kestrelledger.com &middot;
    ops@app.kestrelledger.com
  </footer>
</body>
</html>
"""
