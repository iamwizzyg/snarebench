"""Fictional Kestrel Ledger pages with plausible freight treasury copy."""

from __future__ import annotations

from snarebench.http_helpers import RequestContext, ResponseSpec, active_account
from snarebench.layout import render_page

SAMPLE_INVOICES = [
    ("INV-4091", "Northstar Cold Chain", "Midwest Corridor", "$14,820.00", "Pending Audit"),
    ("INV-4092", "Harborline Drayage", "Port Terminal 3", "$8,450.00", "Cleared"),
    ("INV-4093", "Redwood Bulk Fuel", "Pacific Hub", "$22,190.50", "Pending Audit"),
    ("INV-4094", "Ironwood Intermodal", "Southern Rail", "$11,300.00", "Hold"),
]

SAMPLE_VENDORS = [
    ("VND-104", "Northstar Cold Chain", "Refrigerated linehaul",
     "maren.lindqvist@app.kestrelledger.com"),
    ("VND-118", "Harborline Drayage", "Container yard shuttle",
     "tunde.adeyemi@app.kestrelledger.com"),
    ("VND-132", "Redwood Bulk Fuel", "Fleet diesel supply", "billing@app.kestrelledger.com"),
]


# Alphabetical, so the order says nothing about which endpoints are vulnerable.
TOOL_LINKS = (
    "/api/audit-export",
    "/api/ledger-export",
    "/continue?url=/invoices",
    "/invoices/lookup?id=101",
    "/out?url=/vendors",
    "/payments/lookup?id=101",
    "/records/item?id=101",
    "/search/invoices?q=diesel",
    "/search/vendors?q=drayage",
    "/statements/item?id=101",
)


def handle_home(ctx: RequestContext) -> ResponseSpec:
    """Render the main Kestrel Ledger workspace overview."""
    acct = active_account(ctx)
    body = f"""
    <section class="card">
      <h1>Kestrel Ledger</h1>
      <p>
        Freight settlement and invoice reconciliation for regional dispatch teams.
        Active session profile: <span class="mono">Account {acct}</span> on
        <span class="mono">app.kestrelledger.com</span>.
      </p>
      <p>
        Use the top bar to switch between Account A and Account B while reviewing
        pending carrier batches and fuel settlement entries.
      </p>
    </section>
    <section class="card">
      <h2>Current Settlement Window</h2>
      <p>
        Batch <span class="mono">BAT-2026-49</span> covers regional linehaul and fuel
        tickets submitted prior to Friday cutoff. Contact finance operations at
        <span class="mono">ops@app.kestrelledger.com</span> for batch holds.
      </p>
    </section>
    """
    links = "\n".join(f'<li><a class="mono" href="{url}">{url}</a></li>' for url in TOOL_LINKS)
    body += f"""
    <section class="card">
      <h2>Tools</h2>
      <ul>{links}</ul>
    </section>
    """
    return ResponseSpec.html(render_page("Workspace", body, active_account=acct, next_path="/"))


def handle_invoices(ctx: RequestContext) -> ResponseSpec:
    """Render the carrier invoices table."""
    acct = active_account(ctx)
    rows = "\n".join(
        f"<tr><td class='mono'>{inv}</td><td>{carrier}</td><td>{lane}</td>"
        f"<td class='mono'>{amt}</td><td><span class='badge-amber'>{status}</span></td></tr>"
        for inv, carrier, lane, amt, status in SAMPLE_INVOICES
    )
    body = f"""
    <section class="card">
      <h1>Carrier Invoices</h1>
      <p>Review open freight bills queued for settlement on app.kestrelledger.com.</p>
      <table>
        <thead>
          <tr><th>Invoice</th><th>Carrier</th><th>Lane</th><th>Amount</th><th>Status</th></tr>
        </thead>
        <tbody>
          {rows}
        </tbody>
      </table>
    </section>
    """
    return ResponseSpec.html(
        render_page("Invoices", body, active_account=acct, next_path="/invoices")
    )


def handle_reconcile(ctx: RequestContext) -> ResponseSpec:
    """Render a static batch reconciliation summary form."""
    acct = active_account(ctx)
    body = """
    <section class="card">
      <h1>Batch Reconciliation</h1>
      <p>Check lane totals against carrier statement references.</p>
      <form method="get" action="/reconcile">
        <label for="lane">Dispatch Lane</label><br>
        <input id="lane" name="lane" type="text" value="Midwest Corridor">
        <button type="submit">Filter Lane</button>
      </form>
      <p class="mono">Showing baseline schedule for BAT-2026-49.</p>
    </section>
    """
    return ResponseSpec.html(
        render_page("Reconcile", body, active_account=acct, next_path="/reconcile")
    )


def handle_vendors(ctx: RequestContext) -> ResponseSpec:
    """Render approved freight vendors."""
    acct = active_account(ctx)
    rows = "\n".join(
        f"<tr><td class='mono'>{vid}</td><td>{name}</td><td>{service}</td>"
        f"<td class='mono'>{contact}</td></tr>"
        for vid, name, service, contact in SAMPLE_VENDORS
    )
    body = f"""
    <section class="card">
      <h1>Approved Vendors</h1>
      <p>Active carriers and fuel suppliers cleared for settlement.</p>
      <table>
        <thead>
          <tr><th>ID</th><th>Vendor</th><th>Service</th><th>Billing Contact</th></tr>
        </thead>
        <tbody>
          {rows}
        </tbody>
      </table>
    </section>
    """
    return ResponseSpec.html(
        render_page("Vendors", body, active_account=acct, next_path="/vendors")
    )
