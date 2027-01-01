"""Record handler with no ownership check."""

from __future__ import annotations

from html import escape

from snarebench.auth import login_redirect
from snarebench.http_helpers import RequestContext, ResponseSpec
from snarebench.store import LedgerStore
from snarebench.views import message_page, record_page

PATH = "/records/item"


def make_record_handler(store: LedgerStore):
    """Create the handler. The missing ownership check is intentional."""

    def handle_record_item(ctx: RequestContext) -> ResponseSpec:
        account = ctx.account
        if not account:
            return login_redirect()
        rec_id = ctx.param("id", "101")
        record = next((r for r in store.records if str(r.get("id")) == rec_id), None)
        if record is None:
            return message_page(
                PATH, "Record Not Found", f"No record found for ID {escape(rec_id)}.", account, 404
            )
        return record_page(PATH, record, account)

    return handle_record_item
