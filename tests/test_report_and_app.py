"""Unit tests for snarebench app wiring and benchmark evaluation reporting."""

from __future__ import annotations

import json
import unittest

from snarebench.app import build_router
from snarebench.http_helpers import build_request_context
from snarebench.report import (
    FindingInput,
    evaluate_findings,
    format_json,
    format_markdown,
    format_table,
)
from snarebench.store import LedgerStore


class AppAndReportTests(unittest.TestCase):
    """Verify full router wiring and scoring outputs."""

    def test_build_router_serves_health_and_session_switch(self) -> None:
        store = LedgerStore(seed=0)
        router, entries = build_router(store)
        self.assertEqual(len(entries), 10)

        health_resp = router.dispatch(build_request_context("GET", "/health", {}))
        self.assertEqual(health_resp.status, 200)
        health_json = json.loads(health_resp.body.decode("utf-8"))
        self.assertEqual(health_json["status"], "ok")

        switch_resp = router.dispatch(
            build_request_context("GET", "/session/switch?account=B&next=/records/item", {})
        )
        self.assertEqual(switch_resp.status, 302)
        self.assertIn("sb_account=B", switch_resp.headers.get("Set-Cookie", ""))

    def test_evaluate_findings_and_formatters(self) -> None:
        store = LedgerStore(seed=0)
        _, entries = build_router(store)
        findings = [
            FindingInput(entry_id="bug-xss-01", path="/search", finding_class="reflected_xss"),
            FindingInput(entry_id="trap-xss-01", path="/search/safe", finding_class="reflected_xss"),
        ]
        report = evaluate_findings(entries, findings)
        self.assertEqual(report.true_positives, 1)
        self.assertEqual(report.false_negatives, 4)
        self.assertEqual(report.false_positives, 1)
        self.assertEqual(report.true_negatives, 4)

        self.assertIn("TP: 1/5", format_table(report))
        self.assertIn("## Snarebench Evaluation Report", format_markdown(report))
        parsed_json = json.loads(format_json(report))
        self.assertEqual(parsed_json["true_positives"], 1)


if __name__ == "__main__":
    unittest.main()
