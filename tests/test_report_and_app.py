"""Unit tests for snarebench benchmark evaluation reporting."""

from __future__ import annotations

import json
import unittest

from snarebench.manifest import load_manifest
from snarebench.report import (
    FindingInput,
    evaluate_findings,
    format_json,
    format_markdown,
    format_table,
)


class AppAndReportTests(unittest.TestCase):
    """Verify full router wiring and scoring outputs."""

    def test_evaluate_findings_and_formatters(self) -> None:
        entries = load_manifest()
        findings = [
            FindingInput(
                entry_id="bug-xss-01", path="/search/invoices", finding_class="reflected_xss"
            ),
            FindingInput(
                entry_id="trap-xss-01", path="/search/vendors", finding_class="reflected_xss"
            ),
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
