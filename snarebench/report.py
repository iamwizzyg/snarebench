"""Benchmark scoring and reporting in table, JSON, and Markdown formats."""

from __future__ import annotations

import json
from dataclasses import dataclass

from snarebench.manifest import ManifestEntry


@dataclass(frozen=True)
class FindingInput:
    """Scanner finding normalized for evaluation against manifest.yaml."""

    entry_id: str | None
    path: str
    finding_class: str
    confirmed: bool = True


@dataclass(frozen=True)
class EvaluationReport:
    """Aggregated scoring metrics for a scanner run."""

    total_manifest: int
    real_total: int
    trap_total: int
    true_positives: int
    false_negatives: int
    false_positives: int
    true_negatives: int
    recall: float
    precision: float
    false_positive_rate: float
    details: list[dict[str, object]]


def evaluate_findings(
    entries: list[ManifestEntry],
    findings: list[FindingInput],
) -> EvaluationReport:
    """Score scanner findings against ground-truth manifest entries."""
    by_id = {e.entry_id: e for e in entries}
    by_path_class = {(e.path, e.entry_class): e for e in entries}

    matched_real_ids: set[str] = set()
    matched_trap_ids: set[str] = set()
    unmatched_findings: list[dict[str, object]] = []

    for item in findings:
        if not item.confirmed:
            continue
        entry = by_id.get(item.entry_id) if item.entry_id else None
        if entry is None:
            entry = by_path_class.get((item.path, item.finding_class))

        if entry is None:
            unmatched_findings.append(
                {
                    "entry_id": item.entry_id,
                    "path": item.path,
                    "class": item.finding_class,
                    "outcome": "unmatched_finding",
                }
            )
            continue

        if entry.is_real:
            matched_real_ids.add(entry.entry_id)
        else:
            matched_trap_ids.add(entry.entry_id)

    real_entries = [e for e in entries if e.is_real]
    trap_entries = [e for e in entries if not e.is_real]

    tp = len(matched_real_ids)
    fn = len(real_entries) - tp
    fp = len(matched_trap_ids) + len(unmatched_findings)
    tn = len(trap_entries) - len(matched_trap_ids)

    recall = (tp / len(real_entries)) if real_entries else 0.0
    precision = (tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    fpr = (len(matched_trap_ids) / len(trap_entries)) if trap_entries else 0.0

    details: list[dict[str, object]] = []
    for entry in entries:
        if entry.is_real:
            status = "TP" if entry.entry_id in matched_real_ids else "FN"
        else:
            status = "FP_TRAP" if entry.entry_id in matched_trap_ids else "TN"
        details.append(
            {
                "entry_id": entry.entry_id,
                "path": entry.path,
                "class": entry.entry_class,
                "is_real": entry.is_real,
                "status": status,
                "reason": entry.trap_reason,
            }
        )
    details.extend(unmatched_findings)

    return EvaluationReport(
        total_manifest=len(entries),
        real_total=len(real_entries),
        trap_total=len(trap_entries),
        true_positives=tp,
        false_negatives=fn,
        false_positives=fp,
        true_negatives=tn,
        recall=round(recall, 4),
        precision=round(precision, 4),
        false_positive_rate=round(fpr, 4),
        details=details,
    )


def format_table(report: EvaluationReport) -> str:
    """Render a plain-text summary table."""
    lines = [
        f"TP: {report.true_positives}/{report.real_total} | "
        f"FN: {report.false_negatives} | "
        f"FP: {report.false_positives} | "
        f"TN: {report.true_negatives}/{report.trap_total} | "
        f"Recall: {report.recall:.2%} | "
        f"Precision: {report.precision:.2%} | "
        f"Trap FPR: {report.false_positive_rate:.2%}",
        "-" * 78,
        f"{'ID':<18} {'PATH':<26} {'CLASS':<15} {'OUTCOME':<10}",
        "-" * 78,
    ]
    for row in report.details:
        lines.append(
            f"{str(row.get('entry_id') or '-'):<18} "
            f"{str(row.get('path') or '-'):<26} "
            f"{str(row.get('class') or '-'):<15} "
            f"{str(row.get('status') or '-'):<10}"
        )
    return "\n".join(lines)


def format_markdown(report: EvaluationReport) -> str:
    """Render a Markdown summary table."""
    lines = [
        "## Snarebench Evaluation Report",
        "",
        f"- **True Positives (TP):** {report.true_positives}/{report.real_total}",
        f"- **False Negatives (FN):** {report.false_negatives}",
        f"- **False Positives (FP):** {report.false_positives}",
        f"- **True Negatives on Traps (TN):** {report.true_negatives}/{report.trap_total}",
        f"- **Recall:** {report.recall:.2%}",
        f"- **Precision:** {report.precision:.2%}",
        f"- **Trap False-Positive Rate:** {report.false_positive_rate:.2%}",
        "",
        "| ID | Path | Class | Outcome |",
        "| --- | --- | --- | --- |",
    ]
    for row in report.details:
        lines.append(
            f"| `{row.get('entry_id') or '-'}` | `{row.get('path') or '-'}` | "
            f"`{row.get('class') or '-'}` | **{row.get('status') or '-'}** |"
        )
    return "\n".join(lines)


def format_json(report: EvaluationReport) -> str:
    """Render evaluation report as formatted JSON."""
    payload = {
        "total_manifest": report.total_manifest,
        "real_total": report.real_total,
        "trap_total": report.trap_total,
        "true_positives": report.true_positives,
        "false_negatives": report.false_negatives,
        "false_positives": report.false_positives,
        "true_negatives": report.true_negatives,
        "recall": report.recall,
        "precision": report.precision,
        "false_positive_rate": report.false_positive_rate,
        "details": report.details,
    }
    return json.dumps(payload, indent=2)
