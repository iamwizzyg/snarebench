"""Manifest schema and lightweight stdlib parser for ground-truth items."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

DEFAULT_MANIFEST_PATH = Path(__file__).resolve().parent.parent / "manifest.yaml"
REQUIRED_FIELDS = ("id", "path", "class", "is_real", "expected_signal", "trap_reason")


@dataclass(frozen=True)
class ManifestEntry:
    """Single ground-truth item representing a real bug or an intentional trap."""

    entry_id: str
    path: str
    entry_class: str
    is_real: bool
    expected_signal: str
    trap_reason: str


def _parse_scalar(raw: str) -> object:
    """Parse a basic YAML scalar value (bool, int, or quoted/unquoted string)."""
    val = raw.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        return val[1:-1]
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if val.isdigit():
        return int(val)
    return val


def parse_manifest_text(text: str) -> list[ManifestEntry]:
    """Parse manifest YAML text into validated ManifestEntry objects."""
    items: list[dict[str, object]] = []
    current: dict[str, object] | None = None

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped == "entries:":
            continue
        if stripped.startswith("- "):
            if current is not None:
                items.append(current)
            current = {}
            remainder = stripped[2:].strip()
            if ":" in remainder:
                k, v = remainder.split(":", 1)
                current[k.strip()] = _parse_scalar(v)
            continue
        if ":" in stripped and current is not None:
            k, v = stripped.split(":", 1)
            current[k.strip()] = _parse_scalar(v)

    if current is not None:
        items.append(current)

    entries: list[ManifestEntry] = []
    seen_ids: set[str] = set()
    for raw_item in items:
        missing = [f for f in REQUIRED_FIELDS if f not in raw_item]
        if missing:
            raise ValueError(f"Manifest entry missing fields: {', '.join(missing)}")
        entry_id = str(raw_item["id"])
        if entry_id in seen_ids:
            raise ValueError(f"Duplicate manifest id: {entry_id}")
        seen_ids.add(entry_id)
        is_real_raw = raw_item["is_real"]
        if not isinstance(is_real_raw, bool):
            raise ValueError(f"Manifest entry {entry_id} is_real must be boolean")
        entries.append(
            ManifestEntry(
                entry_id=entry_id,
                path=str(raw_item["path"]),
                entry_class=str(raw_item["class"]),
                is_real=is_real_raw,
                expected_signal=str(raw_item["expected_signal"]),
                trap_reason=str(raw_item["trap_reason"]),
            )
        )
    return entries


def load_manifest(path: Path = DEFAULT_MANIFEST_PATH) -> list[ManifestEntry]:
    """Load and validate entries from a manifest file."""
    return parse_manifest_text(path.read_text(encoding="utf-8"))
