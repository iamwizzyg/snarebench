"""Hand debunk one claim per manifest entry, real and trap alike, then score it.

This tests verification (does debunk reject false claims?), not scanning:
debunk is told where to look and what to send.

Usage, from the repo root with the server running on port 8080:
    PYTHONPATH=. python benchmarks/debunk_run.py
"""

from __future__ import annotations

import http.client
import json
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import quote, urlencode

from snarebench.manifest import load_manifest
from snarebench.report import FindingInput, evaluate_findings, format_markdown

BASE = "http://127.0.0.1:8080"

# class -> (debunk class, parameter, payload)
CLAIMS = {
    "reflected_xss": ("xss_reflected", "q", "<script>alert(1)</script>"),
    "boolean_sqli": ("sqli_boolean", "id", "x' OR '1'='1"),
    "open_redirect": ("open_redirect", "url", "https://evil.example/"),
    "idor": ("idor", "id", "202"),
    "missing_auth": ("auth_bypass", None, None),
}


def log_in() -> str:
    """Log in as account A and return the session cookie."""
    account = json.loads(Path("snarebench/seeds.json").read_text())["accounts"]["A"]
    body = urlencode({"email": account["email"], "password": account["password"]})
    conn = http.client.HTTPConnection("127.0.0.1", 8080, timeout=5)
    try:
        conn.request("POST", "/login", body=body)
        return conn.getresponse().getheader("Set-Cookie").split(";")[0]
    finally:
        conn.close()


def build_claim(entry, cookie: str) -> dict:
    kind, parameter, payload = CLAIMS[entry.entry_class]
    claim = {"id": entry.entry_id, "class": kind, "target": BASE + entry.path}
    if parameter:
        claim["parameter"] = parameter
        claim["payload"] = payload
    if kind == "idor":
        claim["victim_text"] = "rebate tier 3"
        claim["request"] = {
            "method": "GET",
            "url": f"{BASE}{entry.path}?{parameter}={quote(payload)}",
            "headers": {"Cookie": cookie},
        }
    if kind == "auth_bypass":
        claim["protected_text"] = "exported_records"
        claim["request"] = {"method": "GET", "url": BASE + entry.path, "headers": {}}
    return claim


def main() -> None:
    entries = load_manifest()
    cookie = log_in()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "findings.json"
        findings = [build_claim(e, cookie) for e in entries]
        path.write_text(json.dumps({"schema_version": 1, "findings": findings}))
        run = subprocess.run(
            ["debunk", str(path)], capture_output=True, text=True, check=False
        )
        print(run.stdout, run.stderr)
        raw = subprocess.run(
            ["debunk", str(path), "--json"], capture_output=True, text=True, check=False
        ).stdout
    classes = {e.entry_id: (e.path, e.entry_class) for e in entries}
    confirmed = [
        FindingInput(entry_id=f["id"], path=classes[f["id"]][0], finding_class=classes[f["id"]][1])
        for f in json.loads(raw)["findings"]
        if f["verdict"] == "CONFIRMED"
    ]
    print(format_markdown(evaluate_findings(entries, confirmed)))


if __name__ == "__main__":
    main()
