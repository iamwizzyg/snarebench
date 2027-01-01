"""Scan the target with OWASP ZAP, logged out and logged in, then score each run.

Counting rule: only High risk alerts are scored. Header and CSRF warnings are
Medium or lower and are not tracked by manifest.yaml.

Needs Java 17+ and the ZAP cross-platform package (tested with 2.17.0).

Usage, from the repo root with the server running on port 8080:
    PYTHONPATH=. python benchmarks/zap_run.py /path/to/ZAP_2.17.0/zap.sh [high|insane]

With high or insane, every rule runs at that strength and at the low alert threshold.
"""

from __future__ import annotations

import http.client
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from snarebench.manifest import load_manifest
from snarebench.report import FindingInput, evaluate_findings, format_markdown

HOST, PORT = "127.0.0.1", 8080
BASE = f"http://{HOST}:{PORT}"

# ZAP plugin id -> manifest class. Other High alerts count as unmatched findings.
CLASSES = {
    "40012": "reflected_xss",
    # ZAP reports the same injectable query under generic or timing-based rules.
    **dict.fromkeys(("40018", "40019", "40020", "40021", "40022", "40024", "40027"),
                    "boolean_sqli"),
    "20019": "open_redirect",
}

PLAN = """env:
  contexts:
    - name: t
      urls: ["{base}"]
      excludePaths: [".*/logout.*"]
  parameters: {{failOnError: true, failOnWarning: false}}
jobs:
  - type: spider
    parameters: {{context: t, url: "{base}/", maxDuration: 3}}
  - type: passiveScan-wait
    parameters: {{maxDuration: 3}}
  - type: activeScan
    parameters: {{context: t, maxScanDurationInMins: 8}}
{policy}  - type: report
    parameters: {{template: traditional-json, reportDir: "{out}", reportFile: "report.json"}}
"""


def log_in() -> str:
    """Log in as account A and return the session cookie."""
    account = json.loads(Path("snarebench/seeds.json").read_text())["accounts"]["A"]
    body = urlencode({"email": account["email"], "password": account["password"]})
    conn = http.client.HTTPConnection(HOST, PORT, timeout=5)
    try:
        conn.request("POST", "/login", body=body)
        return conn.getresponse().getheader("Set-Cookie").split(";")[0]
    finally:
        conn.close()


def scan(zap: str, cookie: str, out: Path, strength: str = "") -> dict:
    """Run one ZAP scan and return its JSON report."""
    plan = out / "plan.yaml"
    policy = ""
    if strength:
        policy = f"    policyDefinition: {{defaultStrength: {strength}, defaultThreshold: low}}\n"
    plan.write_text(PLAN.format(base=BASE, out=out, policy=policy))
    # Port 8090 keeps ZAP's own proxy away from the target on 8080.
    command = [zap, "-cmd", "-silent", "-port", "8090", "-dir", str(out / "home"),
               "-autorun", str(plan)]
    if cookie:
        rule = {"description": "auth", "enabled": "true", "matchtype": "REQ_HEADER",
                "matchstr": "Cookie", "regex": "false", "replacement": cookie}
        for key, value in rule.items():
            command += ["-config", f"replacer.full_list(0).{key}={value}"]
    subprocess.run(command, check=True, capture_output=True, timeout=900)
    return json.loads((out / "report.json").read_text())


def to_findings(report: dict) -> list[FindingInput]:
    """Turn High risk alerts into one finding per path and class."""
    found = set()
    for site in report["site"]:
        for alert in site["alerts"]:
            if alert["riskcode"] != "3":
                continue
            kind = CLASSES.get(alert["pluginid"], alert["alert"])
            found.update((urlsplit(i["uri"]).path, kind) for i in alert["instances"])
    return [FindingInput(entry_id=None, path=p, finding_class=k) for p, k in sorted(found)]


def main() -> None:
    strength = sys.argv[2] if len(sys.argv) == 3 else ""
    if len(sys.argv) not in (2, 3) or strength not in ("", "high", "insane"):
        sys.exit(__doc__)
    zap = str(Path(sys.argv[1]).resolve())
    entries = load_manifest()
    for label, cookie in (("Logged out", ""), ("Logged in", log_in())):
        with tempfile.TemporaryDirectory() as tmp:
            findings = to_findings(scan(zap, cookie, Path(tmp), strength))
        print(f"\n# {label}\n")
        print(format_markdown(evaluate_findings(entries, findings)))


if __name__ == "__main__":
    main()
