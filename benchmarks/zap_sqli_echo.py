"""Show that ZAP finds the SQLi only when the lookup page does not echo the input.

Runs the same logged-out scan twice: against the target as shipped, then with the
echo removed in memory. No files are changed. Port 8080 must be free.

Usage, from the repo root:
    PYTHONPATH=. python benchmarks/zap_sqli_echo.py /path/to/ZAP_2.17.0/zap.sh
"""

from __future__ import annotations

import sys
import tempfile
import threading
from pathlib import Path

from zap_run import HOST, PORT, scan, to_findings

from snarebench import views, vuln_sqli
from snarebench.__main__ import make_server
from snarebench.store import LedgerStore


def sqli_found(zap: str) -> bool:
    """Serve the target, scan it and report whether the SQLi was flagged."""
    server = make_server(HOST, PORT, LedgerStore())
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            findings = to_findings(scan(zap, "", Path(tmp)))
    finally:
        server.shutdown()
        server.server_close()
    return any(f.finding_class == "boolean_sqli" for f in findings)


def without_echo(action, raw_id, matches, account):
    """Render the lookup page with an empty search box."""
    return views.lookup_page(action, "", matches, account)


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    zap = str(Path(sys.argv[1]).resolve())
    print(f"Page as shipped: SQLi found = {sqli_found(zap)}")
    vuln_sqli.lookup_page = without_echo
    print(f"Echo removed:    SQLi found = {sqli_found(zap)}")


if __name__ == "__main__":
    main()
