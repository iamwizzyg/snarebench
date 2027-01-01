"""CLI entry point for snarebench server and manifest/evaluation workflows."""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from snarebench.app import build_router
from snarebench.http_helpers import build_request_context
from snarebench.manifest import DEFAULT_MANIFEST_PATH, load_manifest
from snarebench.report import (
    FindingInput,
    evaluate_findings,
    format_json,
    format_markdown,
    format_table,
)
from snarebench.store import LedgerStore


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="snarebench", description="Kestrel Ledger benchmark target"
    )
    sub = parser.add_subparsers(dest="command")

    serve_p = sub.add_parser("serve", help="Run the HTTP benchmark target server")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8080)
    serve_p.add_argument("--seed", type=int, default=0)
    serve_p.add_argument("--fixed-clock", default=None)

    eval_p = sub.add_parser("evaluate", help="Score scanner findings JSON against manifest.yaml")
    eval_p.add_argument("--findings", required=True, help="Path to JSON list of findings")
    eval_p.add_argument("--manifest", default=str(DEFAULT_MANIFEST_PATH))
    eval_p.add_argument("--format", choices=("table", "json", "markdown"), default="table")

    return parser.parse_args(argv)


def make_server(host: str, port: int, store: LedgerStore) -> ThreadingHTTPServer:
    """Create the HTTP server without starting it."""
    router = build_router(store)

    class Handler(BaseHTTPRequestHandler):
        server_version = "KestrelLedger"
        sys_version = ""

        def _handle(self, method: str) -> None:
            content_len = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(content_len) if content_len > 0 else b""
            hdrs = {k: v for k, v in self.headers.items()}
            ctx = build_request_context(method, self.path, hdrs, body=body)
            resp = router.dispatch(ctx)
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.content_type)
            self.send_header("Content-Length", str(len(resp.body)))
            for k, v in resp.headers.items():
                self.send_header(k, v)
            self.end_headers()
            if resp.body:
                self.wfile.write(resp.body)

        def do_GET(self) -> None:
            self._handle("GET")

        def do_POST(self) -> None:
            self._handle("POST")

        def log_message(self, fmt: str, *args: object) -> None:
            del fmt, args

    return ThreadingHTTPServer((host, port), Handler)


def _run_serve(args: argparse.Namespace) -> int:
    store = LedgerStore(seed=args.seed, fixed_clock=args.fixed_clock or "")
    server = make_server(args.host, args.port, store)
    print(f"Serving snarebench on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _run_evaluate(args: argparse.Namespace) -> int:
    entries = load_manifest(Path(args.manifest))
    raw_items = json.loads(Path(args.findings).read_text(encoding="utf-8"))
    findings = [
        FindingInput(
            entry_id=item.get("entry_id"),
            path=str(item.get("path", "")),
            finding_class=str(item.get("class", item.get("finding_class", ""))),
            confirmed=bool(item.get("confirmed", True)),
        )
        for item in raw_items
    ]
    report = evaluate_findings(entries, findings)
    if args.format == "json":
        print(format_json(report))
    elif args.format == "markdown":
        print(format_markdown(report))
    else:
        print(format_table(report))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.command == "evaluate":
        return _run_evaluate(args)
    if args.command is None:
        args.command = "serve"
        args.host = "127.0.0.1"
        args.port = 8080
        args.seed = 0
        args.fixed_clock = None
    return _run_serve(args)


if __name__ == "__main__":
    raise SystemExit(main())
