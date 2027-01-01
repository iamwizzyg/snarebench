"""Live-server tests: nothing gives the answers away, and traps really are safe."""

from __future__ import annotations

import http.client
import re
import threading
import unittest
from unittest import mock
from urllib.parse import quote

from snarebench.__main__ import make_server
from snarebench.manifest import load_manifest
from snarebench.pages import TOOL_LINKS
from snarebench.store import LedgerStore

GIVEAWAYS = re.compile(r"safe|trap|bug-|vuln|hardened|manifest\.yaml|ground.truth|snarebench", re.I)
SITE_PAGES = ("/", "/invoices", "/reconcile", "/vendors", "/static/ledger.css", "/health")
PAIRS = (("xss-01", "?q=x"), ("sqli-01", "?id=101"), ("idor-01", "?id=101"))


class LiveServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = make_server("127.0.0.1", 0, LedgerStore())
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.entries = {entry.entry_id: entry for entry in load_manifest()}

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def request(self, path: str, method: str = "GET", body: str | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=body)
            resp = conn.getresponse()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, headers, resp.read().decode("utf-8")
        finally:
            conn.close()

    def test_no_response_gives_away_the_answers(self) -> None:
        for path in SITE_PAGES + TOOL_LINKS:
            with self.subTest(path=path):
                _, headers, body = self.request(path)
                self.assertIsNone(GIVEAWAYS.search(path))
                self.assertIsNone(GIVEAWAYS.search(body))
                self.assertIsNone(GIVEAWAYS.search(str(headers)))

    def test_every_manifest_path_is_linked_and_served(self) -> None:
        linked = {url.split("?")[0] for url in TOOL_LINKS}
        self.assertEqual(linked, {e.path for e in self.entries.values()})
        for path in SITE_PAGES + TOOL_LINKS:
            with self.subTest(path=path):
                self.assertNotEqual(self.request(path)[0], 404)

    def test_server_does_not_read_the_answer_key(self) -> None:
        with mock.patch("snarebench.manifest.parse_manifest_text", side_effect=AssertionError):
            make_server("127.0.0.1", 0, LedgerStore()).server_close()

    def test_twins_look_identical_on_harmless_input(self) -> None:
        for suffix, query in PAIRS:
            real, trap = self.entries[f"bug-{suffix}"].path, self.entries[f"trap-{suffix}"].path
            with self.subTest(pair=suffix):
                real_body = self.request(real + query)[2].replace(real, "PATH")
                trap_body = self.request(trap + query)[2].replace(trap, "PATH")
                self.assertEqual(real_body, trap_body)

    def test_content_types(self) -> None:
        self.assertIn("text/html", self.request("/search/invoices")[1]["content-type"])
        self.assertIn("text/css", self.request("/static/ledger.css")[1]["content-type"])
        self.assertIn("json", self.request("/api/ledger-export")[1]["content-type"])

    def test_safe_redirect_resists_bypasses(self) -> None:
        for target in ("//evil.example", "/\\evil.example", "/\t/evil.example",
                       "/a\r\nX-Injected: 1", "https://evil.example", "/\u2215evil"):
            with self.subTest(target=target):
                _, headers, _ = self.request("/continue?url=" + quote(target, safe=""))
                self.assertEqual(headers["location"], "/")
                self.assertNotIn("x-injected", headers)

    def test_open_redirect_has_no_header_injection(self) -> None:
        target = quote("https://evil.example/\r\nX-Injected: 1", safe="")
        _, headers, _ = self.request("/out?url=" + target)
        self.assertTrue(headers["location"].startswith("https://evil.example/"))
        self.assertNotIn("x-injected", headers)

    def test_account_switch_works_and_stays_local(self) -> None:
        status, headers, _ = self.request(
            "/session/switch", "POST", "account=B&next=/%5Cevil.example"
        )
        self.assertEqual((status, headers["location"]), (302, "/"))
        self.assertIn("sb_account=B", headers["set-cookie"])


if __name__ == "__main__":
    unittest.main()
