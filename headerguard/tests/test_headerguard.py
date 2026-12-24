import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import headerguard as hg

GOOD = [("Strict-Transport-Security", "max-age=31536000"),
        ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer")]


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Set-Cookie", "sid=1")
        self.end_headers()

    def log_message(self, *args):
        pass


class Tests(unittest.TestCase):
    def test_good_headers(self):
        self.assertEqual(hg.check_headers(GOOD), [])

    def test_empty_headers(self):
        self.assertEqual(len(hg.check_headers([])), 5)

    def test_short_hsts(self):
        found = hg.check_headers([("Strict-Transport-Security", "max-age=60")] + GOOD[1:])
        self.assertIn("180 days", found[0]["title"])

    def test_live_scan(self):
        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            r = hg.scan(f"http://127.0.0.1:{server.server_port}")
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(r["grade"], "F")
        self.assertTrue(any("sid" in f["title"] for f in r["findings"]))


if __name__ == "__main__":
    unittest.main()
