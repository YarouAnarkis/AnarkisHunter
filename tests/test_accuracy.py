"""
Accuracy harness untuk AnarkisHunter.

Menjalankan server dummy lokal dengan halaman:
  - aman (tidak ada celah)  → diharapkan 0 temuan
  - rentan (SQLi, XSS, SSRF, LFI, CMDI, Open Redirect, form POST)
lalu memastikan AutoExploitEngine menemukan yang rentan dan TIDAK
menemukan apa pun di halaman aman.

Jalankan:
    python -m pytest tests/test_accuracy.py -q
"""

import html
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from modules.core.auto import AutoExploitEngine

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
SQL_ERROR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"


class DummyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, body, status=200, headers=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    # ── GET ───────────────────────────────────────────────────────────────
    def do_GET(self):
        parsed = urlparse(self.path)
        q = parse_qs(parsed.query, keep_blank_values=True)
        path = parsed.path

        def g(name, default=""):
            return q.get(name, [default])[0]

        if path == "/":
            body = (
                "<html><body><h1>Home</h1>"
                '<a href="/greet?name=World">Greet</a>'
                '<a href="/esc?q=hi">Escaped</a>'
                '<a href="/dir?sort=asc">Dir</a>'
                '<a href="/item?id=1">Item</a>'
                '<a href="/fetch?url=http://example.com">Fetch</a>'
                '<a href="/read?file=about.txt">Read</a>'
                '<a href="/ping?host=localhost">Ping</a>'
                '<a href="/page?next=/home">Next</a>'
                '<form method="post" action="/contact">'
                '<input name="name"><textarea name="message"></textarea>'
                '</form>'
                '</body></html>'
            )
            return self._send(body)

        if path == "/greet":
            # Rentan XSS: raw reflection
            return self._send(f"<html><body>Hello {g('name')}</body></html>")

        if path == "/esc":
            # Aman: output di-escape
            return self._send(f"<html><body>Search: {html.escape(g('q'))}</body></html>")

        if path == "/dir":
            # Aman: parameter tidak dipakai di query, output di-escape
            return self._send(f"<html><body>Sorted by {html.escape(g('sort'))}</body></html>")

        if path == "/item":
            v = g("id")
            low = v.lower()
            if any(c in v for c in ("'", '"', "`")) or " or " in low or "select " in low or "sleep" in low or "waitfor" in low:
                return self._send(SQL_ERROR)
            if v.isdigit():
                return self._send(f"<html><body>Item #{v}</body></html>")
            return self._send("<html><body>Item #0</body></html>")

        if path == "/fetch":
            u = g("url")
            if u.startswith("file://"):
                return self._send("[extensions]\nfor 16-bit app support")
            internal = ("127.0.0.1", "localhost", "169.254.169.254",
                        "metadata.google.internal", "[::1]", "0.0.0.0",
                        "100.100.100.200", "2130706433", "0177.0.0.1")
            if any(x in u for x in internal):
                return self._send(PASSWD)
            if ".invalid" in u:
                return self._send("FETCH_ERROR")
            return self._send("remote content")

        if path == "/read":
            f = g("file")
            if ".." in f:
                return self._send(PASSWD)
            return self._send(f"<html><body>File: {html.escape(f)}</body></html>")

        if path == "/ping":
            h = g("host")
            if any(c in h for c in (";", "|", "&", "$(", "`")) and "id" in h:
                return self._send("PING OK\nuid=0(root) gid=0(root) groups=0(root)\n")
            return self._send(f"<html><body>PING OK: {html.escape(h)}</body></html>")

        if path == "/page":
            nxt = g("next")
            low = nxt.lower()
            if "evil.com" in low or low.startswith("javascript:") or low.startswith("data:"):
                return self._send("", status=302, headers={"Location": nxt})
            return self._send(f"<html><body>Next page: {html.escape(nxt)}</body></html>")

        return self._send("<html><body>Not found</body></html>", status=404)

    # ── POST ──────────────────────────────────────────────────────────────
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        form = parse_qs(raw, keep_blank_values=True)

        def g(name, default=""):
            return form.get(name, [default])[0]

        name, message = g("name"), g("message")
        extra = SQL_ERROR if ("'" in name or "'" in message) else ""
        # message direfleksikan mentah (rentan XSS), name di-escape
        body = f"<html><body><p>Thanks {html.escape(name)}</p><p>{message}</p><p>{extra}</p></body></html>"
        return self._send(body)


class TestAutoAccuracy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), DummyHandler)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _engine(self, modules=None, timeout=5):
        return AutoExploitEngine(
            self.base,
            timeout=timeout,
            threads=8,
            max_pages=5,
            modules=modules or ["sqli", "xss", "ssrf", "lfi", "cmdi", "ssti", "redirect", "idor"],
            use_time_based=False,
        )

    def test_safe_pages_have_zero_findings(self):
        engine = self._engine(modules=["sqli", "xss", "ssrf", "lfi", "cmdi", "ssti", "redirect", "rfi"])
        findings = []
        for path in ("/esc?q=hi", "/dir?sort=asc"):
            res = engine._run_modules(self.base + path, ["q"] if "esc" in path else ["sort"])
            findings.extend(res[0])
        self.assertEqual(findings, [], f"False positive di halaman aman: {[(f.title, f.url) for f in findings]}")

    def test_sqli_detected(self):
        res = self._engine(modules=["sqli"])._run_modules(self.base + "/item?id=1", ["id"])
        self.assertTrue(res[0], "SQLi pada /item?id=1 tidak terdeteksi")

    def test_xss_detected(self):
        res = self._engine(modules=["xss"])._run_modules(self.base + "/greet?name=World", ["name"])
        self.assertTrue(res[0], "XSS pada /greet?name= tidak terdeteksi")

    def test_ssrf_detected(self):
        res = self._engine(modules=["ssrf"])._run_modules(self.base + "/fetch?url=http://example.com", ["url"])
        self.assertTrue(res[0], "SSRF pada /fetch?url= tidak terdeteksi")

    def test_lfi_detected(self):
        res = self._engine(modules=["lfi"])._run_modules(self.base + "/read?file=about.txt", ["file"])
        self.assertTrue(res[0], "LFI pada /read?file= tidak terdeteksi")

    def test_cmdi_detected(self):
        res = self._engine(modules=["cmdi"])._run_modules(self.base + "/ping?host=localhost", ["host"])
        self.assertTrue(res[0], "Command injection pada /ping?host= tidak terdeteksi")

    def test_open_redirect_detected(self):
        res = self._engine(modules=["redirect"])._run_modules(self.base + "/page?next=/home", ["next"])
        self.assertTrue(res[0], "Open redirect pada /page?next= tidak terdeteksi")

    def test_auto_engine_end_to_end(self):
        # Semua modul, timeout kecil, tanpa time-based agar cepat.
        engine = AutoExploitEngine(
            self.base, timeout=5, threads=8, max_pages=5,
            modules=["sqli", "xss", "ssrf", "lfi", "cmdi", "ssti", "redirect", "idor"],
            use_time_based=False,
        )
        result = engine.run(include_forms=True)
        findings = result["findings"]
        titles = " | ".join(f.title for f in findings)
        urls = [f.url for f in findings]

        self.assertTrue(any("/item" in u for u in urls), f"SQLi tidak terdeteksi. Findings: {titles}")
        self.assertTrue(any("/greet" in u for u in urls), f"XSS tidak terdeteksi. Findings: {titles}")
        self.assertTrue(any("/fetch" in u for u in urls), f"SSRF tidak terdeteksi. Findings: {titles}")
        self.assertTrue(any("/read" in u for u in urls), f"LFI tidak terdeteksi. Findings: {titles}")
        self.assertTrue(any("/ping" in u for u in urls), f"CMDI tidak terdeteksi. Findings: {titles}")
        self.assertTrue(any("/page" in u for u in urls), f"Redirect tidak terdeteksi. Findings: {titles}")
        self.assertTrue(any(f.module == "auto_forms" for f in findings), f"Form POST tidak terdeteksi. Findings: {titles}")

        # Halaman aman tidak boleh menghasilkan temuan
        fp = [f for f in findings if "/esc" in f.url or "/dir" in f.url]
        self.assertEqual(fp, [], f"False positive di halaman aman: {[(f.title, f.url) for f in fp]}")


if __name__ == "__main__":
    unittest.main()
