"""
Test fitur v4.0 (Tahap B & C):
  - Param Hunter (JS / komentar HTML)
  - DOM XSS statis
  - Auth helper (cookie-file, header, bearer, CSRF)
  - OOB asli via webhook lokal (end-to-end simulasi)
  - IDOR dua akun
  - Report SARIF / JSONL / curl
  - Response cache
  - Diff laporan
"""

import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs, unquote
from urllib.request import urlopen

from modules.core.param_hunter import ParamHunter
from modules.vuln.vuln_xss import analyze_dom_xss
from modules.utils.utils_auth import load_cookie_file, parse_header_args, extract_csrf_tokens
from modules.utils.utils_oob import WebhookOOB, run_oob_scan
from modules.utils.report import ReportEngine, ScanResult
from modules.exploit.exploit_idor import run_idor_compare
from tests.test_accuracy import DummyHandler


class TestParamHunterStatic(unittest.TestCase):
    def test_urls_from_js(self):
        js = '''
            fetch("/api/user?id=" + uid);
            var u = "/search?q=";
            const other = "item?page=1&sort=asc";
            const p = "/api/orders";
        '''
        urls = ParamHunter.urls_from_js(js, "http://target.local/app.js")
        joined = "\n".join(urls)
        self.assertIn("/api/user?id=", joined)
        self.assertIn("/search?q=", joined)
        self.assertIn("item?page=1&sort=asc", joined)
        self.assertIn("/api/orders", joined)

    def test_urls_from_comments(self):
        html_text = '<!-- TODO: debug <a href="/admin?debug=1">here</a> /api/hidden?key=x -->'
        urls = ParamHunter.urls_from_comments(html_text, "http://target.local/page")
        joined = "\n".join(urls)
        self.assertIn("/admin?debug=1", joined)
        self.assertIn("/api/hidden?key=x", joined)


class TestDomXssStatic(unittest.TestCase):
    def test_innerhtml_from_hash_detected(self):
        html_text = "<html><body><div id='x'></div><script>document.getElementById('x').innerHTML = location.hash;</script></body></html>"
        f = analyze_dom_xss("http://target.local/#a", html_text)
        self.assertIsNotNone(f)
        self.assertEqual(f.module, "vuln_dom_xss")
        self.assertIn("innerhtml", f.evidence.lower() + f.description.lower())

    def test_safe_page_returns_none(self):
        html_text = "<html><body><h1>Hello</h1><script>console.log('ok');</script></body></html>"
        self.assertIsNone(analyze_dom_xss("http://target.local/", html_text))

    def test_no_script_returns_none(self):
        self.assertIsNone(analyze_dom_xss("http://target.local/", "<html><body>hi</body></html>"))


class TestAuthHelpers(unittest.TestCase):
    def test_cookie_file_netscape(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "cookies.txt"
            p.write_text(
                "# Netscape HTTP Cookie File\n"
                ".target.local\tTRUE\t/\tFALSE\t0\tsession\tabc123\n"
                ".target.local\tTRUE\t/\tFALSE\t0\trole\tadmin\n",
                encoding="utf-8",
            )
            self.assertEqual(load_cookie_file(str(p)), "session=abc123; role=admin")

    def test_cookie_file_header_format(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "c.txt"
            p.write_text("Cookie: a=1; b=2\n", encoding="utf-8")
            self.assertEqual(load_cookie_file(str(p)), "a=1; b=2")

    def test_cookie_file_json(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "c.json"
            p.write_text(json.dumps({"sid": "xyz", "lang": "id"}), encoding="utf-8")
            self.assertEqual(load_cookie_file(str(p)), "sid=xyz; lang=id")

    def test_cookie_file_missing_raises(self):
        with self.assertRaises(FileNotFoundError):
            load_cookie_file("tidak_ada_file_ini.txt")

    def test_parse_header_args_and_bearer(self):
        h = parse_header_args(["X-Api-Key: rahasia", "X-Trace: 1"], bearer="tok123")
        self.assertEqual(h["X-Api-Key"], "rahasia")
        self.assertEqual(h["X-Trace"], "1")
        self.assertEqual(h["Authorization"], "Bearer tok123")

    def test_extract_csrf_tokens(self):
        html_text = (
            '<form method="post"><input type="hidden" name="csrf_token" value="abc">'
            '<input type="hidden" name="_token" value="def">'
            '<input name="username" value="x"></form>'
        )
        tokens = extract_csrf_tokens(html_text)
        self.assertEqual(tokens.get("csrf_token"), "abc")
        self.assertEqual(tokens.get("_token"), "def")
        self.assertNotIn("username", tokens)


# ── OOB end-to-end lokal ─────────────────────────────────────────────────────

class _OobHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    received = []

    def log_message(self, *args):
        pass

    def _send(self, body, status=200, ctype="text/plain"):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = urlparse(self.path)
        if p.path.startswith("/oob/"):
            _OobHandler.received.append(p.path.split("/oob/", 1)[1])
            return self._send("ok")
        if p.path == "/oob":
            return self._send("\n".join(_OobHandler.received))
        # target: kalau ada parameter berisi URL → panggil balik (simulasi SSRF)
        q = parse_qs(p.query)
        for vals in q.values():
            for v in vals:
                v = unquote(v)
                if v.startswith("http://127.0.0.1"):
                    try:
                        urlopen(v, timeout=2).read()
                    except Exception:
                        pass
        return self._send("ok")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        if n:
            self.rfile.read(n)
        return self._send("ok")


class TestOob(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _OobHandler)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _OobHandler.received = []

    def test_webhook_provider_poll(self):
        _OobHandler.received.append("tok-abc")
        provider = WebhookOOB(self.base + "/oob", timeout=3)
        self.assertEqual(provider.callback_url("xyz"), self.base + "/oob/xyz")
        items = provider.poll()
        self.assertTrue(any("tok-abc" in it.get("raw", "") for it in items))

    def test_oob_scan_end_to_end(self):
        provider = WebhookOOB(self.base + "/oob", timeout=3)
        target = self.base + "/target?q=1"
        findings = run_oob_scan(target, provider, timeout=3, wait=3.0)
        self.assertTrue(findings, "OOB tidak terkonfirmasi lewat callback lokal")
        self.assertTrue(any(f.module == "oob" for f in findings))
        self.assertTrue(any("SSRF" in f.title for f in findings))


# ── IDOR dua akun / Report / Cache / Diff ────────────────────────────────────

class TestIdorCompareDummy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), DummyHandler)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_same_resource_two_accounts_flagged(self):
        res = run_idor_compare(self.base + "/item?id=1", "sid=userA", "sid=userB", timeout=5)
        self.assertTrue(res["vulnerable"])
        self.assertTrue(res["findings"])
        self.assertEqual(res["findings"][0].module, "exploit_idor")

    def test_error_page_not_flagged(self):
        res = run_idor_compare(self.base + "/tidak-ada?id=1", "sid=a", "sid=b", timeout=5)
        # 404 untuk keduanya → konten sama tapi status bukan 200
        self.assertFalse(res["vulnerable"])


class TestReportV4(unittest.TestCase):
    def _report(self, td):
        r = ReportEngine("http://target.local/item?id=1", output_dir=td)
        r.add_findings([
            ScanResult(title="Reflected XSS on 'q'", severity="HIGH", description="d", url="http://target.local/greet?q=<script>",
                       evidence="reflected", payload="<script>alert(1)</script>", module="vuln_xss", owasp="A03"),
            ScanResult(title="Missing HSTS", severity="MEDIUM", description="d", url="http://target.local", module="vuln_headers"),
        ])
        r.finalize()
        return r

    def test_curl_reproduce_present(self):
        r = ReportEngine("http://target.local")
        f = ScanResult(title="XSS", severity="HIGH", description="d", url="http://target.local/greet?q=<script>")
        self.assertIn("curl", f.to_dict())
        self.assertIn("curl", f.curl.lower())
        self.assertIn("http://target.local/greet", f.curl)

    def test_sarif_and_jsonl_export(self):
        with tempfile.TemporaryDirectory() as td:
            r = self._report(td)
            sarif_path = r.export("sarif")
            data = json.loads(Path(sarif_path).read_text(encoding="utf-8"))
            self.assertEqual(data["version"], "2.1.0")
            results = data["runs"][0]["results"]
            self.assertEqual(len(results), 2)
            self.assertIn("Reproduce: curl", results[0]["message"]["text"])

            jsonl_path = r.export("jsonl")
            lines = [l for l in Path(jsonl_path).read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(len(lines), 2)
            obj = json.loads(lines[0])
            self.assertIn("title", obj)
            self.assertIn("target", obj)

    def test_diff_helper(self):
        import webpentest as wp
        with tempfile.TemporaryDirectory() as td:
            old = {"findings": [
                {"module": "vuln_xss", "title": "Lama", "url": "http://t/a", "payload": "x", "severity": "HIGH"},
                {"module": "vuln_sqli", "title": "Tetap", "url": "http://t/b", "payload": "y", "severity": "HIGH"},
            ]}
            old_path = Path(td) / "old.json"
            old_path.write_text(json.dumps(old), encoding="utf-8")

            r = ReportEngine("http://t", output_dir=td)
            r.add_findings([
                ScanResult(title="Tetap", severity="HIGH", description="d", url="http://t/b", payload="y", module="vuln_sqli"),
                ScanResult(title="Baru", severity="MEDIUM", description="d", url="http://t/c", payload="z", module="vuln_headers"),
            ])
            r.finalize()
            diff = wp._analyze_diff(r, str(old_path))
            self.assertEqual([f.title for f in diff["new"]], ["Baru"])
            self.assertEqual([d["title"] for d in diff["resolved"]], ["Lama"])
            self.assertEqual([f.title for f in diff["persisted"]], ["Tetap"])


class TestResponseCache(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), DummyHandler)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_get_cached(self):
        from modules.utils.utils_request import HTTPClient, configure_http, clear_cache, get_cache_stats
        configure_http(cache=True)
        clear_cache()
        try:
            with HTTPClient(timeout=5) as c:
                r1 = c.get(self.base + "/esc?q=hi")
                r2 = c.get(self.base + "/esc?q=hi")
            self.assertIsNotNone(r1)
            self.assertIsNotNone(r2)
            self.assertEqual(r1.text, r2.text)
            stats = get_cache_stats()
            self.assertGreaterEqual(stats["hits"], 1)
            self.assertGreaterEqual(stats["entries"], 1)
        finally:
            configure_http(cache=False)
            clear_cache()


if __name__ == "__main__":
    unittest.main()
