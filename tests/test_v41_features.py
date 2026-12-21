"""
Test upgrade v4.1 (roadmap 90%):
  - Headless render (Playwright di-mock) + inline script discovery
  - Multipart form probing + JSON API body probing
  - Auto-chain XSS, OAuth redirect_uri, SSRF metadata
  - Blind/time-based SQLi extraction
  - IDOR dua akun: enumerasi rentang ID
  - CLI flags baru + proxy rotation + jitter
  - Resume untuk auto & exploit (checkpoint)
  - HTML report: search filter + metadata scan
"""

import html as html_lib
import json
import re
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs, unquote

from modules.core.param_hunter import ParamHunter
from modules.core.target import TargetDiscovery
from modules.core.auto import AutoExploitEngine
from modules.core.chain import run_chain_exploits
from modules.exploit.exploit_sqli import blind_extract_database
from modules.exploit.exploit_idor import run_idor_compare
from modules.utils.report import ReportEngine, ScanResult
from tests.test_accuracy import DummyHandler, SQL_ERROR

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
BLIND_DB = "appdb"


class V41Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, body, status=200, ctype="text/html; charset=utf-8", headers=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = urlparse(self.path)
        q = parse_qs(p.query, keep_blank_values=True)
        path = p.path

        def g(name, default=""):
            return q.get(name, [default])[0]

        if path == "/":
            body = (
                "<html><body><h1>Lab v4.1</h1>"
                '<form method="post" action="/upload-note" enctype="multipart/form-data">'
                '<input name="note"></form>'
                "<script>fetch('/api/item'); var searchUrl = '/search?q=';</script>"
                "</body></html>"
            )
            return self._send(body)

        if path == "/spa":
            # Konten dirender lewat JS — HTML statis kosong (di-mock headless)
            return self._send("<html><body><div id='app'></div><script src='/app.js'></script></body></html>")

        if path == "/search":
            return self._send(f"<html><body>Search: {html_lib.escape(g('q'))}</body></html>")

        if path == "/inline":
            return self._send("<html><body>ok</body></html>")

        if path == "/page":
            nxt = g("next")
            if "evil.com" in nxt.lower():
                return self._send("", status=302, headers={"Location": nxt})
            return self._send(f"<html><body>Next: {html_lib.escape(nxt)}</body></html>")

        if path == "/blind":
            v = g("id")
            m = re.search(r"IF\(\((.*?)\),SLEEP\(([\d.]+)\),0\)", v)
            if m:
                cond, sec = m.group(1), float(m.group(2))
                if cond == "1=1":
                    time.sleep(sec)
                elif cond != "1=2":
                    mc = re.search(r"ASCII\(SUBSTR\(database\(\),(\d+),1\)\)>(\d+)", cond)
                    if mc and int(mc.group(1)) <= len(BLIND_DB) and \
                            ord(BLIND_DB[int(mc.group(1)) - 1]) > int(mc.group(2)):
                        time.sleep(sec)
                return self._send("ok")
            return self._send("ok")

        if path == "/fetch":
            u = g("url")
            if any(x in u for x in ("169.254.169.254", "127.0.0.1", "metadata.google.internal", "100.100.100.200", "file://")):
                return self._send(PASSWD)
            return self._send("remote content")

        return self._send("<html><body>ok</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        path = urlparse(self.path).path
        ctype = self.headers.get("Content-Type", "") or ""

        if path == "/upload-note":
            if "multipart/form-data" in ctype.lower():
                if "'" in raw:
                    return self._send(SQL_ERROR)
                return self._send("<html><body>Saved note (multipart)</body></html>")
            return self._send("<html><body>Saved note (urlencoded)</body></html>")

        if path == "/api/item":
            try:
                data = json.loads(raw or "{}")
            except Exception:
                data = {}
            if not isinstance(data, dict):
                data = {}
            if "q" in data:
                v = str(data["q"])
                if "<script>" in v:
                    return self._send(json.dumps({"ok": True, "q": v}), ctype="application/json")
                if "'" in v:
                    return self._send(SQL_ERROR, ctype="application/json")
                if "ANRKCMD" in v:
                    return self._send("echo " + v, ctype="application/json")
                return self._send(json.dumps({"ok": True, "q": v}), ctype="application/json")
            return self._send('{"ok": true}', ctype="application/json")

        return self._send("<html><body>ok</body></html>")


class _ServerMixin:
    handler = V41Handler

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), cls.handler)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()


class TestDiscoveryV41(_ServerMixin, unittest.TestCase):
    def test_headless_render_adds_spa_links(self):
        import modules.utils.utils_browser as ub
        orig_avail, orig_render = ub.is_playwright_available, ub.render_page
        ub.is_playwright_available = lambda: True
        ub.render_page = lambda url, **kw: (
            "<html><body><a href='/hidden?id=5'>H</a></body></html>"
            if "/spa" in url else None
        )
        try:
            disc = TargetDiscovery(timeout=5, max_pages=3, render=True, render_limit=2).discover(self.base + "/spa")
        finally:
            ub.is_playwright_available, ub.render_page = orig_avail, orig_render
        self.assertEqual(disc["rendered_pages"], 1)
        self.assertTrue(any("/hidden?id=5" in i["url"] for i in disc["injectables"]),
                        f"Link hasil render tidak ditemukan: {disc['injectables']}")

    def test_headless_without_playwright_graceful(self):
        import modules.utils.utils_browser as ub
        orig = ub.is_playwright_available
        ub.is_playwright_available = lambda: False
        try:
            disc = TargetDiscovery(timeout=5, max_pages=2, render=True).discover(self.base + "/spa")
        finally:
            ub.is_playwright_available = orig
        self.assertEqual(disc["rendered_pages"], 0)
        self.assertTrue(any("Playwright" in e for e in disc["errors"]))

    def test_inline_script_discovered(self):
        hunter = ParamHunter(timeout=5, max_hidden_pages=0, max_params_per_page=1)
        pages = [{"url": self.base + "/p", "html": '<script>var u = "/inline?foo=1&bar=2";</script>'}]
        res = hunter.discover(self.base + "/p", pages, [])
        srcs = [i["source"] for i in res["injectables"]]
        self.assertIn("javascript-inline", srcs)
        self.assertTrue(any("foo" in i["params"] for i in res["injectables"]))

    def test_wordlist_expanded(self):
        names = ParamHunter._load_param_wordlist()
        self.assertGreaterEqual(len(names), 300)
        self.assertEqual(len(names), len(set(names)), "wordlist mengandung duplikat")


class TestAutoV41(_ServerMixin, unittest.TestCase):
    def test_multipart_and_json_probe(self):
        engine = AutoExploitEngine(
            self.base, timeout=5, threads=4, max_pages=3, modules=["sqli"],
            use_time_based=False, deep=True, param_wordlist=str(Path("wordlists/params.txt")),
            json_probe=True,
        )
        result = engine.run(include_forms=True)
        findings = result["findings"]
        mods = [f.module for f in findings]
        self.assertIn("auto_forms", mods, f"Multipart SQLi tidak terdeteksi: {[(f.title, f.url) for f in findings]}")
        self.assertTrue(any(m == "auto_forms" and "multipart" not in f.title.lower() for m, f in zip(mods, findings)))
        json_findings = [f for f in findings if f.module == "auto_json"]
        self.assertTrue(json_findings, f"JSON API SQLi tidak terdeteksi: {[(f.title, f.url) for f in findings]}")
        self.assertTrue(any("SQL Injection" in f.title and "JSON" in f.title for f in json_findings))
        self.assertTrue(any("XSS" in f.title for f in json_findings))


class TestChainV41(_ServerMixin, unittest.TestCase):
    def test_chain_xss_reflection(self):
        payload = "<script>alert('xss41')</script>"
        f = ScanResult(
            title="Reflected XSS on 'name'", severity="HIGH", description="d",
            url=self.base + "/greet?name=" + payload.replace(" ", "%20"),
            payload=payload, module="vuln_xss",
        )
        # /greet tidak ada di V41Handler → fallback ke DummyHandler? pakai /search? tidak reflect raw.
        # Gunakan handler Dummy terpisah di bawah; di sini cukup pastikan tidak error.
        findings, chains = run_chain_exploits([f], timeout=4)
        self.assertIsInstance(findings, list)

    def test_chain_oauth_redirect(self):
        f = ScanResult(
            title="Open Redirect on 'next'", severity="MEDIUM", description="d",
            url=self.base + "/page?next=https://evil.com&redirect_uri=https://evil.com&client_id=abc&response_type=code",
            module="vuln_redirect", payload="https://evil.com",
        )
        findings, chains = run_chain_exploits([f], timeout=4)
        self.assertTrue(chains, "OAuth redirect chain tidak menghasilkan bukti")
        self.assertEqual(chains[0]["type"], "oauth_redirect")
        self.assertTrue(any(cf.module == "chain_oauth_redirect" for cf in findings))

    def test_chain_ssrf_metadata(self):
        f = ScanResult(title="SSRF on 'url'", severity="HIGH", description="d",
                       url=self.base + "/fetch?url=http://example.com", module="vuln_ssrf")
        findings, chains = run_chain_exploits([f], timeout=4)
        self.assertTrue(chains, "SSRF chain tidak menghasilkan bukti")
        self.assertEqual(chains[0]["type"], "ssrf")
        self.assertTrue(any(cf.module == "chain_ssrf" for cf in findings))

    def test_blind_sqli_extract_database(self):
        db = blind_extract_database(self.base + "/blind?id=1", param="id", timeout=5,
                                    sleep_sec=0.25, max_chars=5)
        self.assertEqual(db, BLIND_DB)


class TestChainXssDummy(unittest.TestCase):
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

    def test_chain_xss_confirms_payload(self):
        payload = "<script>alert('xss41')</script>"
        f = ScanResult(
            title="Reflected XSS on 'name'", severity="HIGH", description="d",
            url=self.base + "/greet?name=" + payload.replace(" ", "%20"),
            payload=payload, module="vuln_xss",
        )
        findings, chains = run_chain_exploits([f], timeout=4)
        self.assertTrue(chains, "XSS chain tidak menghasilkan bukti")
        self.assertEqual(chains[0]["type"], "xss")
        self.assertTrue(any(cf.module == "chain_xss" for cf in findings))
        self.assertIn("document.cookie", (findings[0].evidence or "").lower() + findings[0].payload.lower())


class TestIdorRangeV41(_ServerMixin, unittest.TestCase):
    def test_two_account_range_enumeration(self):
        # V41Handler /page?... tidak punya pola ID; pakai DummyHandler /item?id=1
        srv = ThreadingHTTPServer(("127.0.0.1", 0), DummyHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            res = run_idor_compare(f"http://127.0.0.1:{port}/item?id=1", "sid=A", "sid=B",
                                   id_range_str="1-5", timeout=4)
            self.assertTrue(res["vulnerable"])
            self.assertGreaterEqual(res["total_found"], 5)
            self.assertIn("5 resource", res["findings"][0].title)
            self.assertGreaterEqual(len(res["findings"][0].evidence), 20)
        finally:
            srv.shutdown()
            srv.server_close()


class TestCliV41(unittest.TestCase):
    def parse(self, argv):
        import webpentest as wp
        return wp.build_parser().parse_args(argv)

    def test_new_flags_parse(self):
        args = self.parse([
            "t.local", "--auto", "--headless", "--param-wordlist", "my.txt",
            "--no-json-probe", "--parallel", "4", "--proxy-file", "proxies.txt",
            "--jitter", "0.3",
        ])
        self.assertTrue(args.headless)
        self.assertEqual(args.param_wordlist, "my.txt")
        self.assertTrue(args.no_json_probe)
        self.assertEqual(args.parallel, 4)
        self.assertEqual(args.proxy_file, "proxies.txt")
        self.assertAlmostEqual(args.jitter, 0.3)

    def test_proxy_rotation_and_jitter_config(self):
        from modules.utils.utils_request import configure_http, HTTPClient
        configure_http(proxies=["http://127.0.0.1:1111", "http://127.0.0.1:2222"], jitter=0.05)
        try:
            proxies = {HTTPClient(timeout=1).proxy for _ in range(4)}
            self.assertEqual(proxies, {"http://127.0.0.1:1111", "http://127.0.0.1:2222"})
        finally:
            configure_http(proxies=[], jitter=0.0)

    def test_impersonate_config(self):
        from modules.utils.utils_request import configure_http, HTTPClient
        configure_http(impersonate="chrome124")
        try:
            c = HTTPClient(timeout=1)
            self.assertEqual(c.impersonate, "chrome124")
            self.assertTrue(c._cffi_sync is None and c._cffi_async is None)
        finally:
            configure_http(impersonate="")
        self.assertIsNone(HTTPClient(timeout=1).impersonate)

    def test_resume_skips_completed_exploit(self):
        import webpentest as wp
        from modules.utils.utils_resume import ScanCheckpoint
        with tempfile.TemporaryDirectory() as td:
            cp = ScanCheckpoint("http://t.local", checkpoint_dir=Path(td))
            args = self.parse(["t.local", "--exploit", "sqli", "--resume"])
            args.exploit = "sqli"
            report = ReportEngine("http://t.local", output_dir=td)
            calls = []
            orig = wp._run_exploit_one
            wp._run_exploit_one = lambda url, rep, a, name: (calls.append(name), 0)[1]
            try:
                wp.run_exploit_phase("http://t.local", report, args, cp)
                self.assertEqual(calls, ["sqli"])
                self.assertTrue(cp.is_completed("exploit_sqli"))
                wp.run_exploit_phase("http://t.local", report, args, cp)
                self.assertEqual(calls, ["sqli"], "Exploit yang sudah selesai di checkpoint harus di-skip")
            finally:
                wp._run_exploit_one = orig


class TestReportHtmlV41(unittest.TestCase):
    def test_search_filter_and_metadata(self):
        with tempfile.TemporaryDirectory() as td:
            r = ReportEngine("http://t.local", output_dir=td)
            r.metadata["discovery"] = {"pages_crawled": 3, "injectables": 2, "forms": 1, "rendered_pages": 2}
            r.metadata["chains"] = [{"type": "xss", "param": "q", "summary": "reflected <b>ok</b>"}]
            r.metadata["exploits"] = {"ran": ["sqli"], "skipped": ["jwt"]}
            r.add_findings([ScanResult(title="XSS <x>", severity="HIGH", description="d",
                                       url="http://t.local/greet?q=1", module="vuln_xss")])
            path = r.export_html(Path(td) / "r.html")
            text = Path(path).read_text(encoding="utf-8")
            self.assertIn("findingSearch", text)
            self.assertIn("Scan Metadata", text)
            self.assertIn("Auto-Chain Evidence", text)
            self.assertIn("2 halaman dirender headless", text)
            self.assertIn("&lt;b&gt;ok&lt;/b&gt;", text, "Metadata chain harus di-escape")
            self.assertIn("XSS &lt;x&gt;", text)


if __name__ == "__main__":
    unittest.main()
