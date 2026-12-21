"""
Test auto-chain exploitation (Tahap B) pada server dummy lokal.
"""

import threading
import unittest
from http.server import ThreadingHTTPServer

from modules.core.chain import extract_param, clean_url, run_chain_exploits
from modules.utils.report import ScanResult
from tests.test_accuracy import DummyHandler


class TestChainHelpers(unittest.TestCase):
    def test_extract_param_from_title(self):
        f = ScanResult(title="Local File Inclusion on 'file'", severity="HIGH", url="http://x/read?file=a", description="d")
        self.assertEqual(extract_param(f, f.url), "file")

    def test_extract_param_falls_back_to_query(self):
        f = ScanResult(title="SSRF — something", severity="HIGH", url="http://x/fetch?url=a&b=2", description="d")
        self.assertEqual(extract_param(f, f.url), "url")

    def test_clean_url_resets_param(self):
        out = clean_url("http://x/item?id=1'%20OR%201=1&x=2", "id", "1")
        self.assertEqual(out, "http://x/item?id=1&x=2")


class TestChainDummy(unittest.TestCase):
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

    def test_chain_lfi_reads_files(self):
        f = ScanResult(
            title="Local File Inclusion on 'file'", severity="HIGH", description="d",
            url=self.base + "/read?file=about.txt", module="vuln_lfi",
        )
        findings, chains = run_chain_exploits([f], timeout=5)
        self.assertTrue(chains, "Auto-chain LFI tidak menghasilkan bukti")
        self.assertEqual(chains[0]["type"], "lfi")
        self.assertTrue(any(cf.module == "chain_lfi" for cf in findings))

    def test_chain_cmdi_executes_command(self):
        f = ScanResult(
            title="Command Injection on 'host'", severity="CRITICAL", description="d",
            url=self.base + "/ping?host=localhost", module="vuln_cmdi",
        )
        findings, chains = run_chain_exploits([f], timeout=5)
        self.assertTrue(chains, "Auto-chain CMDI tidak menghasilkan bukti")
        self.assertEqual(chains[0]["type"], "cmdi")
        self.assertTrue(any(cf.module == "chain_cmdi" for cf in findings))

    def test_chain_skips_non_http(self):
        f = ScanResult(title="Local File Inclusion on 'file'", severity="HIGH", description="d",
                       url="/relative?file=x", module="vuln_lfi")
        findings, chains = run_chain_exploits([f], timeout=3)
        self.assertEqual(findings, [])
        self.assertEqual(chains, [])


if __name__ == "__main__":
    unittest.main()
