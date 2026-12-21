"""
Test multi-target CLI: targets.txt dipindai berurutan, laporan per-target +
ringkasan agregat, dan exit code CI (0 = aman, 1 = ada temuan).
"""

import json
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from tests.test_accuracy import DummyHandler

ROOT = Path(__file__).resolve().parents[1]


class TestMultiTarget(unittest.TestCase):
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

    def test_multi_target_file_and_exit_code(self):
        with tempfile.TemporaryDirectory() as td:
            targets_file = Path(td) / "targets.txt"
            targets_file.write_text(
                "# daftar target\n"
                f"{self.base}/esc?q=hi\n"
                f"{self.base}/greet?name=World\n",
                encoding="utf-8",
            )
            out_dir = Path(td) / "reports"
            cmd = [
                sys.executable, str(ROOT / "webpentest.py"), str(targets_file),
                "--auto", "--auto-modules", "xss", "--crawl-pages", "1",
                "--no-chain", "--no-forms", "--no-param-hunter", "--no-banner",
                "--no-color", "--quiet", "--timeout", "4",
                "--output-dir", str(out_dir),
            ]
            proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=180)
            self.assertEqual(proc.returncode, 1, f"stdout={proc.stdout[-1500:]} stderr={proc.stderr[-1500:]}")

            summaries = list(out_dir.glob("anarkis_summary_*.json"))
            self.assertTrue(summaries, f"Ringkasan multi-target tidak dibuat di {out_dir}")
            data = json.loads(summaries[0].read_text(encoding="utf-8"))
            targets = data["targets"]
            self.assertEqual(len(targets), 2)
            # target pertama aman → 0 temuan, target kedua rentan → >= 1
            safe, vuln = targets
            self.assertEqual(safe["findings"], 0, f"Target aman menghasilkan temuan: {safe}")
            self.assertGreaterEqual(vuln["findings"], 1, f"Target rentan tidak menghasilkan temuan: {vuln}")

            # laporan per-target juga dibuat
            htmls = list(out_dir.glob("anarkishunter_*.html"))
            jsons = list(out_dir.glob("anarkishunter_*.json"))
            self.assertEqual(len(htmls), 2)
            self.assertEqual(len(jsons), 2)

    def test_single_safe_target_exit_zero(self):
        cmd = [
            sys.executable, str(ROOT / "webpentest.py"), f"{self.base}/esc?q=hi",
            "--auto", "--auto-modules", "xss", "--crawl-pages", "1",
            "--no-chain", "--no-forms", "--no-param-hunter", "--no-banner",
            "--no-color", "--quiet", "--timeout", "4", "--no-report",
        ]
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout[-1000:]} stderr={proc.stderr[-1000:]}")


if __name__ == "__main__":
    unittest.main()
