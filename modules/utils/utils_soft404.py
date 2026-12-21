"""
AnarkisHunter — utils_soft404.py
==================================
Deteksi "soft 404": server membalas 200 (atau status lain) untuk SEMUA path
yang tidak ada (umum pada SPA, reverse proxy, atau custom error page).

Tanpa kalibrasi ini, setiap kata di wordlist akan dianggap "ditemukan".

Cara kerja:
1. Request beberapa path acak yang dijamin tidak ada (dengan variasi ekstensi).
2. Simpan signature: status + ukuran + isi body.
3. Saat scanning, path yang response-nya mirip signature sampel dianggap
   soft-404 dan dibuang.
"""

import difflib
import uuid
from typing import Dict, List, Optional, Tuple

from modules.utils.utils_request import HTTPClient


class Soft404Detector:
    """Kalibrasi baseline path yang tidak ada."""

    def __init__(self, client: HTTPClient, base_url: str, samples: Optional[List[str]] = None):
        self.client = client
        self.base_url = base_url.rstrip("/")
        self.samples: List[Dict] = []
        self.active = False

        paths = samples or [
            f"ah-notfound-{uuid.uuid4().hex[:10]}",
            f"ah-notfound-{uuid.uuid4().hex[:10]}.php",
            f"ah-notfound-{uuid.uuid4().hex[:10]}.txt",
            f"ah-notfound-{uuid.uuid4().hex[:10]}.zip",
        ]
        for p in paths:
            resp = None
            try:
                resp = client.get(f"{self.base_url}/{p}")
            except Exception:
                resp = None
            if resp is None:
                continue
            body = resp.text[:6000] if resp.text else ""
            self.samples.append({
                "status": resp.status_code,
                "size": len(resp.content),
                "body": body,
                "text": resp.headers.get("Content-Type", ""),
            })
        self.active = bool(self.samples)

    def _same(self, sample: Dict, status: Optional[int], size: int, body: Optional[str]) -> bool:
        if status != sample["status"]:
            return False
        s_size = sample["size"]
        tol = max(24, int(0.02 * max(s_size, 1)))
        if abs(size - s_size) > tol:
            return False
        if body is None or not sample["body"]:
            return abs(size - s_size) <= max(8, int(0.01 * max(s_size, 1)))
        b = body[:6000]
        if len(b) == 0 and len(sample["body"]) == 0:
            return True
        return difflib.SequenceMatcher(None, sample["body"], b).ratio() >= 0.96

    def is_soft_404(self, resp, size_override: Optional[int] = None) -> bool:
        """True jika response ini hanyalah halaman 'not found' versi server."""
        if not self.active or resp is None:
            return False
        status = resp.status_code
        size = size_override if size_override is not None else len(resp.content)
        # Coba body hanya jika ukuran/status mirip salah satu sampel (hemat CPU)
        for s in self.samples:
            tol = max(24, int(0.02 * max(s["size"], 1)))
            if status == s["status"] and abs(size - s["size"]) <= tol:
                body = None
                if size_override is None and resp.text is not None:
                    body = resp.text[:6000]
                if self._same(s, status, size, body):
                    return True
        return False

    def summary(self) -> str:
        if not self.active:
            return "soft-404: n/a"
        s = self.samples[0]
        return f"soft-404 baseline: HTTP {s['status']} / {s['size']}B"
