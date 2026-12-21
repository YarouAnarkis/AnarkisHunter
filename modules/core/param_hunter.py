"""
AnarkisHunter — modules/core/param_hunter.py
=============================================
Parameter Hunter: menemukan titik injeksi yang TIDAK terlihat di link.

Sumber kandidat:
  1. File JavaScript / bundle SPA  → endpoint & query string di dalam kode
  2. robots.txt & sitemap.xml
  3. Komentar HTML
  4. Tebakan parameter umum (wordlists/params.txt) + uji diferensial:
     kirim ?nama=probe<acak>, bandingkan respons dengan baseline yang sudah
     dinormalisasi. Kalau respons berubah (ukuran/status/isi) → parameter aktif.

Param yang ditemukan digabung ke format injectable yang sama dengan
TargetDiscovery: {"url": ..., "params": [...], "source": "param-hunter"}.
"""

import re
import uuid
from pathlib import Path
from typing import Dict, List, Optional, Set
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from modules.utils.utils_request import HTTPClient
from config.settings import BASE_DIR

_PARAM_WORDLIST = BASE_DIR / "wordlists" / "params.txt"

_FALLBACK_PARAMS = [
    "id", "page", "q", "search", "sort", "dir", "file", "path", "url", "next",
    "redirect", "callback", "host", "name", "user", "uid", "email", "token",
    "cmd", "command", "code", "template", "view", "action", "cat", "item",
]

# URL di dalam string JS: "/api/user?id=1", "search?q=", "...?a=1&b=2"
_JS_QUERY_RE = re.compile(
    r"""["'`]([^"'`\s<>]{0,300}\?[A-Za-z0-9_%\-]+=[^"'`\s<>]{0,300})["'`]"""
)
# Path menarik tanpa query (kandidat hidden-param probing)
_JS_PATH_RE = re.compile(
    r"""["'`](/(?:api|v\d|rest|graphql|search|user|users|account|profile|item|items|"""
    r"""product|products|order|orders|admin|login|upload|fetch|read|ping|page|"""
    r"""download|view|file|files|data|query|report|export|import)[\w./\-]{0,120})["'`]""",
    re.I,
)
_ROBOTS_LINE_RE = re.compile(r"^(?:Disallow|Allow|Sitemap)\s*:\s*(\S+)", re.I | re.M)
_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
_COMMENT_URL_RE = re.compile(r"""(?:href|src|action|url)\s*=\s*["']([^"']+)["']|(https?://[^\s"'<>]+|/[\w./\-]+\?[^\s"'<>]+)""", re.I)
# <script> inline (tanpa atribut src) — bundle SPA sering ditanam langsung di HTML
_INLINE_SCRIPT_RE = re.compile(r"<script\b(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>", re.S | re.I)


def _norm_text(text: str, probe: str) -> str:
    """Normalisasi body: buang token acak probe agar perbandingan adil."""
    t = (text or "")[:20000]
    t = t.replace(probe, "")
    return re.sub(r"\s+", " ", t).strip()


class ParamHunter:
    """Cari endpoint/parameter tersembunyi lalu kembalikan injectables."""

    def __init__(self, timeout: int = 10, cookies: Optional[str] = None,
                 proxy: Optional[str] = None, max_scripts: int = 8,
                 max_hidden_pages: int = 6, max_params_per_page: int = 60,
                 wordlist: Optional[str] = None):
        self.timeout = timeout
        self.cookies = cookies
        self.proxy = proxy
        self.max_scripts = max_scripts
        self.max_hidden_pages = max_hidden_pages
        self.max_params_per_page = max_params_per_page
        self.wordlist = wordlist

    # ── Ekstraksi statis ──────────────────────────────────────────────────
    @staticmethod
    def urls_from_js(js_text: str, base_url: str) -> List[str]:
        found: List[str] = []
        for m in _JS_QUERY_RE.finditer(js_text or ""):
            raw = m.group(1).strip()
            if raw.startswith(("http://", "https://", "//")):
                full = urljoin(base_url, raw)
            elif raw.startswith("/"):
                full = urljoin(base_url, raw)
            else:
                # relatif: "search?q=" → relatif terhadap base
                full = urljoin(base_url.rstrip("/") + "/", raw)
            if parse_qsl(urlparse(full).query, keep_blank_values=True):
                found.append(full)
        for m in _JS_PATH_RE.finditer(js_text or ""):
            found.append(urljoin(base_url, m.group(1)))
        return found

    @staticmethod
    def urls_from_comments(html_text: str, base_url: str) -> List[str]:
        found: List[str] = []
        for comment in _COMMENT_RE.findall(html_text or ""):
            for m in _COMMENT_URL_RE.finditer(comment):
                raw = m.group(1) or m.group(2)
                if raw:
                    found.append(urljoin(base_url, raw.strip()))
        return found

    # ── Discovery dari semua sumber ───────────────────────────────────────
    def discover(self, base_url: str, pages: List[Dict], scripts: List[str],
                 extra_params: Optional[List[str]] = None) -> Dict:
        base_parsed = urlparse(base_url)
        netloc = base_parsed.netloc
        endpoints: List[str] = []
        seen_ep: Set[str] = set()

        def add_endpoint(raw: str) -> None:
            if not raw or raw.startswith(("mailto:", "tel:", "javascript:", "data:", "#")):
                return
            full = urljoin(base_url, raw).split("#")[0]
            p = urlparse(full)
            if p.netloc != netloc or p.scheme not in ("http", "https"):
                return
            key = urlunparse(p._replace(query="", fragment=""))
            if key not in seen_ep:
                seen_ep.add(key)
                endpoints.append(full)

        headers = {"Cookie": self.cookies} if self.cookies else {}
        injectables: List[Dict] = []
        pages_with_params: Set[str] = set()
        known_param_names: Set[str] = set()

        # 1) Link/param dari halaman + komentar HTML
        for pg in pages or []:
            page_url = pg.get("url", "")
            html = pg.get("html", "")
            if parse_qsl(urlparse(page_url).query, keep_blank_values=True):
                pages_with_params.add(page_url)
            for raw in self.urls_from_comments(html, page_url):
                if parse_qsl(urlparse(raw).query):
                    self._append_injectable(injectables, raw, "html-comment")
                    for k, _ in parse_qsl(urlparse(raw).query):
                        known_param_names.add(k)
                add_endpoint(raw)

            # Inline <script> di dalam halaman (bundle SPA yang ditanam di HTML)
            for inline in _INLINE_SCRIPT_RE.findall(html or ""):
                if len(inline) < 20 or len(inline) > 400000:
                    continue
                for raw in self.urls_from_js(inline, page_url):
                    if not raw:
                        continue
                    if parse_qsl(urlparse(raw).query):
                        self._append_injectable(injectables, raw, "javascript-inline")
                        for k, _ in parse_qsl(urlparse(raw).query):
                            known_param_names.add(k)
                    add_endpoint(raw)

        try:
            with HTTPClient(timeout=self.timeout, headers=headers, proxy=self.proxy) as client:
                # 2) robots.txt + sitemap.xml
                for path in ("/robots.txt", "/sitemap.xml"):
                    resp = client.get(urljoin(base_url, path))
                    if not resp or resp.status_code >= 400 or not resp.text:
                        continue
                    text = resp.text[:100000]
                    if path == "/robots.txt":
                        for m in _ROBOTS_LINE_RE.finditer(text):
                            add_endpoint(m.group(1))
                    else:
                        for loc in _LOC_RE.findall(text):
                            if parse_qsl(urlparse(loc).query):
                                self._append_injectable(injectables, loc, "sitemap")
                            add_endpoint(loc)

                # 3) File JavaScript / bundle SPA
                all_scripts = list(dict.fromkeys((scripts or [])[: self.max_scripts]))
                for src in all_scripts:
                    resp = client.get(src)
                    if not resp or resp.status_code >= 400 or not resp.text:
                        continue
                    js = resp.text[:400000]
                    for raw in self.urls_from_js(js, src):
                        if parse_qsl(urlparse(raw).query):
                            self._append_injectable(injectables, raw, "javascript")
                            for k, _ in parse_qsl(urlparse(raw).query):
                                known_param_names.add(k)
                        else:
                            add_endpoint(raw)
        except Exception:
            pass

        # 4) Hidden parameter hunting (tebak nama parameter umum)
        candidate_params = list(extra_params or [])
        for k in sorted(known_param_names):
            if k not in candidate_params:
                candidate_params.append(k)
        for k in self._load_param_wordlist(self.wordlist):
            if k not in candidate_params:
                candidate_params.append(k)
        candidate_params = candidate_params[: self.max_params_per_page]

        # Halaman tanpa parameter (dari crawl / endpoint) diuji hidden-param
        probe_pages: List[str] = []
        for pg in pages or []:
            u = pg.get("url", "")
            if u and u not in pages_with_params:
                probe_pages.append(u)
        for ep in endpoints:
            if ep not in pages_with_params and ep not in probe_pages:
                probe_pages.append(ep)
        probe_pages = probe_pages[: self.max_hidden_pages]

        if candidate_params and probe_pages:
            for page_url in probe_pages:
                params = self._hunt_hidden_params(page_url, candidate_params)
                if params:
                    p = urlparse(page_url)
                    q = dict(parse_qsl(p.query, keep_blank_values=True))
                    for name in params:
                        q.setdefault(name, "1")
                    full = urlunparse(p._replace(query=urlencode(q)))
                    self._append_injectable(injectables, full, "param-hunter", params=params)

        return {
            "injectables": injectables,
            "endpoints": endpoints,
            "candidate_params": candidate_params,
        }

    @staticmethod
    def _load_param_wordlist(wordlist: Optional[str] = None) -> List[str]:
        candidates = []
        if wordlist:
            candidates.append(Path(wordlist))
        candidates.append(_PARAM_WORDLIST)
        for path in candidates:
            try:
                if path.exists():
                    names = [l.strip() for l in path.read_text(encoding="utf-8").splitlines()
                             if l.strip() and not l.strip().startswith("#")]
                    if names:
                        # jaga urutan, buang duplikat
                        return list(dict.fromkeys(names))
            except Exception:
                continue
        return list(_FALLBACK_PARAMS)

    @staticmethod
    def _append_injectable(injectables: List[Dict], full: str, source: str,
                           params: Optional[List[str]] = None) -> None:
        parsed = urlparse(full)
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        names = params or [k for k, _ in pairs]
        if not names:
            return
        key = (parsed.netloc, parsed.path, tuple(sorted(set(names))))
        for item in injectables:
            p = urlparse(item["url"])
            if (p.netloc, p.path, tuple(sorted(set(item["params"])))) == key:
                return
        injectables.append({"url": full, "params": names, "source": source})

    # ── Hidden parameter probing (diferensial) ────────────────────────────
    def _hunt_hidden_params(self, page_url: str, candidate_params: List[str]) -> List[str]:
        headers = {"Cookie": self.cookies} if self.cookies else {}
        active: List[str] = []
        probe = "ahprobe" + uuid.uuid4().hex[:8]
        parsed = urlparse(page_url)
        existing_q = dict(parse_qsl(parsed.query, keep_blank_values=True))
        try:
            with HTTPClient(timeout=self.timeout, headers=headers, proxy=self.proxy) as client:
                base_resp = client.get(page_url)
                if not base_resp:
                    return []
                base_status = base_resp.status_code
                base_norm = _norm_text(base_resp.text, probe)
                base_len = len(base_resp.text or "")

                for name in candidate_params:
                    if name in existing_q:
                        continue
                    q = dict(existing_q)
                    q[name] = probe
                    test_url = urlunparse(parsed._replace(query=urlencode(q)))
                    resp = client.get(test_url)
                    if not resp:
                        continue
                    test_norm = _norm_text(resp.text, probe)
                    len_diff = abs(len(resp.text or "") - base_len)
                    changed = (
                        resp.status_code != base_status
                        or (test_norm != base_norm and (len_diff > 30 or len(test_norm) - len(base_norm) > 20))
                    )
                    if changed:
                        active.append(name)
        except Exception:
            return active
        return active
