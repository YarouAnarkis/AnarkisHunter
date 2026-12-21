"""
AnarkisHunter — modules/core/target.py
=======================================
Target discovery: crawl ringan untuk menemukan semua titik injeksi.

Output:
  - injectables: daftar URL+parameter yang layak diuji (dari link, form GET,
    dan parameter URL target itu sendiri)
  - forms: form POST yang ditemukan (action, method, field)

Ini yang membuat mode --auto bisa "membobol" halaman/parameter yang tidak
disebutkan di command line.
"""

import re
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlparse, parse_qsl, urlencode, urlunparse

from modules.utils.utils_request import HTTPClient, normalize_url

try:
    from bs4 import BeautifulSoup
    _BS4 = True
except Exception:  # pragma: no cover
    _BS4 = False

_HREF_RE = re.compile(r'''href\s*=\s*["']([^"']+)["']''', re.I)


class TargetDiscovery:
    """Crawler ringan + ekstraksi parameter."""

    def __init__(self, timeout: int = 10, cookies: Optional[str] = None,
                 proxy: Optional[str] = None, max_pages: int = 25, max_depth: int = 2,
                 render: bool = False, render_limit: int = 5):
        self.timeout = timeout
        self.cookies = cookies
        self.proxy = proxy
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.render = bool(render)
        self.render_limit = max(0, int(render_limit))

    def discover(self, target: str, extra_params: Optional[List[str]] = None) -> Dict:
        base = normalize_url(target)
        base_netloc = urlparse(base).netloc
        headers = {"Cookie": self.cookies} if self.cookies else {}

        # Headless render (Playwright) — opsional; kalau tidak tersedia, crawl
        # HTML statis tetap jalan seperti biasa.
        _render_page = None
        render_ok = False
        rendered_count = 0
        if self.render and self.render_limit > 0:
            try:
                from modules.utils.utils_browser import render_page, is_playwright_available
                if is_playwright_available():
                    _render_page = render_page
                    render_ok = True
            except Exception:
                render_ok = False

        result: Dict = {
            "target": base,
            "injectables": [],
            "forms": [],
            "pages": [],
            "scripts": [],
            "pages_crawled": 0,
            "rendered_pages": 0,
            "render_planned": bool(self.render),
            "errors": [],
        }
        if self.render and not render_ok:
            result["errors"].append("headless: Playwright tidak terpasang — crawl HTML statis dipakai")
        seen_keys = set()

        def add_injectable(full: str, source: str) -> None:
            parsed = urlparse(full)
            if parsed.netloc != base_netloc:
                return
            pairs = parse_qsl(parsed.query, keep_blank_values=True)
            if not pairs:
                return
            param_names = tuple(sorted({k for k, _ in pairs}))
            key = (parsed.scheme, parsed.netloc, parsed.path, param_names)
            if key in seen_keys:
                return
            seen_keys.add(key)
            result["injectables"].append({
                "url": full,
                "params": [k for k, _ in pairs],
                "source": source,
            })

        add_injectable(base, "target")

        visited = set()
        queue = [(base, 0)]
        try:
            with HTTPClient(timeout=self.timeout, headers=headers, proxy=self.proxy) as client:
                while queue and result["pages_crawled"] < self.max_pages:
                    page_url, depth = queue.pop(0)
                    page_url = page_url.split("#")[0]
                    if page_url in visited:
                        continue
                    visited.add(page_url)

                    resp = client.get(page_url)
                    if not resp or resp.status_code >= 400:
                        continue
                    ctype = (resp.headers.get("Content-Type", "") or "").lower()
                    if "html" not in ctype and "javascript" not in ctype and resp.text and "<html" not in resp.text[:2000].lower():
                        continue

                    result["pages_crawled"] += 1
                    html = resp.text or ""

                    # Render SPA/JS-heavy page dengan browser headless (opsional)
                    if _render_page is not None and rendered_count < self.render_limit:
                        try:
                            rendered = _render_page(
                                page_url, timeout=self.timeout,
                                cookies=self.cookies, proxy=self.proxy,
                            )
                        except Exception:
                            rendered = None
                        if rendered:
                            rendered_count += 1
                            result["rendered_pages"] += 1
                            # Konten hasil render menggantikan HTML statis
                            html = rendered

                    result["pages"].append({"url": page_url, "html": html})

                    # ── Links
                    links: List[str] = []
                    if _BS4:
                        try:
                            soup = BeautifulSoup(html, "html.parser")
                            links = [a.get("href", "") for a in soup.find_all("a", href=True)]
                            links += [f.get("action", "") for f in soup.find_all("form") if f.get("action")]
                            for sc in soup.find_all("script", src=True):
                                src = (sc.get("src") or "").strip()
                                if src and not src.startswith(("data:", "javascript:")):
                                    abs_src = urljoin(page_url, src).split("#")[0]
                                    if abs_src not in result["scripts"]:
                                        result["scripts"].append(abs_src)
                        except Exception:
                            soup = None
                    else:
                        soup = None
                    if not _BS4 or soup is None:
                        links = _HREF_RE.findall(html)

                    for raw in links:
                        raw = (raw or "").strip()
                        if not raw or raw.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
                            continue
                        full = urljoin(page_url, raw).split("#")[0]
                        if urlparse(full).netloc != base_netloc:
                            continue
                        if parse_qsl(urlparse(full).query):
                            add_injectable(full, "link")
                        if full not in visited and depth < self.max_depth:
                            queue.append((full, depth + 1))

                    # ── Forms
                    if _BS4 and soup is not None:
                        for form in soup.find_all("form"):
                            action = urljoin(page_url, form.get("action") or page_url)
                            method = (form.get("method") or "GET").upper()
                            enctype = (form.get("enctype") or "").lower()
                            fields = []
                            hidden = {}
                            for field in form.find_all(["input", "textarea", "select"]):
                                name = field.get("name")
                                if not name:
                                    continue
                                ftype = (field.get("type") or "text").lower()
                                if ftype == "hidden":
                                    hidden[name] = field.get("value", "") or ""
                                    continue
                                if ftype in ("submit", "button", "image", "reset", "file", "checkbox", "radio"):
                                    continue
                                fields.append(name)
                            if method == "GET" and fields:
                                p = urlparse(action)
                                q = dict(parse_qsl(p.query, keep_blank_values=True))
                                for f in fields:
                                    q.setdefault(f, "1")
                                add_injectable(urlunparse(p._replace(query=urlencode(q))), "form-get")
                            elif fields:
                                result["forms"].append({
                                    "action": action,
                                    "method": method,
                                    "fields": fields,
                                    "hidden": hidden,
                                    "enctype": enctype,
                                    "source": page_url,
                                })
        except Exception as e:
            result["errors"].append(str(e))

        if extra_params:
            p = urlparse(base)
            q = dict(parse_qsl(p.query, keep_blank_values=True))
            for k in extra_params:
                q.setdefault(k, "1")
            add_injectable(urlunparse(p._replace(query=urlencode(q))), "cli-param")

        return result
