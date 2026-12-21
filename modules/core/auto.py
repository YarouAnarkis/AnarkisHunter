"""
AnarkisHunter — modules/core/auto.py
=====================================
Auto-Exploit Engine ("overpower mode").

Alur:
  1. Crawl ringan target → kumpulkan semua URL ber-parameter + form POST.
  2. Untuk SETIAP parameter yang ditemukan, jalankan semua pemeriksaan injeksi
     (SQLi, XSS, SSRF, LFI, RFI, Command Injection, SSTI, Open Redirect, IDOR)
     tanpa perlu kita tahu dulu nama parameternya.
  3. Form POST diuji dengan probe ringan (SQLi error, XSS reflect, Command
     Injection echo).
  4. Semua temuan digabung + di-dedup.

Dipakai oleh:
    python webpentest.py -u http://target.local --auto
    python webpentest.py -u http://target.local --full
"""

import inspect
import re
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from modules.core.target import TargetDiscovery
from modules.core.param_hunter import ParamHunter
from modules.utils.utils_request import HTTPClient
from modules.utils.utils_auth import fetch_csrf_tokens, extract_csrf_tokens
from modules.utils.report import ScanResult


# (module_file, run_func, analyze_func, pakai_param)
AUTO_MODULES: List[Tuple[str, str, str, bool]] = [
    ("vuln_sqli",     "run_sqli_scan",     "analyze_sqli_findings",     True),
    ("vuln_xss",      "run_xss_scan",      "analyze_xss_findings",      True),
    ("vuln_ssrf",     "run_ssrf_scan",     "analyze_ssrf_findings",     True),
    ("vuln_lfi",      "run_lfi_scan",      "analyze_lfi_findings",      True),
    ("vuln_cmdi",     "run_cmdi_scan",     "analyze_cmdi_findings",     True),
    ("vuln_ssti",     "run_ssti_scan",     "analyze_ssti_findings",     True),
    ("vuln_redirect", "run_redirect_scan", "analyze_redirect_findings", True),
    ("vuln_idor",     "run_idor_scan",     "analyze_idor_findings",     True),
    ("vuln_rfi",      "run_rfi_scan",      "analyze_rfi_findings",      True),
]

# Pilihan modul via CLI: --auto-modules sqli,xss
MODULE_ALIASES = {
    "sqli": "vuln_sqli", "xss": "vuln_xss", "ssrf": "vuln_ssrf",
    "lfi": "vuln_lfi", "rfi": "vuln_rfi", "cmdi": "vuln_cmdi",
    "ssti": "vuln_ssti", "redirect": "vuln_redirect", "idor": "vuln_idor",
}

SQL_ERROR_PATTERNS = [
    r"you have an error in your sql syntax",
    r"warning: mysql",
    r"unclosed quotation mark",
    r"quoted string not properly terminated",
    r"ora-[0-9]{4,}",
    r"odbc sql server driver",
    r"postgresql.*error",
    r"sqlite.*error",
    r"syntax error.*sql",
]

CMD_MARKERS = ("ANRKCMD", "uid=", "gid=", "Volume Serial Number", "Windows IP")


def _call_with_supported_kwargs(func: Callable, *args, **kwargs):
    """Panggil func hanya dengan kwargs yang didukung signature-nya."""
    params = inspect.signature(func).parameters
    filtered = {k: v for k, v in kwargs.items() if k in params}
    return func(*args, **filtered)


def _dedupe_findings(findings: List[ScanResult]) -> List[ScanResult]:
    seen = set()
    out: List[ScanResult] = []
    for f in findings:
        key = (getattr(f, "module", ""), getattr(f, "title", ""),
               getattr(f, "url", ""), getattr(f, "payload", ""))
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


class AutoExploitEngine:
    """Discovery + injection testing otomatis."""

    def __init__(
        self,
        target: str,
        timeout: int = 10,
        threads: int = 10,
        proxy: Optional[str] = None,
        cookies: Optional[str] = None,
        max_pages: int = 25,
        modules: Optional[List[str]] = None,
        use_time_based: bool = True,
        verbose: bool = False,
        deep: bool = False,
        include_dom: bool = False,
        csrf: bool = False,
        render: bool = False,
        render_limit: int = 5,
        param_wordlist: Optional[str] = None,
        json_probe: bool = True,
    ):
        self.target = target
        self.timeout = timeout
        self.threads = threads
        self.proxy = proxy
        self.cookies = cookies
        self.max_pages = max_pages
        self.use_time_based = use_time_based
        self.verbose = verbose
        self.deep = deep
        self.include_dom = include_dom
        self.csrf = csrf
        self.render = bool(render)
        self.render_limit = render_limit
        self.param_wordlist = param_wordlist
        self.json_probe = bool(json_probe)
        self.modules = self._select_modules(modules)

    @staticmethod
    def _select_modules(modules: Optional[List[str]]) -> List[Tuple]:
        if not modules:
            return list(AUTO_MODULES)
        if isinstance(modules, str):
            modules = [p for p in re.split(r"[,\s]+", modules) if p]
        wanted = set()
        for m in modules:
            m = (m or "").strip().lower()
            if m:
                wanted.add(MODULE_ALIASES.get(m, m))
        chosen = [m for m in AUTO_MODULES if m[0] in wanted]
        return chosen or list(AUTO_MODULES)

    # ── Tahap 1: Discovery ────────────────────────────────────────────────
    def discover(self, extra_params: Optional[List[str]] = None) -> Dict:
        disc = TargetDiscovery(
            timeout=self.timeout, cookies=self.cookies,
            proxy=self.proxy, max_pages=self.max_pages,
            render=self.render, render_limit=self.render_limit,
        )
        discovery = disc.discover(self.target, extra_params=extra_params)

        # Parameter Hunter: JS bundle, robots.txt, sitemap.xml, komentar HTML,
        # inline script, dan tebakan parameter tersembunyi (diferensial).
        if self.deep:
            try:
                hunter = ParamHunter(
                    timeout=self.timeout, cookies=self.cookies, proxy=self.proxy,
                    wordlist=self.param_wordlist,
                )
                extra = hunter.discover(
                    discovery.get("target", self.target),
                    discovery.get("pages", []),
                    discovery.get("scripts", []),
                    extra_params=extra_params,
                )
                existing = {
                    (i["url"].split("?")[0], tuple(sorted(set(i["params"]))))
                    for i in discovery["injectables"]
                }
                for item in extra.get("injectables", []):
                    k = (item["url"].split("?")[0], tuple(sorted(set(item["params"]))))
                    if k not in existing:
                        existing.add(k)
                        discovery["injectables"].append(item)
                discovery["endpoints"] = extra.get("endpoints", [])
                discovery["candidate_params"] = extra.get("candidate_params", [])
            except Exception as e:
                discovery.setdefault("errors", []).append(f"param_hunter: {e}")

        # DOM XSS statis pada halaman HTML yang sudah di-crawl
        if self.include_dom:
            try:
                from modules.vuln.vuln_xss import analyze_dom_xss
                dom_findings = []
                for pg in discovery.get("pages", []):
                    f = analyze_dom_xss(pg.get("url", ""), pg.get("html", ""))
                    if f:
                        dom_findings.append(f)
                        break
                discovery["dom_findings"] = dom_findings
            except Exception as e:
                discovery.setdefault("errors", []).append(f"dom_xss: {e}")

        return discovery

    # ── Tahap 2: Uji satu injectable (URL + daftar param) ─────────────────
    def _run_modules(self, url: str, params: List[str]) -> Tuple[List[ScanResult], List[str]]:
        findings: List[ScanResult] = []
        errors: List[str] = []
        for module_file, run_name, analyze_name, use_params in self.modules:
            try:
                module = __import__(f"modules.vuln.{module_file}", fromlist=[run_name])
                run_func = getattr(module, run_name, None)
                if run_func is None:
                    continue
                kwargs = {
                    "params": params if use_params else None,
                    "timeout": self.timeout,
                    "threads": self.threads,
                    "proxy": self.proxy,
                }
                if module_file in ("vuln_sqli", "vuln_cmdi") and not self.use_time_based:
                    kwargs["test_time_based"] = False
                result = _call_with_supported_kwargs(run_func, url, **kwargs)
                if not isinstance(result, dict):
                    continue
                analyze = getattr(module, analyze_name, None)
                if analyze:
                    fs = analyze(result) or []
                else:
                    fs = result.get("findings", []) or []
                findings.extend(fs)
            except Exception as e:  # satu modul gagal jangan hentikan yang lain
                errors.append(f"{module_file}: {e}")
        return findings, errors

    # ── Tahap 3: Probe form POST ringan ───────────────────────────────────
    def _probe_forms(self, forms: List[Dict]) -> List[ScanResult]:
        findings: List[ScanResult] = []
        if not forms:
            return findings
        headers = {"Cookie": self.cookies} if self.cookies else {}
        nonce = uuid.uuid4().hex[:8]
        try:
            with HTTPClient(timeout=self.timeout, headers=headers, proxy=self.proxy) as client:
                for form in forms[:10]:
                    action = form["action"]
                    fields = form["fields"][:6]
                    if not fields:
                        continue
                    multipart = "multipart/form-data" in (form.get("enctype") or "").lower()

                    def send(payload_data):
                        if multipart:
                            files = {k: (None, str(v)) for k, v in payload_data.items()}
                            return client.post(action, files=files)
                        return client.post(action, data=payload_data)

                    base_data = {f: "1" for f in fields}
                    # Hidden field yang sudah ada di form (mis. csrf token)
                    base_data.update(form.get("hidden", {}) or {})
                    # --csrf: ambil ulang token segar dari halaman form
                    if self.csrf:
                        try:
                            r = client.get(form.get("source") or action)
                            if r and r.text:
                                base_data.update(extract_csrf_tokens(r.text))
                        except Exception:
                            pass
                    base_resp = send(base_data)
                    base_text = base_resp.text if base_resp else ""

                    for field in fields:
                        # 1) SQLi error-based
                        data = dict(base_data)
                        data[field] = "1'"
                        resp = send(data)
                        if resp and resp.text:
                            low = resp.text.lower()
                            base_low = base_text.lower()
                            for pat in SQL_ERROR_PATTERNS:
                                m = re.search(pat, low)
                                if m and m.group(0) not in base_low:
                                    findings.append(ScanResult(
                                        title=f"SQL Injection (POST form, field '{field}')",
                                        severity="CRITICAL",
                                        description=f"Form POST di {action} rentan SQLi pada field '{field}'.",
                                        url=action,
                                        evidence=m.group(0)[:200],
                                        payload=f"{field}=1'",
                                        recommendation="Gunakan prepared statement / parameterized query.",
                                        owasp="A03",
                                        module="auto_forms",
                                        confidence=85,
                                    ))
                                    break

                        # 2) Command injection echo
                        marker = f"ANRKCMD{nonce}"
                        data = dict(base_data)
                        data[field] = f";echo {marker}"
                        resp = send(data)
                        if resp and marker in (resp.text or "") and marker not in base_text:
                            findings.append(ScanResult(
                                title=f"Command Injection (POST form, field '{field}')",
                                severity="CRITICAL",
                                description=f"Form POST di {action} mengeksekusi perintah shell pada field '{field}'.",
                                url=action,
                                evidence=f"Marker '{marker}' muncul di response",
                                payload=f"{field}=;echo {marker}",
                                recommendation="Jangan lewatkan input ke shell; gunakan API argumen & allow-list.",
                                owasp="A03",
                                module="auto_forms",
                                confidence=85,
                            ))

                        # 3) Reflected XSS
                        payload = f"<script>alert('{nonce}')</script>"
                        data = dict(base_data)
                        data[field] = payload
                        resp = send(data)
                        if resp and payload in (resp.text or "") and payload not in base_text:
                            findings.append(ScanResult(
                                title=f"Reflected XSS (POST form, field '{field}')",
                                severity="HIGH",
                                description=f"Input field '{field}' direfleksikan tanpa encoding pada {action}.",
                                url=action,
                                evidence=payload,
                                payload=f"{field}={payload}",
                                recommendation="Encode output sesuai konteks (HTML entity encoding).",
                                owasp="A03",
                                module="auto_forms",
                                confidence=80,
                            ))
        except Exception:
            pass
        return findings

    # ── Tahap 3b: Probe JSON API body ─────────────────────────────────────
    _API_HINT_RE = re.compile(r"/(?:api|rest|graphql|v\d+)(?:/|$|\?)", re.I)

    def _probe_json(self, endpoints: List[str], candidate_params: List[str]) -> List[ScanResult]:
        """Cari field JSON yang aktif pada endpoint API lalu uji SQLi/Cmdi/XSS ringan."""
        findings: List[ScanResult] = []
        api_eps = [u for u in (endpoints or []) if self._API_HINT_RE.search(urlparse(u).path + "/")][:5]
        if not api_eps:
            return findings
        fields = list(dict.fromkeys((candidate_params or [])[:12])) or [
            "id", "q", "name", "search", "url", "file", "page",
        ]
        headers = {"Cookie": self.cookies} if self.cookies else {}
        nonce = uuid.uuid4().hex[:8]
        marker = f"ANRKCMD{nonce}"
        xss_payload = f"<script>alert('{nonce}')</script>"
        try:
            with HTTPClient(timeout=self.timeout, headers=headers, proxy=self.proxy) as client:
                for ep in api_eps:
                    base_resp = client.post(ep, json={"ah_probe": "1"})
                    if not base_resp:
                        continue
                    base_status = base_resp.status_code
                    base_text = (base_resp.text or "")[:20000]
                    if base_status >= 400 and base_status not in (400, 422):
                        # endpoint menolak POST (mis. 405) → bukan API JSON
                        if base_status in (404, 405, 501):
                            continue
                    for field in fields:
                        r1 = client.post(ep, json={field: "1"})
                        if not r1:
                            continue
                        txt1 = (r1.text or "")[:20000]
                        if r1.status_code == base_status and txt1 == base_text:
                            continue

                        # 1) SQLi error-based
                        r2 = client.post(ep, json={field: "1'"})
                        if r2 and r2.text:
                            low = r2.text.lower()
                            base_low = base_text.lower()
                            for pat in SQL_ERROR_PATTERNS:
                                m = re.search(pat, low)
                                if m and m.group(0) not in base_low:
                                    findings.append(ScanResult(
                                        title=f"SQL Injection (JSON body, field '{field}')",
                                        severity="CRITICAL",
                                        description=f"Endpoint JSON {ep} rentan SQLi pada field '{field}'.",
                                        url=ep,
                                        evidence=f"body {{\"{field}\": \"1'\"}} → {m.group(0)[:160]}",
                                        payload=f'{{"{field}": "1\'"}}',
                                        recommendation="Gunakan prepared statement / parameterized query untuk field JSON.",
                                        owasp="A03",
                                        module="auto_json",
                                        confidence=85,
                                    ))
                                    break

                        # 2) Command injection echo
                        r3 = client.post(ep, json={field: f";echo {marker}"})
                        if r3 and marker in (r3.text or "") and marker not in base_text:
                            findings.append(ScanResult(
                                title=f"Command Injection (JSON body, field '{field}')",
                                severity="CRITICAL",
                                description=f"Endpoint JSON {ep} mengeksekusi perintah shell pada field '{field}'.",
                                url=ep,
                                evidence=f"Marker '{marker}' muncul di response JSON",
                                payload=f'{{"{field}": ";echo {marker}"}}',
                                recommendation="Jangan lewatkan input JSON ke shell; gunakan API argumen & allow-list.",
                                owasp="A03",
                                module="auto_json",
                                confidence=85,
                            ))

                        # 3) Reflected XSS di respons JSON/HTML
                        r4 = client.post(ep, json={field: xss_payload})
                        if r4 and xss_payload in (r4.text or "") and xss_payload not in base_text:
                            findings.append(ScanResult(
                                title=f"Reflected XSS (JSON body, field '{field}')",
                                severity="HIGH",
                                description=f"Field JSON '{field}' direfleksikan tanpa encoding pada {ep}.",
                                url=ep,
                                evidence=xss_payload,
                                payload=f'{{"{field}": "{xss_payload}"}}',
                                recommendation="Encode output sesuai konteks; validasi tipe data field JSON.",
                                owasp="A03",
                                module="auto_json",
                                confidence=80,
                            ))
        except Exception:
            pass
        return findings

    # ── Entry point ───────────────────────────────────────────────────────
    def run(self, extra_params: Optional[List[str]] = None,
            include_forms: bool = True,
            on_progress: Optional[Callable[[str], None]] = None) -> Dict:
        discovery = self.discover(extra_params=extra_params)
        injectables = discovery.get("injectables", [])
        forms = discovery.get("forms", []) if include_forms else []

        if on_progress:
            on_progress(
                f"Discovery: {discovery.get('pages_crawled', 0)} halaman, "
                f"{len(injectables)} titik injeksi, {len(forms)} form POST"
            )

        all_findings: List[ScanResult] = []
        errors: List[str] = list(discovery.get("errors", []))

        # Batasi jumlah titik injeksi agar scan tidak liar (default 30).
        injectables = injectables[:30]
        if injectables:
            workers = max(1, min(self.threads, 4, len(injectables)))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {
                    pool.submit(self._run_modules, item["url"], item["params"]): item
                    for item in injectables
                }
                for fut in as_completed(futures):
                    item = futures[fut]
                    n_found = 0
                    try:
                        fs, errs = fut.result()
                        all_findings.extend(fs)
                        errors.extend(errs)
                        n_found = len(fs)
                    except Exception as e:
                        errors.append(str(e))
                    if on_progress:
                        on_progress(f"  ✓ {item['url']}  → {n_found} temuan")

        if include_forms and forms:
            form_findings = self._probe_forms(forms)
            all_findings.extend(form_findings)
            if on_progress:
                on_progress(f"  ✓ Form POST diuji: {len(forms)} → {len(form_findings)} temuan")

        if self.json_probe:
            json_findings = self._probe_json(
                discovery.get("endpoints", []) or [],
                discovery.get("candidate_params", []) or [],
            )
            if json_findings:
                all_findings.extend(json_findings)
                if on_progress:
                    on_progress(f"  ✓ JSON API body diuji: {len(json_findings)} temuan")

        if self.include_dom:
            dom_findings = discovery.get("dom_findings", []) or []
            if dom_findings:
                all_findings.extend(dom_findings)
                if on_progress:
                    on_progress(f"  ✓ DOM XSS (statis): {len(dom_findings)} kandidat")

        all_findings = _dedupe_findings(all_findings)
        return {
            "target": self.target,
            "discovery": discovery,
            "findings": all_findings,
            "errors": errors,
        }
