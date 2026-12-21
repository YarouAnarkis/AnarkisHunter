"""
AnarkisHunter — utils_auth.py
===============================
Helper autentikasi untuk CLI:
  - --cookie-file  (format Netscape cookies.txt ATAU header "a=b; c=d")
  - --header "Key: Value" / --bearer TOKEN
  - --csrf         (ambil token CSRF dari form sebelum POST)
  - auto re-login saat sesi kedaluwarsa (dipanggil via HTTPClient refresh hook)
"""

import json
import re
from pathlib import Path
from typing import Dict, List, Optional

from modules.utils.utils_request import HTTPClient


def load_cookie_file(path: str) -> str:
    """Baca file cookie → string 'a=b; c=d'.

    Mendukung:
      - format Netscape (cookies.txt dari browser/curl)
      - format header mentah: 'session=abc; token=xyz'
      - format JSON: {"session": "abc"}
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Cookie file tidak ditemukan: {path}")
    text = p.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        return ""

    # JSON dict
    if text.startswith("{"):
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                return "; ".join(f"{k}={v}" for k, v in data.items())
        except Exception:
            pass

    pairs: List[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#") or line.startswith("//"):
            continue
        if "\t" in line:
            # Netscape: domain\tflag\tpath\tsecure\texpiry\tname\tvalue
            parts = line.split("\t")
            if len(parts) >= 7:
                pairs.append(f"{parts[5]}={parts[6]}")
            continue
        if line.lower().startswith("cookie:"):
            line = line.split(":", 1)[1].strip()
        # header mentah: ambil semua pasangan key=value
        for chunk in line.split(";"):
            if "=" in chunk:
                k, v = chunk.split("=", 1)
                if k.strip():
                    pairs.append(f"{k.strip()}={v.strip()}")

    # dedupe (yang terakhir menang)
    seen: Dict[str, str] = {}
    order: List[str] = []
    for item in pairs:
        k, v = item.split("=", 1)
        if k not in seen:
            order.append(k)
        seen[k] = v
    return "; ".join(f"{k}={seen[k]}" for k in order)


def parse_header_args(header_args: Optional[List[str]], bearer: Optional[str] = None) -> Dict[str, str]:
    """'X-Key: Value' list + bearer → dict header."""
    headers: Dict[str, str] = {}
    for raw in header_args or []:
        if ":" not in raw:
            continue
        k, v = raw.split(":", 1)
        if k.strip():
            headers[k.strip()] = v.strip()
    if bearer:
        headers["Authorization"] = f"Bearer {bearer.strip()}"
    return headers


_CSRF_FIELD_RE = re.compile(r"csrf|xsrf|token|authenticity", re.I)
_INPUT_RE = re.compile(r"<input\b[^>]*>", re.I)


def extract_csrf_tokens(html_text: str) -> Dict[str, str]:
    """Ambil semua hidden input yang namanya mirip CSRF token."""
    tokens: Dict[str, str] = {}
    for tag in _INPUT_RE.findall(html_text or ""):
        name_m = re.search(r'name\s*=\s*["\']([^"\']+)["\']', tag, re.I)
        value_m = re.search(r'value\s*=\s*["\']([^"\']*)["\']', tag, re.I)
        if not name_m:
            continue
        name = name_m.group(1)
        if _CSRF_FIELD_RE.search(name):
            tokens[name] = value_m.group(1) if value_m else ""
    return tokens


def fetch_csrf_tokens(url: str, timeout: int = 10, proxy: Optional[str] = None) -> Dict[str, str]:
    """GET halaman form lalu ekstrak token CSRF-nya (best-effort)."""
    try:
        with HTTPClient(timeout=timeout, proxy=proxy) as client:
            resp = client.get(url)
            if resp and resp.text:
                return extract_csrf_tokens(resp.text)
    except Exception:
        pass
    return {}


class AuthSession:
    """Menyimpan kredensial login & bisa dipanggil ulang saat sesi habis."""

    def __init__(self, login_url: Optional[str] = None, username: Optional[str] = None,
                 password: Optional[str] = None, api_mode: bool = False,
                 timeout: int = 10):
        self.login_url = login_url
        self.username = username
        self.password = password
        self.api_mode = api_mode
        self.timeout = timeout
        self.last_cookie: Optional[str] = None

    @property
    def can_relogin(self) -> bool:
        return bool(self.login_url and self.username and self.password)

    def login(self) -> Optional[str]:
        """Login ulang; kembalikan string cookie baru atau None."""
        if not self.can_relogin:
            return None
        try:
            from modules.utils.utils_autologin import AutoLoginHandler
            handler = AutoLoginHandler(timeout=self.timeout)
            result = handler.attempt_login(
                self.login_url, self.username, self.password,
                api_mode=self.api_mode,
            )
            if result.success:
                self.last_cookie = handler.get_cookie_string()
                return self.last_cookie
        except Exception:
            pass
        return None

    def refresh_callback(self) -> Optional[str]:
        return self.login()
