"""
AnarkisHunter — utils_browser.py
==================================
Konfirmasi XSS di browser asli (headless) & render halaman SPA memakai
Playwright — OPSIONAL.

Kalau playwright belum terpasang, fungsi mengembalikan None dan tool tetap
jalan tanpa error. Install:
    pip install playwright
    playwright install chromium

Fungsi:
  - is_playwright_available()  → cek cepat apakah package playwright ada
  - render_page(url, ...)       → ambil HTML setelah JavaScript dieksekusi
                                  (untuk situs SPA / React / Vue / Next.js)
  - confirm_xss_in_browser(url) → True jika alert/JS tereksekusi
"""

from typing import Optional

_PW_AVAILABLE: Optional[bool] = None


def is_playwright_available() -> bool:
    """True bila package playwright bisa di-import (belum tentu browser terpasang)."""
    global _PW_AVAILABLE
    if _PW_AVAILABLE is None:
        try:
            from playwright.sync_api import sync_playwright  # type: ignore  # noqa: F401
            _PW_AVAILABLE = True
        except Exception:
            _PW_AVAILABLE = False
    return bool(_PW_AVAILABLE)


def render_page(
    url: str,
    timeout: int = 15,
    cookies: Optional[str] = None,
    proxy: Optional[str] = None,
    wait_ms: int = 600,
) -> Optional[str]:
    """Render halaman dengan Chromium headless lalu kembalikan HTML final.

    Return None jika playwright / chromium tidak tersedia atau gagal.
    Cookie dikirim lewat extra_http_headers agar halaman terautentikasi ikut
    ter-render. Proxy format httpx ('http://127.0.0.1:8080') juga didukung.
    """
    if not is_playwright_available():
        return None
    try:
        from playwright.sync_api import sync_playwright  # type: ignore

        with sync_playwright() as p:
            launch_kwargs = {"headless": True}
            if proxy:
                launch_kwargs["proxy"] = {"server": proxy}
            try:
                browser = p.chromium.launch(**launch_kwargs)
            except Exception:
                return None
            try:
                ctx_kwargs = {}
                if cookies:
                    ctx_kwargs["extra_http_headers"] = {"Cookie": cookies}
                ctx = browser.new_context(**ctx_kwargs)
                page = ctx.new_page()
                page.goto(url, timeout=max(1000, int(timeout * 1000)), wait_until="domcontentloaded")
                try:
                    page.wait_for_load_state("networkidle", timeout=min(3000, max(500, int(timeout * 1000))))
                except Exception:
                    pass
                try:
                    page.wait_for_timeout(max(0, int(wait_ms)))
                except Exception:
                    pass
                html = page.content()
                return html or None
            finally:
                try:
                    browser.close()
                except Exception:
                    pass
    except Exception:
        return None


def confirm_xss_in_browser(url: str, timeout: int = 10, marker: Optional[str] = None) -> Optional[bool]:
    """Return True (tereksekusi), False (tidak), atau None (playwright absen)."""
    if not is_playwright_available():
        return None

    dialogs = []
    try:
        from playwright.sync_api import sync_playwright  # type: ignore

        with sync_playwright() as p:
            try:
                browser = p.chromium.launch(headless=True)
            except Exception:
                # chromium belum di-install
                return None
            page = browser.new_page()
            page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
            try:
                page.goto(url, timeout=timeout * 1000, wait_until="load")
                page.wait_for_timeout(800)
                if marker:
                    found = page.evaluate("(m) => document.documentElement.innerHTML.includes(m)", marker)
                    browser.close()
                    return bool(dialogs or found)
            except Exception:
                pass
            browser.close()
    except Exception:
        return None
    return bool(dialogs)
