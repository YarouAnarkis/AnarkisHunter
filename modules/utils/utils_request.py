"""
AnarkisHunter — utils_request.py
==================================
Async-first HTTP client menggunakan httpx + asyncio.
Connection pooling, retry dengan exponential backoff, rate-limit handling,
dan sync wrapper untuk backward compatibility dengan modul existing.

Usage standalone:
    python modules/utils/utils_request.py --url http://target.local
"""

import asyncio
import itertools
import random
import time
import sys
import threading
from typing import Optional, Dict, Any, List, Callable, Union
from urllib.parse import urlparse, urljoin

import httpx

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[2]))
from config.settings import (
    DEFAULT_TIMEOUT, DEFAULT_USER_AGENT, DEFAULT_VERIFY_SSL,
    DEFAULT_MAX_RETRIES, DEFAULT_DELAY, DEFAULT_FOLLOW_REDIRECTS, DEFAULT_THREADS,
)


class RequestStats:
    """Real-time request statistics tracker."""

    def __init__(self):
        self._lock = threading.Lock()
        self.total_requests = 0
        self.successful = 0
        self.failed = 0
        self.retries = 0
        self.rate_limited = 0
        self.start_time = time.time()

    def record(self, success: bool = True, retry: bool = False, rate_limited: bool = False):
        with self._lock:
            self.total_requests += 1
            if success:
                self.successful += 1
            else:
                self.failed += 1
            if retry:
                self.retries += 1
            if rate_limited:
                self.rate_limited += 1

    @property
    def elapsed(self) -> float:
        return time.time() - self.start_time

    @property
    def requests_per_sec(self) -> float:
        elapsed = self.elapsed
        return self.total_requests / elapsed if elapsed > 0 else 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_requests": self.total_requests,
            "successful": self.successful,
            "failed": self.failed,
            "retries": self.retries,
            "rate_limited": self.rate_limited,
            "elapsed": round(self.elapsed, 2),
            "requests_per_sec": round(self.requests_per_sec, 2),
        }


# Global stats instance (shared across scan session)
_global_stats = RequestStats()


def get_request_stats() -> RequestStats:
    return _global_stats


def reset_request_stats() -> RequestStats:
    global _global_stats
    _global_stats = RequestStats()
    return _global_stats


# Global HTTP overrides (dipakai oleh --stealth / --header / --cookie-file dari CLI)
_GLOBAL_USER_AGENT: Optional[str] = None
_GLOBAL_HEADERS: Dict[str, str] = {}

# ── Response cache (per-scan) ────────────────────────────────────────────────
_CACHE_ENABLED: bool = False
_CACHE: Dict[Any, "HTTPResponse"] = {}
_CACHE_LOCK = threading.Lock()
_CACHE_MAX = 2048
_CACHE_HITS = 0
_CACHE_MISSES = 0

# ── Adaptive rate limiter ────────────────────────────────────────────────────
_RATE_LOCK = threading.Lock()
_GLOBAL_RPS: float = 0.0          # 0 = tidak dibatasi (kecuali adaptive delay)
_NEXT_ALLOWED: float = 0.0
_ADAPTIVE_EXTRA: float = 0.0      # detik tambahan setelah 429/503

# ── Session refresh callback (auto re-login saat sesi kedaluwarsa) ───────────
_GLOBAL_SESSION_REFRESH: Optional[Callable[[], Optional[str]]] = None
_GLOBAL_VERIFY_SSL: Optional[bool] = None

# ── Proxy rotation & request jitter ─────────────────────────────────────────
_GLOBAL_PROXIES: List[str] = []
_PROXY_CYCLE = itertools.cycle([None])  # diisi ulang oleh configure_http
_GLOBAL_JITTER: float = 0.0               # jeda acak 0..jitter detik per request

# ── curl_cffi impersonation (tembus Cloudflare/WAF yang cek TLS fingerprint) ─
# Contoh: --impersonate chrome  → semua request sync/async lewat curl_cffi
# dengan TLS/HTTP2 fingerprint Chrome. Butuh package `curl_cffi` (opsional).
_GLOBAL_IMPERSONATE: Optional[str] = None


def configure_http(
    user_agent: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    cache: Optional[bool] = None,
    rps: Optional[float] = None,
    session_refresh: Optional[Callable[[], Optional[str]]] = None,
    verify_ssl: Optional[bool] = None,
    proxies: Optional[List[str]] = None,
    jitter: Optional[float] = None,
    impersonate: Optional[str] = None,
) -> None:
    """Set UA / header / cache / rate-limit / refresh callback / proxy / jitter global."""
    global _GLOBAL_USER_AGENT, _CACHE_ENABLED, _GLOBAL_RPS, _GLOBAL_SESSION_REFRESH
    global _GLOBAL_VERIFY_SSL, _GLOBAL_PROXIES, _PROXY_CYCLE, _GLOBAL_JITTER
    global _GLOBAL_IMPERSONATE
    if impersonate is not None:
        _GLOBAL_IMPERSONATE = (impersonate or "").strip() or None
    if user_agent:
        _GLOBAL_USER_AGENT = user_agent
    if headers:
        _GLOBAL_HEADERS.update(headers)
    if cache is not None:
        _CACHE_ENABLED = bool(cache)
    if rps is not None:
        _GLOBAL_RPS = max(0.0, float(rps))
    if session_refresh is not None:
        _GLOBAL_SESSION_REFRESH = session_refresh
    if verify_ssl is not None:
        _GLOBAL_VERIFY_SSL = bool(verify_ssl)
    if proxies is not None:
        clean = [p.strip() for p in proxies if p and p.strip() and not p.strip().startswith("#")]
        _GLOBAL_PROXIES = clean
        _PROXY_CYCLE = itertools.cycle(clean) if clean else itertools.cycle([None])
    if jitter is not None:
        _GLOBAL_JITTER = max(0.0, float(jitter))


def _next_proxy() -> Optional[str]:
    """Proxy berikutnya dari daftar --proxy-file (rotasi per HTTPClient)."""
    if not _GLOBAL_PROXIES:
        return None
    try:
        return next(_PROXY_CYCLE)
    except Exception:
        return None


def clear_cache() -> None:
    """Kosongkan cache respons (dipanggil per target / setelah re-login)."""
    global _CACHE_HITS, _CACHE_MISSES
    with _CACHE_LOCK:
        _CACHE.clear()
        _CACHE_HITS = 0
        _CACHE_MISSES = 0


def get_cache_stats() -> Dict[str, int]:
    with _CACHE_LOCK:
        return {"entries": len(_CACHE), "hits": _CACHE_HITS, "misses": _CACHE_MISSES}


def _throttle() -> None:
    """Rate limiter global (--rps) + adaptive delay setelah 429/503."""
    global _NEXT_ALLOWED
    if _GLOBAL_RPS <= 0 and _ADAPTIVE_EXTRA <= 0:
        return
    with _RATE_LOCK:
        now = time.time()
        wait = _NEXT_ALLOWED - now
        if wait > 0:
            time.sleep(min(wait, 30.0))
            now = time.time()
        interval = (1.0 / _GLOBAL_RPS) if _GLOBAL_RPS > 0 else 0.0
        _NEXT_ALLOWED = max(now, _NEXT_ALLOWED) + interval + _ADAPTIVE_EXTRA


def _note_status(status_code: int) -> None:
    """429/503 → pelan otomatis; sukses → perlahan kembali normal."""
    global _ADAPTIVE_EXTRA
    if status_code in (429, 503):
        _ADAPTIVE_EXTRA = min(_ADAPTIVE_EXTRA + 0.5, 8.0)
    elif _ADAPTIVE_EXTRA > 0:
        _ADAPTIVE_EXTRA = max(0.0, _ADAPTIVE_EXTRA * 0.85 - 0.01)


def _cache_key(method: str, url: str, kwargs: Dict[str, Any]) -> Optional[Any]:
    if method not in ("GET", "HEAD"):
        return None
    if kwargs.get("data") is not None or kwargs.get("json") is not None:
        return None
    # Payload time-based jangan di-cache agar pengukuran waktu tetap valid.
    probe = f"{url} {kwargs.get('params') or ''}".lower()
    if any(k in probe for k in ("sleep", "waitfor", "benchmark", "pg_sleep")):
        return None
    params = kwargs.get("params")
    if isinstance(params, dict):
        params = tuple(sorted((str(k), str(v)) for k, v in params.items()))
    return (method, url, params)


def _parse_cookie_string(cookie_str: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for part in (cookie_str or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _run_sync(coro):
    """Run async coroutine from sync context."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    else:
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, coro).result()


class HTTPResponse:
    """Unified response wrapper compatible with requests-like API."""

    def __init__(self, response: httpx.Response, elapsed: float = 0.0):
        self._response = response
        self.status_code = response.status_code
        self.headers = response.headers
        self.content = response.content
        self.text = response.text
        self.url = str(response.url)
        self.elapsed = type("Elapsed", (), {"total_seconds": lambda s=elapsed: elapsed})()
        cookies = response.cookies
        if not hasattr(cookies, "jar"):
            # curl_cffi Cookies → dict (keys/get/iter konsisten dengan kode lain)
            try:
                cookies = dict(cookies)
            except Exception:
                cookies = {}
        self.cookies = cookies

    def json(self):
        return self._response.json()


class HTTPClient:
    """
    Async-first HTTP client dengan connection pooling.
    Sync methods (get/post/...) wrap async untuk backward compatibility.
    """

    def __init__(
        self,
        timeout: int = DEFAULT_TIMEOUT,
        headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
        proxy: Optional[str] = None,
        user_agent: str = DEFAULT_USER_AGENT,
        verify_ssl: bool = DEFAULT_VERIFY_SSL,
        follow_redirects: bool = DEFAULT_FOLLOW_REDIRECTS,
        delay: float = DEFAULT_DELAY,
        max_retries: int = DEFAULT_MAX_RETRIES,
        threads: int = DEFAULT_THREADS,
        stats: Optional[RequestStats] = None,
    ):
        self.timeout = timeout
        self.delay = delay
        self.max_retries = max_retries
        self.follow_redirects = follow_redirects
        if verify_ssl is DEFAULT_VERIFY_SSL and _GLOBAL_VERIFY_SSL is not None:
            verify_ssl = _GLOBAL_VERIFY_SSL
        self.verify_ssl = verify_ssl
        self.threads = threads
        self.stats = stats or _global_stats

        self.headers = {
            "User-Agent": user_agent if user_agent != DEFAULT_USER_AGENT else (_GLOBAL_USER_AGENT or DEFAULT_USER_AGENT),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "keep-alive",
        }
        if _GLOBAL_HEADERS:
            self.headers.update(_GLOBAL_HEADERS)
        if headers:
            self.headers.update(headers)

        self.cookies = cookies or {}
        # --proxy-file: rotasi proxy per HTTPClient kalau --proxy tidak di-set
        if proxy is None and _GLOBAL_PROXIES:
            proxy = _next_proxy()
        self.proxy = proxy

        self._limits = httpx.Limits(
            max_connections=threads,
            max_keepalive_connections=min(threads, 20),
        )
        self._timeout = httpx.Timeout(float(timeout), connect=float(timeout))
        self._async_client: Optional[httpx.AsyncClient] = None
        self._sync_client: Optional[httpx.Client] = None
        self._sync_lock = threading.Lock()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._closed = False
        # curl_cffi (opsional): dipakai kalau --impersonate di-set
        self.impersonate = _GLOBAL_IMPERSONATE
        self._cffi_sync = None
        self._cffi_async = None

    def _client_kwargs(self) -> Dict[str, Any]:
        kwargs: Dict[str, Any] = {
            "headers": self.headers,
            "cookies": self.cookies,
            "timeout": self._timeout,
            "follow_redirects": self.follow_redirects,
        }
        if self.proxy:
            kwargs["proxy"] = self.proxy
        return kwargs

    def _build_client(self) -> httpx.AsyncClient:
        kwargs = self._client_kwargs()
        kwargs["limits"] = self._limits
        if not self.verify_ssl:
            kwargs["transport"] = httpx.AsyncHTTPTransport(verify=False)
        return httpx.AsyncClient(**kwargs)

    def _build_sync_client(self) -> httpx.Client:
        """Satu httpx.Client sync per HTTPClient → connection pooling nyata."""
        kwargs = self._client_kwargs()
        kwargs["limits"] = self._limits
        if not self.verify_ssl:
            kwargs["verify"] = False
        return httpx.Client(**kwargs)

    def _ensure_sync_client(self) -> httpx.Client:
        if self._sync_client is None or self._sync_client.is_closed:
            self._sync_client = self._build_sync_client()
        return self._sync_client

    # ─── curl_cffi backend (opsional, --impersonate) ─────────────────────────
    def _ensure_cffi_sync(self):
        if self._cffi_sync is None:
            from curl_cffi import requests as cffi_requests  # type: ignore
            sess = cffi_requests.Session(impersonate=self.impersonate or "chrome")
            for k, v in self.headers.items():
                try:
                    sess.headers[k] = v
                except Exception:
                    pass
            self._cffi_sync = sess
        return self._cffi_sync

    async def _ensure_cffi_async(self):
        if self._cffi_async is None:
            from curl_cffi import requests as cffi_requests  # type: ignore
            sess = cffi_requests.AsyncSession(impersonate=self.impersonate or "chrome")
            for k, v in self.headers.items():
                try:
                    sess.headers[k] = v
                except Exception:
                    pass
            self._cffi_async = sess
        return self._cffi_async

    def _cffi_kwargs(self, kwargs: Dict[str, Any]) -> Dict[str, Any]:
        """Terjemahkan kwargs gaya httpx ke curl_cffi.requests."""
        out: Dict[str, Any] = {}
        for k in ("params", "data", "json", "files", "content", "headers", "verify"):
            if kwargs.get(k) is not None:
                out[k] = kwargs[k]
        timeout = kwargs.get("timeout")
        try:
            out["timeout"] = float(timeout) if timeout else float(self.timeout)
        except Exception:
            out["timeout"] = float(self.timeout)
        out["allow_redirects"] = kwargs.get(
            "allow_redirects", kwargs.get("follow_redirects", self.follow_redirects)
        )
        out["verify"] = self.verify_ssl if out.get("verify") is None else out["verify"]
        if self.proxy:
            out["proxies"] = {"http": self.proxy, "https": self.proxy}
        return out

    def _cffi_sync_request(self, method: str, url: str, **kwargs):
        return self._ensure_cffi_sync().request(method, url, **self._cffi_kwargs(kwargs))

    def _sync_request(self, method: str, url: str, **kwargs) -> Optional[HTTPResponse]:
        """Sync request dengan cache, rate-limit, retry/backoff, dan session refresh."""
        global _CACHE_HITS, _CACHE_MISSES
        if self.delay > 0:
            time.sleep(self.delay)
        if _GLOBAL_JITTER > 0:
            time.sleep(random.uniform(0.0, _GLOBAL_JITTER))

        ckey = _cache_key(method, url, kwargs) if _CACHE_ENABLED else None
        if ckey is not None:
            with _CACHE_LOCK:
                hit = _CACHE.get(ckey)
                if hit is not None:
                    _CACHE_HITS += 1
                    return hit

        client = None if self.impersonate else self._ensure_sync_client()
        refreshed = False

        for attempt in range(self.max_retries):
            _throttle()
            start = time.time()
            try:
                if self.impersonate:
                    response = self._cffi_sync_request(method, url, **kwargs)
                else:
                    response = client.request(method, url, **kwargs)
                elapsed = time.time() - start
                _note_status(response.status_code)

                if response.status_code == 429:
                    self.stats.record(success=False, rate_limited=True)
                    time.sleep(min(2 ** (attempt + 1), 30))
                    self.stats.record(retry=True)
                    continue

                self.stats.record(success=True)

                # Auto re-login bila sesi kedaluwarsa (redirect ke halaman login)
                if (_GLOBAL_SESSION_REFRESH is not None and not refreshed and self.cookies):
                    loc = (response.headers.get("location", "") or "").lower()
                    if response.status_code in (401, 403) or (
                        response.status_code in (301, 302, 303, 307, 308)
                        and any(k in loc for k in ("login", "signin", "sign-in", "auth"))
                    ):
                        try:
                            new_cookie = _GLOBAL_SESSION_REFRESH()
                            if new_cookie:
                                refreshed = True
                                self.cookies = _parse_cookie_string(new_cookie)
                                if self.impersonate:
                                    try:
                                        self._cffi_sync.headers["Cookie"] = new_cookie
                                    except Exception:
                                        pass
                                else:
                                    client.headers["Cookie"] = new_cookie
                                self.stats.record(retry=True)
                                continue
                        except Exception:
                            pass

                wrapped = HTTPResponse(response, elapsed)
                if ckey is not None:
                    with _CACHE_LOCK:
                        if len(_CACHE) >= _CACHE_MAX:
                            # buang ~10% entri terlama (FIFO sederhana)
                            for old_key in list(_CACHE.keys())[: _CACHE_MAX // 10]:
                                _CACHE.pop(old_key, None)
                        _CACHE[ckey] = wrapped
                        _CACHE_MISSES += 1
                return wrapped

            except httpx.TimeoutException:
                self.stats.record(success=False)
                if attempt == self.max_retries - 1:
                    return None
                time.sleep(2 ** attempt)
                self.stats.record(retry=True)

            except httpx.ConnectError:
                self.stats.record(success=False)
                if attempt == self.max_retries - 1:
                    return None
                time.sleep(2 ** attempt)
                self.stats.record(retry=True)

            except httpx.HTTPStatusError:
                self.stats.record(success=False)
                return None

            except Exception:
                self.stats.record(success=False)
                if attempt == self.max_retries - 1:
                    return None
                time.sleep(2 ** attempt)
                self.stats.record(retry=True)

        return None

    async def _ensure_client(self) -> httpx.AsyncClient:
        if self._async_client is None or self._closed:
            self._async_client = self._build_client()
            self._closed = False
        return self._async_client

    async def _async_request(
        self,
        method: str,
        url: str,
        **kwargs,
    ) -> Optional[HTTPResponse]:
        if self.delay > 0:
            await asyncio.sleep(self.delay)

        client = None if self.impersonate else await self._ensure_client()

        for attempt in range(self.max_retries):
            start = time.time()
            try:
                if self.impersonate:
                    cffi_client = await self._ensure_cffi_async()
                    response = await cffi_client.request(method, url, **self._cffi_kwargs(kwargs))
                else:
                    response = await client.request(method, url, **kwargs)
                elapsed = time.time() - start

                if response.status_code == 429:
                    self.stats.record(success=False, rate_limited=True)
                    wait = min(2 ** (attempt + 1), 30)
                    await asyncio.sleep(wait)
                    self.stats.record(retry=True)
                    continue

                self.stats.record(success=True)
                return HTTPResponse(response, elapsed)

            except httpx.TimeoutException:
                self.stats.record(success=False)
                if attempt == self.max_retries - 1:
                    return None
                await asyncio.sleep(2 ** attempt)
                self.stats.record(retry=True)

            except httpx.ConnectError:
                self.stats.record(success=False)
                if attempt == self.max_retries - 1:
                    return None
                await asyncio.sleep(2 ** attempt)
                self.stats.record(retry=True)

            except httpx.HTTPStatusError:
                self.stats.record(success=False)
                return None

            except Exception:
                self.stats.record(success=False)
                if attempt == self.max_retries - 1:
                    return None
                await asyncio.sleep(2 ** attempt)
                self.stats.record(retry=True)

        return None

    # ─── Async Methods ───────────────────────────────────────────────────────

    async def aget(self, url: str, params: Optional[Dict] = None, **kwargs) -> Optional[HTTPResponse]:
        return await self._async_request("GET", url, params=params, **kwargs)

    async def apost(
        self, url: str, data: Optional[Dict] = None,
        json: Optional[Dict] = None, **kwargs,
    ) -> Optional[HTTPResponse]:
        req_kwargs = {}
        if data is not None:
            req_kwargs["data"] = data
        if json is not None:
            req_kwargs["json"] = json
        req_kwargs.update(kwargs)
        return await self._async_request("POST", url, **req_kwargs)

    async def aput(self, url: str, data: Optional[Dict] = None, **kwargs) -> Optional[HTTPResponse]:
        return await self._async_request("PUT", url, data=data, **kwargs)

    async def adelete(self, url: str, **kwargs) -> Optional[HTTPResponse]:
        return await self._async_request("DELETE", url, **kwargs)

    async def ahead(self, url: str, **kwargs) -> Optional[HTTPResponse]:
        return await self._async_request("HEAD", url, **kwargs)

    async def aoptions(self, url: str, **kwargs) -> Optional[HTTPResponse]:
        return await self._async_request("OPTIONS", url, **kwargs)

    # Backward-compat aliases
    async def async_get(self, url: str, params: Optional[Dict] = None) -> Optional[HTTPResponse]:
        return await self.aget(url, params=params)

    async def async_post(
        self, url: str, data: Optional[Dict] = None,
        json_data: Optional[Dict] = None,
    ) -> Optional[HTTPResponse]:
        return await self.apost(url, data=data, json=json_data)

    # ─── Sync Methods (backward compatibility) ───────────────────────────────

    def get(self, url: str, params: Optional[Dict] = None, **kwargs) -> Optional[HTTPResponse]:
        return self._sync_request("GET", url, params=params, **kwargs)

    def post(
        self, url: str, data: Optional[Dict] = None,
        json: Optional[Dict] = None, **kwargs,
    ) -> Optional[HTTPResponse]:
        req_kwargs = {}
        if data is not None:
            req_kwargs["data"] = data
        if json is not None:
            req_kwargs["json"] = json
        req_kwargs.update(kwargs)
        return self._sync_request("POST", url, **req_kwargs)

    def put(self, url: str, data: Optional[Dict] = None, **kwargs) -> Optional[HTTPResponse]:
        return self._sync_request("PUT", url, data=data, **kwargs)

    def delete(self, url: str, **kwargs) -> Optional[HTTPResponse]:
        return self._sync_request("DELETE", url, **kwargs)

    def head(self, url: str, **kwargs) -> Optional[HTTPResponse]:
        return self._sync_request("HEAD", url, **kwargs)

    def options(self, url: str, **kwargs) -> Optional[HTTPResponse]:
        return self._sync_request("OPTIONS", url, **kwargs)

    def request(self, method: str, url: str, **kwargs) -> Optional[HTTPResponse]:
        return self._sync_request(method.upper(), url, **kwargs)

    async def aclose(self):
        if self._cffi_async is not None:
            try:
                res = self._cffi_async.close()
                if hasattr(res, "__await__"):
                    await res
            except Exception:
                pass
            self._cffi_async = None
        if self._async_client and not self._closed:
            await self._async_client.aclose()
            self._async_client = None
            self._closed = True

    def close(self):
        with self._sync_lock:
            if self._cffi_sync is not None:
                try:
                    self._cffi_sync.close()
                except Exception:
                    pass
                self._cffi_sync = None
            if self._sync_client is not None and not self._sync_client.is_closed:
                try:
                    self._sync_client.close()
                except Exception:
                    pass
            self._sync_client = None
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            # Tidak ada loop aktif → aman aclose via asyncio.run
            if self._async_client is not None:
                try:
                    asyncio.run(self.aclose())
                except Exception:
                    pass

    async def __aenter__(self):
        await self._ensure_client()
        return self

    async def __aexit__(self, *args):
        await self.aclose()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


async def async_batch_request(
    urls: List[str],
    client: HTTPClient,
    method: str = "GET",
    semaphore_limit: int = 20,
    callback: Optional[Callable[[str, Optional[HTTPResponse]], Any]] = None,
) -> List[Dict[str, Any]]:
    """
    Batch async HTTP requests dengan semaphore untuk kontrol concurrency.
    """
    semaphore = asyncio.Semaphore(semaphore_limit)

    async def _fetch(url: str) -> Dict[str, Any]:
        async with semaphore:
            if method.upper() == "GET":
                resp = await client.aget(url)
            elif method.upper() == "HEAD":
                resp = await client.ahead(url)
            else:
                resp = await client._async_request(method.upper(), url)

            if callback:
                result = callback(url, resp)
                if result is not None:
                    return result

            if resp:
                return {
                    "url": url,
                    "status_code": resp.status_code,
                    "content_length": len(resp.content),
                    "headers": dict(resp.headers),
                    "body": resp.text[:2000],
                }
            return {"url": url, "status_code": None, "error": "Connection failed"}

    tasks = [_fetch(url) for url in urls]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    return [r for r in results if isinstance(r, dict)]


async def async_batch_get(
    urls: List[str],
    client: HTTPClient,
    semaphore_limit: int = 20,
) -> List[Dict[str, Any]]:
    """Backward-compatible batch GET."""
    return await async_batch_request(urls, client, "GET", semaphore_limit)


def normalize_url(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    return url.rstrip("/")


def extract_base_url(url: str) -> str:
    parsed = urlparse(normalize_url(url))
    return f"{parsed.scheme}://{parsed.netloc}"


def build_url(base: str, path: str) -> str:
    return urljoin(normalize_url(base), path)


def get_domain(url: str) -> str:
    parsed = urlparse(normalize_url(url))
    return parsed.netloc


def is_same_domain(url1: str, url2: str) -> bool:
    return get_domain(url1) == get_domain(url2)


if __name__ == "__main__":
    import argparse
    from rich.console import Console
    from rich.table import Table

    console = Console()
    parser = argparse.ArgumentParser(description="HTTP Client Test")
    parser.add_argument("--url", required=True, help="Target URL")
    parser.add_argument("--method", default="GET", help="HTTP Method")
    parser.add_argument("--timeout", type=int, default=10)
    parser.add_argument("--threads", type=int, default=10)
    args = parser.parse_args()

    url = normalize_url(args.url)
    console.print(f"\n[cyan]Testing HTTP Client → [bold]{url}[/bold][/cyan]\n")

    reset_request_stats()
    with HTTPClient(timeout=args.timeout, threads=args.threads) as client:
        resp = client.get(url)
        if resp:
            table = Table(title="Response Info", border_style="green")
            table.add_column("Field", style="cyan")
            table.add_column("Value", style="white")
            table.add_row("Status Code", str(resp.status_code))
            table.add_row("Content-Type", resp.headers.get("Content-Type", "N/A"))
            table.add_row("Content-Length", str(len(resp.content)))
            table.add_row("Final URL", resp.url)
            stats = get_request_stats().to_dict()
            table.add_row("Requests/sec", str(stats["requests_per_sec"]))
            console.print(table)
        else:
            console.print("[red]Connection failed[/red]")
