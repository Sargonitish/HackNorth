"""Threat intelligence feeds (Safe Browsing v5, Web Risk, URLhaus v2) and DNS-pinned SSRF-safe unshortener."""
import asyncio
import base64
from collections import OrderedDict
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import io
import ipaddress
import os
import socket
import time
from urllib.parse import urljoin, urlparse

import httpx

SHORTENER_HOSTS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy",
    "ow.ly", "is.gd", "cutt.ly", "shorturl.at", "rebrand.ly",
}


class _BoundedTTLCache:
    def __init__(self, max_size: int = 1024) -> None:
        self.max_size = max_size
        self._data: OrderedDict[str, tuple[float, object]] = OrderedDict()

    def get(self, key: str):
        item = self._data.get(key)
        if not item:
            return None
        expires_at, val = item
        if time.monotonic() >= expires_at:
            self._data.pop(key, None)
            return None
        self._data.move_to_end(key)
        return val

    def set(self, key: str, val: object, ttl_sec: float) -> None:
        if len(self._data) >= self.max_size:
            self._data.popitem(last=False)
        self._data[key] = (time.monotonic() + max(1.0, ttl_sec), val)


_SB_CACHE = _BoundedTTLCache(1024)
_WR_CACHE = _BoundedTTLCache(1024)
_URLHAUS_URLS: dict[str, datetime] = {}
_URLHAUS_LAST_SYNC: float = 0.0
_URLHAUS_LAST_ERROR: str = ""
_DAILY_BUDGET_DAY: str = ""
_DAILY_BUDGET_COUNT: int = 0


def _consume_daily_budget() -> bool:
    global _DAILY_BUDGET_DAY, _DAILY_BUDGET_COUNT
    cap = int(os.getenv("THREAT_INTEL_DAILY_CAP", "500"))
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if _DAILY_BUDGET_DAY != today:
        _DAILY_BUDGET_DAY = today
        _DAILY_BUDGET_COUNT = 0
    if _DAILY_BUDGET_COUNT >= cap:
        return False
    _DAILY_BUDGET_COUNT += 1
    return True


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.split("%")[0])
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def resolve_and_pin_ip(url: str) -> tuple[str, int, str, str] | None:
    """Validates scheme/port, resolves DNS once, rejects non-public IPs, returns (pinned_ip, port, host_header, sni_host)."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if port not in (80, 443):
        return None
    try:
        infos = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
    except OSError:
        return None
    if not infos:
        return None
    chosen_ip = None
    for info in infos:
        ip_candidate = info[4][0]
        if not _is_public_ip(ip_candidate):
            return None
        if chosen_ip is None:
            chosen_ip = ip_candidate
    if not chosen_ip:
        return None
    host_header = parsed.netloc
    return chosen_ip, port, host_header, parsed.hostname


async def safe_unshorten_async(url: str, max_hops: int = 5, timeout_sec: float = 1.5) -> tuple[str, bool]:
    """Follows up to 5 redirects with DNS-pinned IP connections, ports 80/443 only, HEAD-only, no cookies."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().removeprefix("www.")
    if host not in SHORTENER_HOSTS:
        return url, True

    current = url
    for _ in range(max_hops):
        pinned = resolve_and_pin_ip(current)
        if not pinned:
            return current, False
        pinned_ip, port, host_header, sni_host = pinned
        cur_parsed = urlparse(current)
        ip_literal = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
        path_q = cur_parsed.path or "/"
        if cur_parsed.query:
            path_q = f"{path_q}?{cur_parsed.query}"
        pinned_url = f"{cur_parsed.scheme}://{ip_literal}:{port}{path_q}"
        try:
            async with httpx.AsyncClient(follow_redirects=False, timeout=timeout_sec, cookies=None) as client:
                req = client.build_request(
                    "HEAD",
                    pinned_url,
                    headers={"Host": host_header},
                    extensions={"sni_hostname": sni_host} if cur_parsed.scheme == "https" else {},
                )
                resp = await client.send(req)
                if resp.status_code in (301, 302, 303, 307, 308):
                    loc = resp.headers.get("location")
                    if not loc:
                        return current, True
                    nxt = urljoin(current, loc)
                    if not resolve_and_pin_ip(nxt):
                        return current, False
                    current = nxt
                    continue
                return current, resp.status_code < 400
        except httpx.HTTPError:
            return current, False
    return current, True


def _parse_ttl(raw_ttl: str | None, default_sec: float = 600.0) -> float:
    if not raw_ttl:
        return default_sec
    if raw_ttl.endswith("s"):
        try:
            return min(3600.0, max(60.0, float(raw_ttl[:-1])))
        except ValueError:
            return default_sec
    try:
        dt = datetime.fromisoformat(raw_ttl.replace("Z", "+00:00"))
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        return min(3600.0, max(60.0, delta))
    except ValueError:
        return default_sec


async def check_safe_browsing_v5_async(url: str) -> tuple[bool, bool]:
    """Returns (hit, source_ok)."""
    api_key = os.getenv("SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        return False, False
    digest = hashlib.sha256(url.encode("utf-8")).digest()
    prefix_b64 = base64.b64encode(digest[:4]).decode("ascii")
    cached = _SB_CACHE.get(prefix_b64)
    if cached is not None:
        return bool(cached), True
    if not _consume_daily_budget():
        return False, False
    try:
        async with httpx.AsyncClient(timeout=2.5) as client:
            r = await client.get(
                "https://safebrowsing.googleapis.com/v5/hashes:search",
                params={"key": api_key, "hashPrefixes": prefix_b64},
            )
        if r.status_code == 200:
            data = r.json()
            full_b64 = base64.b64encode(digest).decode("ascii")
            hit = any(fh.get("fullHash") == full_b64 for fh in data.get("fullHashes", []))
            ttl = _parse_ttl(data.get("cacheDuration"), 600.0)
            _SB_CACHE.set(prefix_b64, hit, ttl)
            return hit, True
    except httpx.HTTPError:
        pass
    return False, False


async def check_web_risk_async(url: str) -> tuple[bool, bool]:
    """Optional Google Web Risk API (GET uris:search with x-goog-api-key header). Returns (hit, source_ok)."""
    api_key = os.getenv("GOOGLE_WEB_RISK_API_KEY", "").strip()
    if not api_key:
        return False, False
    key_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()
    cached = _WR_CACHE.get(key_hash)
    if cached is not None:
        return bool(cached), True
    if not _consume_daily_budget():
        return False, False
    try:
        params = [
            ("uri", url),
            ("threatTypes", "MALWARE"),
            ("threatTypes", "SOCIAL_ENGINEERING"),
            ("threatTypes", "UNWANTED_SOFTWARE"),
        ]
        async with httpx.AsyncClient(timeout=2.5) as client:
            r = await client.get(
                "https://webrisk.googleapis.com/v1/uris:search",
                params=params,
                headers={"x-goog-api-key": api_key},
            )
        if r.status_code == 200:
            data = r.json()
            threat = data.get("threat")
            hit = bool(threat and threat.get("threatTypes"))
            ttl = _parse_ttl(threat.get("expireTime") if threat else None, 600.0)
            _WR_CACHE.set(key_hash, hit, ttl)
            return hit, True
    except httpx.HTTPError:
        pass
    return False, False


def check_safe_browsing_v5(url: str) -> bool:
    api_key = os.getenv("SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        return False
    digest = hashlib.sha256(url.encode("utf-8")).digest()
    prefix_b64 = base64.b64encode(digest[:4]).decode("ascii")
    cached = _SB_CACHE.get(prefix_b64)
    return bool(cached) if cached is not None else False


def sync_urlhaus_feed() -> None:
    """Syncs abuse.ch URLhaus v2 recent CSV if URLHAUS_AUTH_KEY is configured, expiring IOCs > 6 months."""
    global _URLHAUS_LAST_SYNC, _URLHAUS_LAST_ERROR
    auth_key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
    if not auth_key:
        return
    now = time.monotonic()
    if _URLHAUS_LAST_SYNC and now - _URLHAUS_LAST_SYNC < 3600:
        return
    try:
        url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv"
        r = httpx.get(url, headers={"Auth-Key": auth_key}, timeout=10.0)
        r.raise_for_status()
        cutoff = datetime.now(timezone.utc) - timedelta(days=180)
        reader = csv.reader(io.StringIO(r.text))
        for row in reader:
            if not row or row[0].startswith("#") or len(row) < 3:
                continue
            ioc_url = row[2].strip()
            if ioc_url:
                _URLHAUS_URLS[ioc_url] = datetime.now(timezone.utc)
        for k in [k for k, ts in _URLHAUS_URLS.items() if ts < cutoff]:
            del _URLHAUS_URLS[k]
        _URLHAUS_LAST_SYNC = now
        _URLHAUS_LAST_ERROR = ""
    except (httpx.HTTPError, ValueError) as exc:
        _URLHAUS_LAST_ERROR = type(exc).__name__


def check_url_reputation(url: str) -> list[str]:
    hits: list[str] = []
    if url in _URLHAUS_URLS:
        hits.append("URLHAUS_HIT")
    if check_safe_browsing_v5(url):
        hits.append("SAFE_BROWSING_V5_HIT")
    return hits


async def check_url_parallel(url: str) -> dict:
    """Runs Safe Browsing v5, optional Web Risk, URLhaus, and DNS-pinned unshortener under a 3.0s budget."""
    checked_sources: list[str] = []
    hits: list[str] = []
    degraded = False

    if url in _URLHAUS_URLS:
        hits.append("URLHAUS_HIT")
    if os.getenv("URLHAUS_AUTH_KEY", "").strip():
        checked_sources.append("urlhaus_v2")

    async def _run():
        return await asyncio.gather(
            safe_unshorten_async(url),
            check_safe_browsing_v5_async(url),
            check_web_risk_async(url),
            return_exceptions=True,
        )

    resolved_url = url
    shortener_unresolved = False
    try:
        unshort_res, sb_res, wr_res = await asyncio.wait_for(_run(), timeout=3.0)
        if isinstance(unshort_res, tuple):
            resolved_url, ok = unshort_res
            if _extract_is_shortener(url):
                checked_sources.append("unshortener")
                if not ok:
                    shortener_unresolved = True
                    degraded = True
        else:
            degraded = True

        if isinstance(sb_res, tuple):
            sb_hit, sb_ok = sb_res
            if sb_ok:
                checked_sources.append("safe_browsing_v5")
                if sb_hit:
                    hits.append("SAFE_BROWSING_V5_HIT")
            elif os.getenv("SAFE_BROWSING_API_KEY", "").strip():
                degraded = True
        else:
            degraded = True

        if isinstance(wr_res, tuple):
            wr_hit, wr_ok = wr_res
            if wr_ok:
                checked_sources.append("google_web_risk")
                if wr_hit:
                    hits.append("WEB_RISK_HIT")
            elif os.getenv("GOOGLE_WEB_RISK_API_KEY", "").strip():
                degraded = True
        else:
            degraded = True
    except asyncio.TimeoutError:
        degraded = True

    if not os.getenv("SAFE_BROWSING_API_KEY", "").strip() and not os.getenv("GOOGLE_WEB_RISK_API_KEY", "").strip():
        degraded = True

    return {
        "hits": hits,
        "resolved_url": resolved_url,
        "shortener_unresolved": shortener_unresolved,
        "checked_sources": checked_sources,
        "degraded": degraded,
    }


def _extract_is_shortener(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower().removeprefix("www.")
    return host in SHORTENER_HOSTS


def health_status() -> dict:
    return {
        "safe_browsing_configured": bool(os.getenv("SAFE_BROWSING_API_KEY", "").strip()),
        "web_risk_configured": bool(os.getenv("GOOGLE_WEB_RISK_API_KEY", "").strip()),
        "urlhaus_configured": bool(os.getenv("URLHAUS_AUTH_KEY", "").strip()),
        "urlhaus_ioc_count": len(_URLHAUS_URLS),
        "urlhaus_last_error": _URLHAUS_LAST_ERROR or None,
    }
