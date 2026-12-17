"""Threat intelligence feeds (Safe Browsing v5, URLhaus v2) and SSRF-safe URL unshortener."""
import base64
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

_SB_CACHE: dict[str, tuple[float, bool]] = {}
_URLHAUS_URLS: dict[str, datetime] = {}
_URLHAUS_LAST_SYNC: float = 0.0
_URLHAUS_LAST_ERROR: str = ""

SHORTENER_HOSTS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy",
    "ow.ly", "is.gd", "cutt.ly", "shorturl.at", "rebrand.ly",
}


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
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


def _validate_ssrf_host(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    try:
        infos = socket.getaddrinfo(parsed.hostname, None)
    except OSError:
        return False
    if not infos:
        return False
    for info in infos:
        if not _is_public_ip(info[4][0]):
            return False
    return True


def safe_unshorten(url: str, max_hops: int = 3, timeout_sec: float = 3.0) -> str:
    """Follows up to 3 redirects with SSRF validation on every hop and zero body read."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().removeprefix("www.")
    if host not in SHORTENER_HOSTS:
        return url

    current = url
    for _ in range(max_hops):
        if not _validate_ssrf_host(current):
            return current
        try:
            with httpx.Client(follow_redirects=False, timeout=timeout_sec) as client:
                resp = client.head(current)
                if resp.status_code in (301, 302, 303, 307, 308):
                    loc = resp.headers.get("location")
                    if not loc:
                        break
                    current = urljoin(current, loc)
                    continue
                break
        except httpx.HTTPError:
            break
    return current


def check_safe_browsing_v5(url: str) -> bool:
    """Checks URL against Google Safe Browsing v5 SearchHashes using 4-byte SHA-256 prefix."""
    api_key = os.getenv("SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        return False
    digest = hashlib.sha256(url.encode("utf-8")).digest()
    prefix_b64 = base64.b64encode(digest[:4]).decode("ascii")
    now = time.monotonic()
    cached = _SB_CACHE.get(prefix_b64)
    if cached and now < cached[0]:
        return cached[1]
    try:
        r = httpx.get(
            "https://safebrowsing.googleapis.com/v5/hashes:search",
            params={"key": api_key, "hashPrefixes": prefix_b64},
            timeout=3.0,
        )
        if r.status_code == 200:
            data = r.json()
            full_b64 = base64.b64encode(digest).decode("ascii")
            hit = any(fh.get("fullHash") == full_b64 for fh in data.get("fullHashes", []))
            _SB_CACHE[prefix_b64] = (now + 300.0, hit)
            return hit
    except httpx.HTTPError:
        pass
    return False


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


def health_status() -> dict:
    return {
        "safe_browsing_configured": bool(os.getenv("SAFE_BROWSING_API_KEY", "").strip()),
        "urlhaus_configured": bool(os.getenv("URLHAUS_AUTH_KEY", "").strip()),
        "urlhaus_ioc_count": len(_URLHAUS_URLS),
        "urlhaus_last_error": _URLHAUS_LAST_ERROR or None,
    }
