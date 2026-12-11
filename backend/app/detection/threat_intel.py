"""Threat-intelligence integrations.

Each provider reports an explicit status. A failed or unconfigured provider
is reported as such and never as a clean result. Only providers with a
confirmed database match produce an intel-sourced indicator.
"""

from __future__ import annotations

import asyncio
import base64
from typing import Any

import httpx

from ..core import cache
from ..core.config import Settings
from .models import IntelResult

GSB_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
VT_ENDPOINT = "https://www.virustotal.com/api/v3/urls"
URLHAUS_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"


def _unavailable(provider: str, exc: Exception) -> IntelResult:
    return IntelResult(
        provider=provider,
        status="unavailable",
        detail=f"Check failed ({type(exc).__name__}); result not available",
    )


async def _check_safe_browsing(url: str, client: httpx.AsyncClient, settings: Settings) -> IntelResult:
    provider = "Google Safe Browsing"
    if not settings.safe_browsing_configured:
        return IntelResult(provider=provider, status="not_configured", detail="No API key configured on the server")

    payload: dict[str, Any] = {
        "client": {"clientId": "phishguard", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        response = await client.post(GSB_ENDPOINT, params={"key": settings.google_safe_browsing_key}, json=payload)
        if response.status_code == 429:
            return IntelResult(provider=provider, status="rate_limited", detail="Provider rate limit reached", http_status=429)
        if response.status_code >= 400:
            return IntelResult(provider=provider, status="unavailable", detail=f"Provider returned HTTP {response.status_code}", http_status=response.status_code)
        matches = response.json().get("matches", [])
        if matches:
            types = sorted({m.get("threatType", "UNKNOWN") for m in matches})
            return IntelResult(
                provider=provider, status="match", checked=True,
                detail=f"Flagged as {', '.join(types)}",
                severity="critical", evidence=", ".join(types), http_status=200,
            )
        return IntelResult(provider=provider, status="no_match", checked=True, detail="Not found in Safe Browsing lists", http_status=200)
    except Exception as exc:  # noqa: BLE001 - graceful degradation is required
        return _unavailable(provider, exc)


async def _check_virustotal(url: str, client: httpx.AsyncClient, settings: Settings) -> IntelResult:
    provider = "VirusTotal"
    if not settings.virustotal_configured:
        return IntelResult(provider=provider, status="not_configured", detail="No API key configured on the server")

    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    try:
        response = await client.get(
            f"{VT_ENDPOINT}/{url_id}",
            headers={"x-apikey": settings.virustotal_api_key, "Accept": "application/json"},
        )
        if response.status_code == 429:
            return IntelResult(provider=provider, status="rate_limited", detail="Provider rate limit reached", http_status=429)
        if response.status_code == 404:
            return IntelResult(provider=provider, status="no_match", checked=True, detail="URL not present in VirusTotal dataset", http_status=404)
        if response.status_code >= 400:
            return IntelResult(provider=provider, status="unavailable", detail=f"Provider returned HTTP {response.status_code}", http_status=response.status_code)

        attributes = response.json().get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {}) or {}
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        total = sum(int(v or 0) for v in stats.values())
        engines = attributes.get("last_analysis_results", {}) or {}
        flagged = [name for name, r in engines.items() if r.get("category") == "malicious"]
        evidence = f"{malicious}/{total} engines malicious"
        if flagged:
            evidence += "; " + ", ".join(flagged[:4])

        if malicious > 0:
            return IntelResult(
                provider=provider, status="match", checked=True,
                detail=evidence, severity="critical" if malicious >= 3 else "high",
                evidence=evidence, http_status=200,
            )
        if suspicious > 0:
            return IntelResult(provider=provider, status="no_match", checked=True, detail=f"{suspicious}/{total} engines suspicious; no malicious verdict", evidence=evidence, http_status=200)
        return IntelResult(provider=provider, status="no_match", checked=True, detail=f"No engine flagged this URL ({total} engines)", http_status=200)
    except Exception as exc:  # noqa: BLE001
        return _unavailable(provider, exc)


async def _check_urlhaus(url: str, client: httpx.AsyncClient, settings: Settings) -> IntelResult:
    provider = "URLhaus"
    if not settings.urlhaus_enabled:
        return IntelResult(provider=provider, status="not_configured", detail="Provider disabled in configuration")
    if not getattr(settings, "urlhaus_auth_key", "").strip():
        return IntelResult(provider=provider, status="not_configured", detail="No URLhaus Auth-Key configured on the server")
    try:
        response = await client.post(
            URLHAUS_ENDPOINT,
            data={"url": url},
            headers={"Auth-Key": settings.urlhaus_auth_key.strip(), "Accept": "application/json"},
        )
        if response.status_code in (401, 403):
            return IntelResult(provider=provider, status="unavailable", detail="Auth-Key rejected by provider", http_status=response.status_code)
        if response.status_code == 429:
            return IntelResult(provider=provider, status="rate_limited", detail="Provider rate limit reached", http_status=429)
        if response.status_code >= 400:
            return IntelResult(provider=provider, status="unavailable", detail=f"Provider returned HTTP {response.status_code}", http_status=response.status_code)
        body = response.json()
        status = body.get("query_status", "")
        if status in {"ok", "url_haus_known_url"}:
            threat = body.get("threat", "unknown")
            return IntelResult(
                provider=provider, status="match", checked=True,
                detail=f"Listed as {threat}", severity="critical",
                evidence=f"threat={threat}; status={status}", http_status=200,
            )
        if status == "no_results":
            return IntelResult(provider=provider, status="no_match", checked=True, detail="Not found in URLhaus database", http_status=200)
        return IntelResult(provider=provider, status="unavailable", detail=f"Unexpected provider response ({status})", http_status=200)
    except Exception as exc:  # noqa: BLE001
        return _unavailable(provider, exc)


async def check_all(url: str, client: httpx.AsyncClient, settings: Settings) -> list[IntelResult]:
    """Run all configured provider checks concurrently with short caching."""
    async def run(provider: str, fn) -> IntelResult:
        key = cache.cache_key(provider, url)
        was_cached = cache.get(key) is not None

        async def producer() -> IntelResult:
            return await fn(url, client, settings)

        result = await cache.cached(provider, url, producer)
        result.cached = was_cached
        return result

    results = await asyncio.gather(
        run("gsb", _check_safe_browsing),
        run("virustotal", _check_virustotal),
        run("urlhaus", _check_urlhaus),
        return_exceptions=True,
    )
    out: list[IntelResult] = []
    for provider, item in zip(("gsb", "virustotal", "urlhaus"), results):
        if isinstance(item, BaseException):
            out.append(IntelResult(provider=provider, status="unavailable", detail=f"Check failed ({type(item).__name__})"))
        else:
            out.append(item)
    return out
