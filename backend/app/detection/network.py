"""SSRF-aware redirect and transport inspection.

Outbound requests are optional, time-boxed and heavily restricted:

* only http/https, only ports 80/443, no embedded credentials;
* localhost / internal suffixes and every non-public (RFC1918, loopback,
  link-local, metadata, multicast, reserved) DNS answer are rejected;
* DNS and the restriction check are repeated on *every* redirect hop;
* the response body is never read and redirects are capped.

This prevents the common SSRF bypasses. It cannot fully eliminate DNS
rebinding between validation and connection; production deployments should
also enforce egress allow-listing at the network layer (see README).
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import httpx

from ..core import cache
from ..core.config import Settings
from .models import NetworkHop, NetworkResult, ParsedUrl

BLOCKED_SUFFIXES = (
    ".localhost", ".local", ".internal", ".home.arpa", ".localdomain",
    ".test", ".invalid", ".example", ".onion",
)
BLOCKED_NAMES = {
    "localhost", "metadata", "metadata.google.internal", "instance-data",
    "instance-data.ec2.internal", "kubernetes.default.svc",
}
USER_AGENT = "PhishGuard-SecurityScanner/1.0 (+https://example.invalid/scanner)"


def _hostname_blocked(host: str) -> str | None:
    h = host.lower().rstrip(".")
    if h in BLOCKED_NAMES:
        return f"Hostname '{h}' is reserved for internal use"
    if any(h.endswith(suffix) for suffix in BLOCKED_SUFFIXES):
        return f"Hostname '{h}' uses an internal-only suffix"
    return None


def validate_target(url: str) -> tuple[str | None, list[str]]:
    """Return (error_message, resolved_public_ips)."""
    try:
        split = urlsplit(url)
    except ValueError as exc:
        return f"Malformed URL: {exc}", []
    if split.scheme not in {"http", "https"}:
        return "Only http and https URLs may be inspected", []
    if split.username or split.password:
        return "URLs containing credentials are not fetched", []
    host = split.hostname or ""
    if not host:
        return "No hostname", []
    try:
        port = split.port
    except ValueError:
        return "Invalid port", []
    if port not in (None, 80, 443):
        return "Non-standard ports are not fetched", []

    blocked = _hostname_blocked(host)
    if blocked:
        return blocked, []

    family_port = port or (443 if split.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, family_port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, ValueError):
        return "DNS resolution failed or host does not exist", []
    ips = sorted({info[4][0] for info in infos if info[4]})
    if not ips:
        return "No DNS records", []

    for ip_text in ips:
        try:
            addr = ipaddress.ip_address(ip_text)
        except ValueError:
            return f"Unparseable DNS answer: {ip_text}", ips
        if not addr.is_global:
            return f"Resolved to a non-public address ({ip_text}); request blocked", ips
    return None, ips


async def inspect_url(
    parsed: ParsedUrl,
    client: httpx.AsyncClient,
    settings: Settings,
) -> NetworkResult:
    """Follow a URL's redirects safely and report transport characteristics."""
    if not settings.enable_network_checks:
        return NetworkResult(status="disabled", detail="Network checks are disabled in configuration")
    if not parsed.valid:
        return NetworkResult(status="skipped", detail="URL is not valid")

    result = NetworkResult(status="ok", initial_url=parsed.url)
    current = parsed.url

    for hop in range(settings.max_redirects + 1):
        error, ips = await asyncio.to_thread(validate_target, current)
        if error:
            result.status = "blocked"
            result.detail = f"Hop {hop}: {error}"
            if not result.resolved_ips:
                result.resolved_ips = ips
            return result
        if hop == 0:
            result.resolved_ips = ips

        try:
            async with client.stream(
                "GET",
                current,
                follow_redirects=False,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
                },
            ) as response:
                location = response.headers.get("location", "")
                result.hops.append(NetworkHop(
                    url=current,
                    status=response.status_code,
                    location=location,
                    server=response.headers.get("server", ""),
                    content_type=response.headers.get("content-type", ""),
                    hsts=bool(response.headers.get("strict-transport-security")),
                ))
                if 300 <= response.status_code < 400 and location:
                    current = urljoin(current, location)
                    result.redirect_count += 1
                    continue

                result.final_url = current
                result.final_scheme = urlsplit(current).scheme
                result.hsts = any(h.hsts for h in result.hops)
                if result.final_scheme == "https":
                    final_split = urlsplit(current)
                    final_host = final_split.hostname or ""
                    final_port = final_split.port or 443
                    _, final_ips = await asyncio.to_thread(validate_target, current)
                    if final_host and final_ips:
                        tls_info = await asyncio.to_thread(
                            _inspect_tls_cert, final_host, final_ips[0], final_port, settings.request_timeout_seconds
                        )
                        result.tls_info = tls_info
                        result.tls_valid = bool(tls_info and tls_info.get("valid"))
                    else:
                        result.tls_valid = True
                else:
                    result.tls_valid = False
                return result
        except httpx.TimeoutException:
            result.status = "unavailable"
            result.detail = "Upstream server timed out"
            return result
        except httpx.ConnectError:
            result.status = "unavailable"
            result.detail = "Could not connect to upstream server"
            return result
        except httpx.SSLError:
            result.status = "unavailable"
            result.detail = "TLS certificate validation failed"
            return result
        except httpx.HTTPError as exc:
            result.status = "unavailable"
            result.detail = f"Network error: {type(exc).__name__}"
            return result

    result.status = "unavailable"
    result.detail = f"Redirect limit ({settings.max_redirects}) exceeded"
    return result


def _inspect_tls_cert(host: str, ip: str, port: int = 443, timeout: float = 3.0) -> dict | None:
    """Inspect TLS certificate metadata using an already-validated public IP."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=min(timeout, 3.0)) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return {"valid": False, "error": "No certificate presented"}
                issuer_parts = dict(x[0] for x in cert.get("issuer", ()) if x)
                subject_parts = dict(x[0] for x in cert.get("subject", ()) if x)
                not_after_raw = cert.get("notAfter", "")
                not_before_raw = cert.get("notBefore", "")
                days_remaining: int | None = None
                if not_after_raw:
                    try:
                        exp = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_remaining = (exp - datetime.now(timezone.utc)).days
                    except ValueError:
                        pass
                sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
                return {
                    "valid": True,
                    "issuer": issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "Unknown",
                    "subject_cn": subject_parts.get("commonName") or host,
                    "not_before": not_before_raw,
                    "not_after": not_after_raw,
                    "days_remaining": days_remaining,
                    "san_count": len(sans),
                }
    except ssl.SSLError as exc:
        return {"valid": False, "error": str(exc.reason or exc)}
    except OSError:
        return None


async def lookup_rdap_age(registrable_domain: str, client: httpx.AsyncClient, timeout: float = 3.5) -> dict | None:
    """Query public RDAP for domain registration date and age in days (cached)."""
    domain = (registrable_domain or "").strip().lower()
    if not domain or "." not in domain:
        return None

    async def _fetch() -> dict | None:
        try:
            resp = await client.get(
                f"https://rdap.org/domain/{domain}",
                timeout=min(timeout, 3.5),
                headers={"Accept": "application/rdap+json, application/json"},
                follow_redirects=True,
            )
            if resp.status_code != 200:
                return None
            data = resp.json()
            reg_date_str = ""
            for ev in data.get("events", []) or []:
                if ev.get("eventAction") in {"registration", "registered"} and ev.get("eventDate"):
                    reg_date_str = str(ev["eventDate"])
                    break
            age_days: int | None = None
            if reg_date_str:
                try:
                    dt = datetime.fromisoformat(reg_date_str.replace("Z", "+00:00"))
                    age_days = max(0, (datetime.now(timezone.utc) - dt).days)
                except ValueError:
                    pass
            registrar = ""
            for ent in data.get("entities", []) or []:
                if "registrar" in (ent.get("roles") or []):
                    vcard = ent.get("vcardArray")
                    if isinstance(vcard, list) and len(vcard) > 1:
                        for item in vcard[1]:
                            if isinstance(item, list) and item[0] == "fn" and len(item) >= 4:
                                registrar = str(item[3])
                                break
                if registrar:
                    break
            return {
                "domain": domain,
                "registered_at": reg_date_str or None,
                "age_days": age_days,
                "registrar": registrar or None,
            }
        except Exception:  # noqa: BLE001
            return None

    return await cache.cached("rdap", domain, _fetch, ttl=3600)
