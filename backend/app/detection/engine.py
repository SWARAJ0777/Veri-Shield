"""Scan orchestration: analysis → intelligence → scoring → structured report."""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from datetime import datetime, timezone

import httpx

from ..core.config import Settings
from . import threat_intel
from .message_analysis import (
    analyze_email_headers,
    analyze_message,
    extract_highlight_spans,
    message_preview,
)
from .models import Indicator, IntelResult, NetworkResult
from .network import inspect_url, lookup_rdap_age
from .scoring import derive_verdict
from .url_analysis import analyze_url, parse_url

DISCLAIMER = (
    "This result is an evidence-based estimate, not a guarantee. 'Safe' means no "
    "significant threat indicators were detected by the checks that could be performed; "
    "it does not prove that a site or message is harmless."
)
INTEL_PROMPT = "Confirm important messages through an official channel before acting."
REPORT_VERSION = "1.0"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def _intel_indicators(results: list[IntelResult]) -> list[Indicator]:
    indicators: list[Indicator] = []
    for result in results:
        if result.status != "match":
            continue
        indicators.append(Indicator(
            id=f"intel.{result.provider.lower().replace(' ', '_')}",
            title=f"Confirmed by {result.provider}",
            description=f"Threat intelligence provider {result.provider} reported a confirmed match. {result.detail}",
            severity=result.severity,
            source="intel",
            evidence=result.evidence or result.detail,
        ))
    return indicators


def _network_indicators(result: NetworkResult | None, initial_host: str = "") -> list[Indicator]:
    if not result:
        return []
    out: list[Indicator] = []
    if result.status == "blocked":
        out.append(Indicator(
            id="network.blocked",
            title="Outbound inspection was not completed",
            description="The scanner did not connect to this destination. See the evidence for the exact reason (for example a non-public address or failed DNS).",
            severity="info", source="network", evidence=result.detail, weight=0.0,
        ))
    if result.redirect_count > 0:
        final_host = (result.final_url or "").split("://")[-1].split("/")[0].split(":")[0].lower()
        if final_host and final_host != initial_host.lower():
            out.append(Indicator(
                id="network.cross_domain_redirect",
                title="Redirect to a different domain",
                description="The URL redirects across domains, which is common in phishing chains that show a benign first hop.",
                severity="medium", source="network",
                evidence=f"{initial_host} → {final_host} ({result.redirect_count} hop(s))",
                weight=12.0,
            ))
    if result.final_scheme == "http" and "https://" in result.initial_url:
        out.append(Indicator(
            id="network.tls_downgrade",
            title="HTTPS downgraded during redirect",
            description="The redirect chain ends on plain HTTP, exposing any submitted data to interception.",
            severity="high", source="network", evidence=result.final_url, weight=25.0,
        ))
    if result.tls_info and result.tls_info.get("valid") is False:
        out.append(Indicator(
            id="network.tls_cert_invalid",
            title="Invalid or untrusted TLS certificate",
            description="The server's TLS certificate failed validation, which can indicate misconfiguration or an untrusted host.",
            severity="high", source="network",
            evidence=str(result.tls_info.get("error", "TLS validation failed")),
            weight=26.0,
        ))
    elif result.tls_info and isinstance(result.tls_info.get("days_remaining"), int):
        days = int(result.tls_info["days_remaining"])
        if 0 <= days <= 14:
            out.append(Indicator(
                id="network.tls_expiring_soon",
                title="TLS certificate expires very soon",
                description=f"The site's TLS certificate expires in {days} day(s).",
                severity="low", source="network",
                evidence=f"issuer={result.tls_info.get('issuer', 'Unknown')}, days_remaining={days}",
                weight=5.0,
            ))
    if result.rdap_info and isinstance(result.rdap_info.get("age_days"), int):
        age = int(result.rdap_info["age_days"])
        if age <= 30:
            out.append(Indicator(
                id="network.newly_registered_domain",
                title=f"Newly registered domain ({age} day(s) old)",
                description="Domains registered within the last 30 days are heavily over-represented in phishing campaigns.",
                severity="high", source="network",
                evidence=f"domain={result.rdap_info.get('domain')}, age_days={age}, registrar={result.rdap_info.get('registrar') or 'unknown'}",
                weight=28.0,
            ))
        elif age <= 90:
            out.append(Indicator(
                id="network.young_domain",
                title=f"Recently registered domain ({age} days old)",
                description="The domain is less than 90 days old; verify ownership before trusting it.",
                severity="medium", source="network",
                evidence=f"domain={result.rdap_info.get('domain')}, age_days={age}",
                weight=14.0,
            ))
    return out


def _recommendations(classification: str, indicators: list[Indicator]) -> list[str]:
    ids = {i.id for i in indicators}
    base: list[str]
    if classification == "Malicious":
        base = [
            "Do not open the link, download attachments or enter any information.",
            "Close the page/message and report it to the organisation being impersonated and to your provider.",
            "If you already entered credentials or payment details, change them now and enable multi-factor authentication.",
        ]
    elif classification == "Suspicious":
        base = [
            "Verify the sender through an official phone number or website before clicking anything.",
            "Navigate to the service by typing its known address yourself instead of using the supplied link.",
            "Never provide passwords, one-time codes or payment details in response to an unsolicited message.",
        ]
    elif classification == "Unknown":
        base = [
            "There was not enough evidence to judge this content. Treat it cautiously until you can verify the source.",
            INTEL_PROMPT,
        ]
    else:
        base = [
            "No significant threat indicators were detected by the checks that ran, but no scan can prove safety.",
            "Keep your browser and operating system updated and use multi-factor authentication on important accounts.",
        ]

    extra: list[str] = []
    if any(i.startswith("msg.credential_request") for i in ids):
        extra.append("Legitimate organisations do not ask for passwords or OTPs by message — do not reply with them.")
    if any(i.startswith("msg.financial_request") or i.startswith("msg.too_good_to_be_true") for i in ids):
        extra.append("Do not send money, gift cards or cryptocurrency based on an unsolicited request.")
    if "url.shortener" in ids or "msg.shortened_link" in ids:
        extra.append("A shortened link hides the real destination — expand and check it before clicking.")
    return base + extra


def _build_explanation(
    classification: str,
    indicators: list[Indicator],
    intel: list[IntelResult],
    verdict: dict,
) -> str:
    parts: list[str] = []
    if classification == "Malicious":
        parts.append("The content was classified as malicious because of strong or independently confirmed evidence.")
    elif classification == "Suspicious":
        parts.append("The content was classified as suspicious because several risk indicators were present, but no provider confirmed a known threat.")
    elif classification == "Unknown":
        parts.append("The content could not be classified with confidence because too few checks produced usable evidence.")
    else:
        parts.append("No significant threat indicators were detected by the checks that could be performed.")

    meaningful = [i for i in indicators if i.severity != "info"]
    if meaningful:
        titles = ", ".join(i.title.lower() for i in meaningful[:3])
        parts.append(f"Main signals: {titles}.")
    else:
        parts.append("No heuristic warning patterns matched.")

    confirmed = [r.provider for r in intel if r.status == "match"]
    if confirmed:
        parts.append(f"Confirmed by: {', '.join(confirmed)}.")
    else:
        parts.append("No threat-intelligence provider confirmed a known threat.")

    unavailable = verdict.get("checks_unavailable") or []
    if unavailable:
        parts.append(f"Unavailable checks were not treated as clean results: {'; '.join(unavailable[:4])}.")

    parts.append(DISCLAIMER)
    return " ".join(parts)


def _report_base(scan_type: str, raw: str, settings: Settings) -> dict:
    stored = raw if settings.store_raw_content else ""
    return {
        "id": str(uuid.uuid4()),
        "report_version": REPORT_VERSION,
        "scan_type": scan_type,
        "input_value": stored,
        "input_preview": raw if scan_type == "url" else message_preview(raw),
        "input_hash": _hash(raw),
        "created_at": _now(),
        "disclaimer": DISCLAIMER,
    }


def _finish(
    report: dict,
    indicators: list[Indicator],
    intel: list[IntelResult],
    network: NetworkResult | None,
) -> dict:
    verdict = derive_verdict(indicators, intel, network, scan_type=str(report.get("scan_type", "url")))
    report.update(verdict)
    report["indicators"] = sorted(
        (i.to_dict() for i in indicators),
        key=lambda d: -float(d.get("weight") or 0),
    )
    report["threat_intel"] = [r.to_dict() for r in intel]
    report["network"] = network.to_dict() if network else None
    report["recommendations"] = _recommendations(verdict["classification"], indicators)
    report["explanation"] = _build_explanation(verdict["classification"], indicators, intel, verdict)
    return report


async def scan_url(raw: str, client: httpx.AsyncClient, settings: Settings) -> dict:
    report = _report_base("url", raw, settings)
    parsed = parse_url(raw)
    indicators = analyze_url(parsed)
    report["target"] = parsed.to_dict()

    if parsed.valid:
        rdap_task = (
            lookup_rdap_age(parsed.registrable_domain, client, settings.request_timeout_seconds)
            if settings.enable_network_checks and not parsed.is_ip and parsed.registrable_domain
            else asyncio.sleep(0, result=None)
        )
        network, intel, rdap_info = await asyncio.gather(
            inspect_url(parsed, client, settings),
            threat_intel.check_all(parsed.url, client, settings),
            rdap_task,
        )
        if rdap_info:
            network.rdap_info = rdap_info
        indicators.extend(_network_indicators(network, parsed.host_ascii))
        for result in intel:
            result.target = parsed.url
    else:
        network = NetworkResult(status="skipped", detail="URL is not valid")
        intel = []

    indicators.extend(_intel_indicators(intel))
    report["link_findings"] = []
    report["message"] = None
    return _finish(report, indicators, intel, network)


async def scan_message(raw: str, client: httpx.AsyncClient, settings: Settings) -> dict:
    from .url_analysis import extract_urls

    report = _report_base("message", raw, settings)
    urls = extract_urls(raw, settings.max_links_per_message)
    indicators = analyze_message(raw, urls)
    header_indicators, email_headers = analyze_email_headers(raw)
    indicators.extend(header_indicators)
    link_findings: list[dict] = []
    network: NetworkResult | None = None
    intel: list[IntelResult] = []

    unique: list = []
    seen_hosts: set[str] = set()
    for url in urls:
        parsed = parse_url(url)
        host = parsed.host_ascii or url
        if host in seen_hosts:
            continue
        seen_hosts.add(host)
        unique.append(parsed)

    for index, parsed in enumerate(unique):
        link_indicators = analyze_url(parsed)
        scale = [0.5, 0.35, 0.25, 0.15, 0.1][min(index, 4)]
        for indicator in link_indicators:
            indicator.weight = float(indicator.weight or 0) * scale
            indicator.id = f"link{index + 1}.{indicator.id}"
            indicator.evidence = f"{parsed.url}: {indicator.evidence}" if indicator.evidence else parsed.url
        indicators.extend(link_indicators)
        link_findings.append({
            "url": parsed.url,
            "domain": parsed.registrable_domain,
            "host": parsed.host_ascii,
            "indicators": [i.to_dict() for i in link_indicators],
        })

    if unique:
        network = await inspect_url(unique[0], client, settings)
        indicators.extend(_network_indicators(network, unique[0].host_ascii))
        checked_urls = unique[:3]
        intel_lists = await asyncio.gather(
            *(threat_intel.check_all(p.url, client, settings) for p in checked_urls)
        )
        for parsed, results in zip(checked_urls, intel_lists):
            for result in results:
                result.target = parsed.url
                intel.append(result)
        indicators.extend(_intel_indicators(intel))
    else:
        network = NetworkResult(status="skipped", detail="No links found in message")

    report["target"] = None
    report["message"] = {
        "length": len(raw),
        "extracted_urls": urls,
        "link_findings": link_findings,
        "email_headers": email_headers,
        "highlights": extract_highlight_spans(raw),
    }
    report["link_findings"] = link_findings
    return _finish(report, indicators, intel, network)
