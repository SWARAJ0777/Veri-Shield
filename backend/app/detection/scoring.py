"""Transparent risk scoring, classification and confidence derivation."""

from __future__ import annotations

from .models import Indicator, IntelResult, NetworkResult

MALICIOUS_THRESHOLD = 75
SUSPICIOUS_THRESHOLD = 35


def derive_verdict(
    indicators: list[Indicator],
    intel: list[IntelResult],
    network: NetworkResult | None = None,
    scan_type: str = "url",
) -> dict:
    """Return risk score, classification, confidence and check coverage.

    The score is the sum of the explicit weights of all indicators, capped at
    100. A confirmed critical threat-intel match forces a Malicious verdict,
    independent of heuristic weights.
    """
    risk = int(round(min(100.0, sum(float(i.weight or 0) for i in indicators))))

    confirmed = any(r.status == "match" and r.severity == "critical" for r in intel)
    high_intel = any(r.status == "match" for r in intel)
    checked = [r for r in intel if r.checked]
    unavailable = [r for r in intel if r.status in {"unavailable", "error", "rate_limited"}]

    # A blocked inspection means we deliberately did not fetch the target.
    # Without other strong evidence that is insufficient to call it Safe.
    inspection_blocked = bool(network and network.status == "blocked")

    strong_signals = [i for i in indicators if i.severity in {"high", "critical"}]

    if confirmed or risk >= MALICIOUS_THRESHOLD:
        classification = "Malicious"
    elif risk >= SUSPICIOUS_THRESHOLD:
        classification = "Suspicious"
    elif inspection_blocked:
        classification = "Unknown"
    else:
        evidence_present = bool(indicators) or bool(checked) or bool(
            network and network.status == "ok"
        )
        classification = "Safe" if evidence_present else "Unknown"

    if confirmed or high_intel:
        confidence = "high"
    elif risk >= 60 and len(strong_signals) >= 2:
        confidence = "high"
    elif risk >= SUSPICIOUS_THRESHOLD:
        confidence = "medium" if checked or (network and network.status == "ok") else "low"
    elif risk < 15 and checked and not unavailable:
        confidence = "high"
    elif risk < 15 and network and network.status == "ok":
        confidence = "medium"
    elif risk < 15 and not indicators:
        confidence = "low"
    elif inspection_blocked and classification == "Unknown":
        confidence = "low"
    else:
        confidence = "medium"

    performed = ["URL/domain analysis" if scan_type == "url" else "Message content analysis"]
    performed.extend(f"{r.provider}: {r.status}" for r in checked)
    if network and network.status in {"ok", "blocked"}:
        performed.append("Redirect/transport inspection")

    unavailable_checks = [f"{r.provider}: {r.status}" for r in unavailable]
    unavailable_checks.extend(f"{r.provider}: not_configured" for r in intel if r.status == "not_configured")
    if network and network.status in {"unavailable", "disabled", "skipped"}:
        unavailable_checks.append(f"Redirect/transport inspection: {network.status}")

    return {
        "risk_score": risk,
        "classification": classification,
        "confidence": confidence,
        "checks_performed": performed,
        "checks_unavailable": unavailable_checks,
        "threat_intel_confirmed": confirmed,
    }
