"""Health, platform status and capability metadata."""

from __future__ import annotations

from fastapi import APIRouter, Request

from ... import __version__

router = APIRouter(tags=["meta"])


@router.get("/health")
def health(request: Request):
    return {
        "status": "ok",
        "app": request.app.state.settings.app_name,
        "version": __version__,
        "environment": request.app.state.settings.environment,
    }


@router.get("/status")
def status(request: Request):
    """Report configuration state without revealing any secret values."""
    s = request.app.state.settings
    return {
        "version": __version__,
        "environment": s.environment,
        "providers": [
            {
                "id": "gsb",
                "name": "Google Safe Browsing",
                "configured": s.safe_browsing_configured,
                "note": "Requires GSB API key" if not s.safe_browsing_configured else "API key configured",
            },
            {
                "id": "virustotal",
                "name": "VirusTotal",
                "configured": s.virustotal_configured,
                "note": "Requires VirusTotal API key" if not s.virustotal_configured else "API key configured",
            },
            {
                "id": "urlhaus",
                "name": "URLhaus",
                "configured": s.urlhaus_configured,
                "note": (
                    "Auth-Key configured" if s.urlhaus_configured
                    else "Requires a free URLhaus Auth-Key"
                    if s.urlhaus_enabled else "Disabled in configuration"
                ),
            },
        ],
        "features": {
            "network_checks": s.enable_network_checks,
            "store_raw_content": s.store_raw_content,
            "rate_limit_per_minute": s.rate_limit_per_minute,
            "max_url_length": s.max_url_length,
            "max_message_length": s.max_message_length,
        },
        "classification_model": {
            "levels": ["Safe", "Suspicious", "Malicious", "Unknown"],
            "malicious_threshold": 75,
            "suspicious_threshold": 35,
        },
    }
