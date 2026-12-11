"""Heuristic analysis of SMS / email / chat text.

The analyser looks for *communication patterns* used in scams. It never
decides that a message is safe merely because no pattern matched.
"""

from __future__ import annotations

import re

from .models import Indicator
from .url_analysis import parse_url, split_registrable

URGENCY = [
    "urgent", "immediately", "act now", "right away", "asap", "24 hours", "48 hours",
    "expires", "expire", "final notice", "last chance", "time limit", "limited time",
    "suspended", "will be closed", "will be terminated", "today only", "deadline",
]
CREDENTIAL = [
    "verify your account", "confirm your identity", "confirm your account",
    "enter your password", "enter your pin", "your password", "account password",
    "login details", "log in details", "credentials", "social security", "ssn",
    "bank account number", "one-time code", "otp", "verification code", "security code",
    "reset your password", "update your payment details", "confirm your payment",
]
FINANCIAL = [
    "wire transfer", "bank transfer", "gift card", "western union", "moneygram",
    "bitcoin", "crypto", "wallet address", "send money", "pay now", "payment required",
    "processing fee", "advance fee", "invoice", "direct debit", "refund",
]
PRIZE = [
    "you have won", "you won", "congratulations", "lottery", "cash prize", "prize money",
    "inheritance", "million dollars", "million rupees", "unclaimed", "billion", "reward",
    "free gift", "claim your", "lucky winner", "airtickets",
]
THREAT = [
    "legal action", "lawsuit", "arrest", "police", "criminal charges", "court",
    "permanent suspension", "account will be deleted", "report you", "penalty",
]
IMPERSONATION = [
    "customer support", "customer service", "security team", "from the bank",
    "tech support", "help desk", "official team", "account department", "billing department",
]
GENERIC_GREETING = ["dear user", "dear customer", "valued customer", "dear account holder", "dear friend"]
SECRECY = ["do not tell anyone", "keep this confidential", "do not share", "between us", "discreet"]
OBFUSCATION_MARKERS = ["hxxp", "[.]", "(.)", "{.}", "paypa1", "g00gle", "micros0ft", "app1e"]


def _redact(text: str, limit: int = 160) -> str:
    """Short, privacy-friendly snippet: strip emails, phones and long numbers."""
    cleaned = re.sub(r"[\w.+-]+@[\w.-]+\.[a-z]{2,}", "[email]", text, flags=re.I)
    cleaned = re.sub(r"\+?\d[\d\s-]{7,}\d", "[number]", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > limit:
        return cleaned[:limit].rstrip() + "…"
    return cleaned


def _matches_any(text: str, phrases: list[str]) -> list[str]:
    matched: list[str] = []
    for phrase in phrases:
        if " " not in phrase and len(phrase) <= 7:
            if re.search(rf"(?<![a-z0-9]){re.escape(phrase)}(?![a-z0-9])", text):
                matched.append(phrase)
        elif phrase in text:
            matched.append(phrase)
    return matched


_RE_EMAIL_ADDR = re.compile(r"([a-zA-Z0-9_.+-]+@([a-zA-Z0-9-]+\.[a-zA-Z0-9.-]+))")
_RE_HEADER_LINE = re.compile(r"^(From|Reply-To|Return-Path|Authentication-Results|Received-SPF|Subject):\s*(.+)$", re.I | re.M)


def analyze_email_headers(text: str) -> tuple[list[Indicator], dict | None]:
    """Detect and analyse email authentication headers and sender mismatches if present."""
    matches = _RE_HEADER_LINE.findall(text)
    if len(matches) < 2 and not re.search(r"^(From|Authentication-Results):\s", text, re.I | re.M):
        return [], None

    headers: dict[str, str] = {}
    for name, value in matches:
        key = name.lower()
        if key not in headers:
            headers[key] = value.strip()

    from_raw = headers.get("from", "")
    reply_to_raw = headers.get("reply-to", "")
    return_path_raw = headers.get("return-path", "")
    auth_raw = f"{headers.get('authentication-results', '')} {headers.get('received-spf', '')}".lower()

    def _extract_domain(raw: str) -> str:
        m = _RE_EMAIL_ADDR.search(raw)
        return m.group(2).lower().rstrip(".") if m else ""

    from_domain = _extract_domain(from_raw)
    reply_domain = _extract_domain(reply_to_raw)
    return_domain = _extract_domain(return_path_raw)

    spf_status = "fail" if re.search(r"\bspf=(fail|softfail|temperror|permerror)\b", auth_raw) else ("pass" if "spf=pass" in auth_raw else "unknown")
    dkim_status = "fail" if re.search(r"\bdkim=(fail|temperror|permerror)\b", auth_raw) else ("pass" if "dkim=pass" in auth_raw else "unknown")
    dmarc_status = "fail" if re.search(r"\bdmarc=(fail|temperror|permerror)\b", auth_raw) else ("pass" if "dmarc=pass" in auth_raw else "unknown")

    indicators: list[Indicator] = []

    failed_auth = [name for name, st in (("SPF", spf_status), ("DKIM", dkim_status), ("DMARC", dmarc_status)) if st == "fail"]
    if failed_auth:
        indicators.append(Indicator(
            id="msg.email_auth_fail",
            title=f"Email authentication failed ({', '.join(failed_auth)})",
            description="One or more email authentication checks (SPF/DKIM/DMARC) failed, indicating the sender address may be forged.",
            severity="high",
            source="heuristic",
            evidence=", ".join(f"{n}=fail" for n in failed_auth),
            weight=30.0,
        ))

    if from_domain and reply_domain and from_domain != reply_domain:
        indicators.append(Indicator(
            id="msg.reply_to_mismatch",
            title="From and Reply-To domains differ",
            description=f"The email appears to be from '{from_domain}' but replies are routed to '{reply_domain}'.",
            severity="medium",
            source="heuristic",
            evidence=f"from={from_domain}, reply-to={reply_domain}",
            weight=18.0,
        ))
    elif from_domain and return_domain and from_domain != return_domain:
        indicators.append(Indicator(
            id="msg.return_path_mismatch",
            title="From and Return-Path domains differ",
            description=f"The visible From domain ('{from_domain}') does not match the Return-Path domain ('{return_domain}').",
            severity="low",
            source="heuristic",
            evidence=f"from={from_domain}, return-path={return_domain}",
            weight=8.0,
        ))

    if from_raw and from_domain:
        display_part = from_raw.split("<")[0].lower()
        from_reg, _, _ = split_registrable(from_domain)
        from .url_analysis import BRANDS
        for brand, legit_domain in BRANDS.items():
            if brand in display_part and from_reg != legit_domain and not from_reg.endswith("." + legit_domain):
                indicators.append(Indicator(
                    id="msg.display_name_spoof",
                    title=f"Sender display name impersonates {brand.title()}",
                    description=f"The sender's display name references '{brand}' but the actual email domain is '{from_domain}'.",
                    severity="high",
                    source="heuristic",
                    evidence=f"from={_redact(from_raw, 100)}",
                    weight=32.0,
                ))
                break

    summary = {
        "detected": True,
        "from_domain": from_domain or None,
        "reply_to_domain": reply_domain or None,
        "return_path_domain": return_domain or None,
        "spf": spf_status,
        "dkim": dkim_status,
        "dmarc": dmarc_status,
        "subject": _redact(headers["subject"], 120) if "subject" in headers else None,
    }
    return indicators, summary


def analyze_message(text: str, urls: list[str]) -> list[Indicator]:
    lower = text.lower()
    out: list[Indicator] = []

    urgency = _matches_any(lower, URGENCY)
    if len(urgency) >= 2:
        out.append(Indicator(
            id="msg.urgency",
            title="Strong urgency pressure",
            description="Multiple urgency or deadline phrases are used to rush the reader into acting without checking.",
            severity="medium", source="heuristic",
            evidence=", ".join(urgency[:6]), weight=14.0,
        ))
    elif urgency:
        out.append(Indicator(
            id="msg.urgency",
            title="Urgency language",
            description="The message uses a deadline or urgency phrase. Verify the claim through an official channel.",
            severity="low", source="heuristic", evidence=", ".join(urgency[:4]), weight=5.0,
        ))

    credential = _matches_any(lower, CREDENTIAL)
    if credential:
        out.append(Indicator(
            id="msg.credential_request",
            title="Requests credentials or identity data",
            description="The text asks for passwords, OTPs, identity numbers or account details, which legitimate organisations do not request in unsolicited messages.",
            severity="high", source="heuristic",
            evidence=", ".join(credential[:6]), weight=30.0,
        ))

    financial = _matches_any(lower, FINANCIAL)
    if financial:
        out.append(Indicator(
            id="msg.financial_request",
            title="Unusual payment or money request",
            description="The message references payments, transfers, gift cards or cryptocurrencies, all common in advance-fee and invoice fraud.",
            severity="high" if len(financial) >= 2 else "medium", source="heuristic",
            evidence=", ".join(financial[:6]), weight=26.0 if len(financial) >= 2 else 14.0,
        ))

    prize = _matches_any(lower, PRIZE)
    if prize:
        out.append(Indicator(
            id="msg.too_good_to_be_true",
            title="Prize, reward or windfall claim",
            description="Unsolicited prize and inheritance claims are a classic scam pattern, often used to solicit fees or personal data.",
            severity="high", source="heuristic",
            evidence=", ".join(prize[:6]), weight=28.0,
        ))

    threat = _matches_any(lower, THREAT)
    if threat:
        out.append(Indicator(
            id="msg.threat",
            title="Threat or intimidation language",
            description="Threats of legal action, arrest or account closure are used to create panic and suppress verification.",
            severity="high", source="heuristic",
            evidence=", ".join(threat[:6]), weight=26.0,
        ))

    impersonation = _matches_any(lower, IMPERSONATION)
    brand_tokens = {"paypal", "google", "facebook", "instagram", "microsoft", "apple", "amazon",
                    "netflix", "bank", "dhl", "fedex", "ups", "telegram", "whatsapp", "icici", "hdfc", "sbi"}
    named_brands = sorted(b for b in brand_tokens if re.search(rf"(?<![a-z]){re.escape(b)}(?![a-z])", lower))
    if named_brands or (impersonation and len(impersonation) >= 2):
        out.append(Indicator(
            id="msg.impersonation",
            title="Possible organisation impersonation",
            description="The message claims to represent a well-known brand or an official department. Contact the organisation directly to confirm.",
            severity="medium", source="heuristic",
            evidence=", ".join((named_brands + impersonation)[:6]), weight=16.0,
        ))

    greeting = _matches_any(lower, GENERIC_GREETING)
    if greeting and not re.search(r"\b(dear|mr\.|ms\.|mrs\.)\s+[A-Z][a-z]{2,}", text):
        out.append(Indicator(
            id="msg.generic_greeting",
            title="Generic, non-personalised greeting",
            description="Mass-produced scams often use generic greetings instead of the recipient's name.",
            severity="low", source="heuristic", evidence=", ".join(greeting[:3]), weight=5.0,
        ))

    obfuscation = [m for m in OBFUSCATION_MARKERS if m in lower]
    if obfuscation or re.search(r"[\u200b-\u200d\ufeff]", text):
        out.append(Indicator(
            id="msg.obfuscation",
            title="Obfuscated words or links",
            description="Characters or links were deliberately altered (e.g. hxxp, [.], digit substitutions) to evade automated filters.",
            severity="medium", source="heuristic", evidence=", ".join(obfuscation[:6]), weight=16.0,
        ))

    secrecy = _matches_any(lower, SECRECY)
    if secrecy:
        out.append(Indicator(
            id="msg.secrecy",
            title="Requests secrecy",
            description="Asking the recipient to keep the message secret is a common social-engineering tactic.",
            severity="medium", source="heuristic", evidence=", ".join(secrecy[:4]), weight=14.0,
        ))

    if urls:
        shorteners = []
        for url in urls:
            parsed = parse_url(url)
            reg, _, _ = split_registrable(parsed.host_ascii)
            if reg in {
                "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
                "cutt.ly", "rebrand.ly", "s.id", "tiny.cc", "short.link", "t.ly", "clck.ru",
            }:
                shorteners.append(url)
        out.append(Indicator(
            id="msg.embedded_links",
            title=f"{len(urls)} link(s) found in message",
            description="Links embedded in a message are analysed separately. Hover/check the real destination before clicking.",
            severity="low", source="heuristic",
            evidence=", ".join(_redact(u, 80) for u in urls[:3]), weight=4.0,
        ))
        if shorteners:
            out.append(Indicator(
                id="msg.shortened_link",
                title="Shortened link in message",
                description="A URL shortener conceals the final destination, a frequent technique in SMS phishing.",
                severity="medium", source="heuristic",
                evidence=", ".join(shorteners[:3]), weight=14.0,
            ))

    if len(text) < 40 and (urls or credential):
        out.append(Indicator(
            id="msg.very_short_urgent",
            title="Very short message with a call to action",
            description="Short unsolicited messages with a link or data request are typical of SMS phishing.",
            severity="low", source="heuristic", evidence=_redact(text, 80), weight=5.0,
        ))

    return out


def message_preview(text: str, limit: int = 160) -> str:
    """Privacy-friendly preview used in history lists."""
    return _redact(text, limit)


def extract_highlight_spans(text: str, max_spans: int = 40) -> list[dict]:
    """Return non-overlapping character spans of suspicious phrases & obfuscated links."""
    if not text:
        return []
    sample = text[:8000]
    raw_spans: list[tuple[int, int, str, str, str]] = []

    categories: list[tuple[list[str], str, str, str]] = [
        (CREDENTIAL, "Credential request", "high", "credential"),
        (THREAT, "Threat / intimidation", "high", "threat"),
        (PRIZE, "Prize / windfall claim", "high", "prize"),
        (FINANCIAL, "Financial / payment request", "medium", "financial"),
        (URGENCY, "Urgency pressure", "medium", "urgency"),
        (SECRECY, "Secrecy request", "medium", "secrecy"),
        (IMPERSONATION, "Impersonation cue", "medium", "impersonation"),
        (OBFUSCATION_MARKERS, "Obfuscation marker", "medium", "obfuscation"),
    ]

    for phrases, label, severity, category in categories:
        for phrase in phrases:
            pattern = (
                rf"(?<![a-z0-9]){re.escape(phrase)}(?![a-z0-9])"
                if " " not in phrase and len(phrase) <= 7
                else re.escape(phrase)
            )
            for m in re.finditer(pattern, sample, flags=re.I):
                raw_spans.append((m.start(), m.end(), category, severity, label))
                if len(raw_spans) >= max_spans * 2:
                    break

    for m in re.finditer(r"(?:https?|hxxps?)://[^\s<>\"'()]+", sample, flags=re.I):
        raw_spans.append((m.start(), m.end(), "link", "low", "Embedded link"))

    # Sort by start ascending, longer match first on ties, and merge/drop overlaps
    raw_spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    merged: list[dict] = []
    last_end = -1
    for start, end, category, severity, label in raw_spans:
        if start < last_end:
            continue
        merged.append({
            "start": start,
            "end": end,
            "category": category,
            "severity": severity,
            "label": label,
        })
        last_end = end
        if len(merged) >= max_spans:
            break
    return merged
