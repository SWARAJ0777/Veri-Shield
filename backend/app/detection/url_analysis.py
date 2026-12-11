"""Rule-based URL and domain analysis.

These checks are heuristics: they produce evidence and risk contributions,
never a claim that a site is 'safe'. Confirmation from threat intelligence is
handled separately and labelled with a different source in the report.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import unquote, urlsplit, urlunsplit

from .models import Indicator, ParsedUrl

# Domains commonly used by URL shortening services. The destination is hidden,
# so a shortener is a warning sign, not proof of malicious intent.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "s.id", "tiny.cc", "short.link", "lnkd.in",
    "clck.ru", "shorte.st", "adf.ly", "bc.vc", "cutt.us", "dyo.gs", "g.co",
    "j.mp", "kutt.it", "l.gg", "lit.by", "m1p.me", "meta.ly", "q.gs", "soo.gd",
    "t.ly", "v.gd", "x.co", "yhoo.it", "z.ly", "dld.bz", "imgur.com",
}

# Multi-part public suffixes worth handling without an external dependency.
MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.au", "com.au", "org.au",
    "edu.au", "co.nz", "net.nz", "co.za", "com.br", "com.cn", "com.mx", "com.ar",
    "com.tr", "co.in", "net.in", "org.in", "co.jp", "co.kr", "com.sg", "com.hk",
    "com.tw", "com.ph", "com.my", "com.vn", "co.id", "or.id", "com.ua", "com.pl",
    "com.ro", "com.gr", "com.pt", "com.es", "com.it", "com.fr", "com.de", "co.il",
    "com.ng", "co.ke", "com.eg", "com.pk", "com.bd", "com.lk", "com.np", "com.kh",
    "github.io", "vercel.app", "netlify.app", "pages.dev", "workers.dev",
    "herokuapp.com", "azurewebsites.net", "s3.amazonaws.com", "cloudfront.net",
    "blogspot.com", "wordpress.com", "weebly.com", "wixsite.com", "substack.com",
    "myshopify.com", "zendesk.com", "intercom.io", "firebaseapp.com", "web.app",
}

# Top-level domains with a historically high abuse rate. A presence here is a
# weak signal only and must not be treated as proof of fraud.
ABUSED_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "country", "stream",
    "download", "work", "racing", "win", "review", "icu", "site", "online",
    "loan", "men", "cyou", "sbs", "rest", "buzz", "monster", "quest", "bid",
    "trade", "date", "faith", "ripa", "uno", "fit", "gdn", "mom",
    "beauty", "hair", "skin", "camp", "foo", "zip", "mov",
}

# Brand tokens and the registrable domain we expect to see with them.
BRANDS = {
    "paypal": "paypal.com",
    "google": "google.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "microsoft": "microsoft.com",
    "outlook": "outlook.com",
    "office365": "office.com",
    "apple": "apple.com",
    "icloud": "icloud.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "bankofamerica": "bankofamerica.com",
    "chase": "chase.com",
    "citibank": "citibank.com",
    "wellsfargo": "wellsfargo.com",
    "hsbc": "hsbc.com",
    "barclays": "barclays.co.uk",
    "dhl": "dhl.com",
    "fedex": "fedex.com",
    "ups": "ups.com",
    "adobe": "adobe.com",
    "dropbox": "dropbox.com",
    "coinbase": "coinbase.com",
    "binance": "binance.com",
    "telegram": "telegram.org",
    "whatsapp": "whatsapp.com",
    "icici": "icicibank.com",
    "hdfc": "hdfcbank.com",
    "sbi": "sbi.co.in",
    "axisbank": "axisbank.com",
    "aadhaar": "uidai.gov.in",
    "irctc": "irctc.co.in",
    "flipkart": "flipkart.com",
}

SENSITIVE_PATH_WORDS = {
    "login", "logon", "signin", "sign-in", "verify", "verification", "account",
    "password", "reset", "recover", "secure", "security", "billing", "invoice",
    "wallet", "crypto", "confirm", "unlock", "validate", "session", "update",
    "payment", "pay", "support", "admin", "webmail", "auth", "oauth", "token",
}
CREDENTIAL_PARAM_KEYS = {"email", "e", "user", "username", "login", "pass", "password", "pwd", "account", "otp", "code"}

DANGEROUS_SCHEMES = {"javascript", "data", "file", "ftp", "vbscript", "mailto", "tel", "chrome", "about"}

_RE_SCHEME = re.compile(r"^([a-z][a-z0-9+.-]*):", re.I)
_RE_URL_LIKE = re.compile(
    r"(?i)\b(?:https?://|www\.)[^\s<>\"'()]+"
)


def _safe_idna(host: str) -> tuple[str, bool]:
    """Return (ascii_host, had_non_ascii)."""
    non_ascii = any(ord(ch) > 127 for ch in host)
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeDecodeError):
        ascii_host = host.encode("punycode").decode("ascii")
    return ascii_host.lower().rstrip("."), non_ascii


def split_registrable(host_ascii: str) -> tuple[str, str, str]:
    """Best-effort eTLD+1 without an external Public Suffix List download."""
    labels = [label for label in host_ascii.lower().split(".") if label]
    if not labels:
        return "", "", ""
    if len(labels) == 1:
        return labels[0], "", ""
    for suffix in sorted(MULTI_SUFFIXES, key=len, reverse=True):
        if host_ascii.lower().endswith("." + suffix):
            parts = suffix.split(".")
            if len(labels) > len(parts):
                reg = ".".join(labels[-(len(parts) + 1):])
                sub = ".".join(labels[:-(len(parts) + 1)])
                return reg, suffix, sub
            break
    reg = ".".join(labels[-2:])
    sub = ".".join(labels[:-2])
    return reg, labels[-1], sub


def _host_tokens(host_ascii: str) -> set[str]:
    tokens: set[str] = set()
    for label in host_ascii.lower().split("."):
        tokens.update(part for part in re.split(r"[^a-z0-9]+", label) if len(part) >= 3)
    return tokens


_HOMOGLYPH_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "@": "a",
    "$": "s",
})


def _normalize_leet(token: str) -> str:
    return token.translate(_HOMOGLYPH_MAP).replace("rn", "m").replace("vv", "w")


def _damerau_osa_le1(a: str, b: str) -> bool:
    """Return True if a and b differ by at most 1 edit (sub, ins, del, or adjacent swap)."""
    if a == b:
        return True
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diffs = [i for i in range(la) if a[i] != b[i]]
        if len(diffs) == 1:
            return True
        if len(diffs) == 2 and diffs[1] == diffs[0] + 1:
            i, j = diffs
            return a[i] == b[j] and a[j] == b[i]
        return False
    short, long = (a, b) if la < lb else (b, a)
    i = j = 0
    skipped = False
    while i < len(short) and j < len(long):
        if short[i] == long[j]:
            i += 1
            j += 1
        elif not skipped:
            skipped = True
            j += 1
        else:
            return False
    return True


def _looks_random(label: str) -> bool:
    if len(label) < 12 or not label.isalnum():
        return False
    counts = Counter(label)
    entropy = -sum((n / len(label)) * math.log2(n / len(label)) for n in counts.values())
    vowels = sum(1 for ch in label if ch in "aeiou")
    return entropy > 3.9 and vowels / len(label) < 0.28


def parse_url(raw: str) -> ParsedUrl:
    parsed = ParsedUrl(raw=raw, valid=False)
    value = raw.strip().strip("\"'`<>[]()").strip()
    if not value:
        parsed.error = "Empty input"
        return parsed
    parsed.raw = value

    scheme_match = _RE_SCHEME.match(value)
    scheme = scheme_match.group(1).lower() if scheme_match else ""
    if scheme and scheme not in {"http", "https"}:
        parsed.scheme = scheme
        parsed.error = f"Unsupported or dangerous scheme: {scheme}://"
        return parsed

    candidate = value if scheme else "https://" + value
    try:
        split = urlsplit(candidate)
    except ValueError as exc:
        parsed.error = f"Malformed URL: {exc}"
        return parsed

    host = split.hostname or ""
    if not host:
        parsed.error = "No hostname found"
        return parsed

    try:
        port = split.port
    except ValueError:
        parsed.error = "Invalid port"
        return parsed

    host_ascii, non_ascii = _safe_idna(host)
    if not host_ascii:
        parsed.error = "Invalid hostname"
        return parsed

    parsed.scheme = (split.scheme or "https").lower()
    parsed.host_ascii = host_ascii
    parsed.host = _decode_idna_for_display(host_ascii)
    parsed.port = port
    parsed.path = split.path
    parsed.query = split.query
    parsed.fragment = split.fragment
    parsed.non_ascii_host = non_ascii
    parsed.userinfo = split.username or ""
    if split.username:
        parsed.userinfo += (":" + split.password) if split.password else ""

    reg, suffix, sub = split_registrable(host_ascii)
    parsed.registrable_domain = reg
    parsed.suffix = suffix
    parsed.subdomain = sub

    try:
        ip = ipaddress.ip_address(host_ascii.strip("[]"))
        parsed.is_ip = True
        parsed.ip_address = str(ip)
    except ValueError:
        pass

    parsed.is_shortener = reg in SHORTENERS
    parsed.url = urlunsplit((parsed.scheme, split.netloc, split.path, split.query, split.fragment))
    parsed.valid = True
    return parsed


def _decode_idna_for_display(host_ascii: str) -> str:
    try:
        return host_ascii.encode("ascii").decode("idna")
    except (UnicodeError, UnicodeDecodeError):
        return host_ascii


def analyze_url(p: ParsedUrl) -> list[Indicator]:
    """Generate heuristic indicators for a parsed URL."""
    out: list[Indicator] = []

    if not p.valid:
        out.append(
            Indicator(
                id="url.invalid",
                title="URL could not be parsed safely",
                description="The submitted value is not a usable http(s) URL, so it cannot be analysed reliably.",
                severity="critical" if p.scheme in DANGEROUS_SCHEMES else "high",
                source="heuristic",
                evidence=p.error,
                weight=55.0 if p.scheme in DANGEROUS_SCHEMES else 35.0,
            )
        )
        return out

    host = p.host_ascii
    reg = p.registrable_domain

    if p.userinfo:
        out.append(
            Indicator(
                id="url.credentials_in_authority",
                title="Credentials embedded in URL",
                description="The URL contains `user:pass@` before the hostname, a common trick to disguise the real destination.",
                severity="high",
                source="heuristic",
                evidence="userinfo present before hostname",
                weight=32.0,
            )
        )

    if p.is_ip:
        out.append(
            Indicator(
                id="url.ip_literal",
                title="Host is a raw IP address",
                description="Legitimate services normally use a domain name. A raw IP address makes ownership and reputation hard to verify.",
                severity="medium",
                source="heuristic",
                evidence=f"host={p.ip_address}",
                weight=14.0,
            )
        )

    if p.non_ascii_host or "xn--" in host:
        out.append(
            Indicator(
                id="url.punycode",
                title="Internationalised / punycode domain",
                description="Unicode or punycode domains can visually imitate trusted brands (homograph attacks). Verify the exact spelling.",
                severity="medium",
                source="heuristic",
                evidence=f"host={p.host}",
                weight=14.0,
            )
        )

    # Brand impersonation: a trusted brand token (or homoglyph/typosquat variant)
    # appears, but the registrable domain is not the brand's real domain.
    tokens = _host_tokens(host)
    brand_matched = False
    for brand, legit_domain in BRANDS.items():
        brand_key = brand.strip().lower()
        if brand_key in tokens and reg != legit_domain and not reg.endswith("." + legit_domain):
            out.append(
                Indicator(
                    id="url.brand_impersonation",
                    title=f"Possible impersonation of {brand_key.title()}",
                    description=(
                        f"The hostname contains the brand token '{brand_key}' but the registrable domain "
                        f"is '{reg}', not the expected '{legit_domain}'."
                    ),
                    severity="high",
                    source="heuristic",
                    evidence=f"host={host}, registrable_domain={reg}",
                    weight=36.0,
                )
            )
            brand_matched = True
            break

    if not brand_matched and not p.is_ip:
        for token in tokens:
            norm = _normalize_leet(token)
            for brand, legit_domain in BRANDS.items():
                brand_key = brand.strip().lower()
                if reg == legit_domain or reg.endswith("." + legit_domain):
                    continue
                if len(brand_key) >= 5 and (norm == brand_key or _damerau_osa_le1(norm, brand_key)):
                    out.append(
                        Indicator(
                            id="url.typosquatting",
                            title=f"Look-alike / typosquatting of {brand_key.title()}",
                            description=(
                                f"The hostname token '{token}' closely resembles '{brand_key}' "
                                f"(via character substitution or 1-character typo), while the registrable domain is '{reg}'."
                            ),
                            severity="high",
                            source="heuristic",
                            evidence=f"token={token}, target_brand={brand_key}, registrable_domain={reg}",
                            weight=34.0,
                        )
                    )
                    brand_matched = True
                    break
            if brand_matched:
                break

    if p.is_shortener:
        out.append(
            Indicator(
                id="url.shortener",
                title="URL shortener hides the destination",
                description="The final destination is concealed. Treat links from unsolicited messages with extra care.",
                severity="medium",
                source="heuristic",
                evidence=f"registrable_domain={reg}",
                weight=12.0,
            )
        )

    if p.suffix in ABUSED_TLDS and not p.is_ip:
        out.append(
            Indicator(
                id="url.abused_tld",
                title="Top-level domain with elevated abuse rate",
                description=f"The .{p.suffix} extension is frequently used for disposable phishing domains. This is a weak signal on its own.",
                severity="low",
                source="heuristic",
                evidence=f"tld={p.suffix}",
                weight=7.0,
            )
        )

    hyphen_count = reg.count("-")
    if hyphen_count >= 3 or reg.startswith("-") or reg.endswith("-"):
        out.append(
            Indicator(
                id="url.hyphen_heavy_domain",
                title="Unusual hyphen pattern in domain",
                description="Many hyphens, or leading/trailing hyphens, are common in freshly generated look-alike domains.",
                severity="low",
                source="heuristic",
                evidence=f"domain={reg}, hyphens={hyphen_count}",
                weight=6.0,
            )
        )

    labels = [label for label in reg.split(".") if label]
    if labels and _looks_random(labels[0]):
        out.append(
            Indicator(
                id="url.random_looking_label",
                title="Random-looking domain label",
                description="The domain label has high character entropy and few vowels, which can indicate automated domain generation.",
                severity="low",
                source="heuristic",
                evidence=f"label={labels[0]}",
                weight=5.0,
            )
        )

    sub_labels = [label for label in p.subdomain.split(".") if label]
    if len(sub_labels) >= 4:
        out.append(
            Indicator(
                id="url.deep_subdomain",
                title="Deeply nested subdomain",
                description="Multiple subdomain levels can be used to place a trusted brand name where users expect the real domain.",
                severity="low",
                source="heuristic",
                evidence=f"subdomain={p.subdomain}",
                weight=6.0,
            )
        )

    decoded_path = unquote(p.path)
    decoded_query = unquote(p.query)
    combined = f"{decoded_path} {decoded_query}".lower()
    found_words = sorted({word for word in SENSITIVE_PATH_WORDS if re.search(rf"(?<![a-z]){re.escape(word)}(?![a-z])", combined)})
    if len(found_words) >= 3:
        out.append(
            Indicator(
                id="url.sensitive_path_words",
                title="Multiple credential/account terms in URL",
                description="The path or query contains several terms commonly seen on credential-harvesting pages.",
                severity="medium",
                source="heuristic",
                evidence=", ".join(found_words[:8]),
                weight=12.0,
            )
        )
    elif found_words:
        out.append(
            Indicator(
                id="url.sensitive_path_word",
                title="Sensitive term in URL",
                description="The URL references account, login or payment terminology. Confirm the destination before interacting.",
                severity="low",
                source="heuristic",
                evidence=", ".join(found_words[:6]),
                weight=5.0,
            )
        )

    query_keys = set(re.findall(r"(?:^|&)([^=&]+)=", decoded_query))
    suspicious_keys = sorted(k.lower() for k in query_keys if k.lower().strip() in CREDENTIAL_PARAM_KEYS)
    if suspicious_keys:
        out.append(
            Indicator(
                id="url.credential_query_params",
                title="Query string carries identity/payment parameters",
                description="URLs that pass email, password, OTP or account identifiers in query parameters may be harvesting data.",
                severity="medium",
                source="heuristic",
                evidence=", ".join(suspicious_keys[:6]),
                weight=12.0,
            )
        )

    if p.scheme == "http":
        severity = "medium" if found_words or tokens & {b.strip().lower() for b in BRANDS} else "low"
        out.append(
            Indicator(
                id="url.no_tls",
                title="Plain HTTP connection",
                description="Traffic is unencrypted and can be intercepted or modified. Legitimate login and payment pages use HTTPS.",
                severity=severity,
                source="heuristic",
                evidence="scheme=http",
                weight=10.0 if severity == "medium" else 6.0,
            )
        )

    if p.port not in (None, 80, 443):
        out.append(
            Indicator(
                id="url.unusual_port",
                title="Non-standard port",
                description=f"Port {p.port} is unusual for a public website and is sometimes used to bypass filtering.",
                severity="low",
                source="heuristic",
                evidence=f"port={p.port}",
                weight=6.0,
            )
        )

    if len(p.url) > 200:
        out.append(
            Indicator(
                id="url.very_long",
                title="Unusually long URL",
                description="Long URLs are often used to hide the true host or to carry tracking/harvesting parameters.",
                severity="low",
                source="heuristic",
                evidence=f"length={len(p.url)}",
                weight=4.0,
            )
        )

    return out


def extract_urls(text: str, max_links: int = 5) -> list[str]:
    """Extract and normalise URLs/domains found inside free text."""
    found: list[str] = []
    seen_hosts: set[str] = set()

    # De-obfuscate common message tricks before extracting.
    cleaned = re.sub(r"hxxps?://", lambda m: m.group(0).replace("hxx", "htt"), text, flags=re.I)
    cleaned = re.sub(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}", ".", cleaned)
    cleaned = cleaned.replace("\u200b", "").replace("\u200c", "").replace("\u200d", "")

    for match in _RE_URL_LIKE.finditer(cleaned):
        candidate = match.group(0).rstrip(".,;:!?)]}>\"'")
        candidate = candidate.replace("hxxp", "http").replace("hxxs", "https")
        if not _RE_SCHEME.match(candidate):
            candidate = "https://" + candidate.lstrip()
        parsed = parse_url(candidate)
        if parsed.valid and parsed.url and parsed.host_ascii not in seen_hosts:
            found.append(parsed.url)
            seen_hosts.add(parsed.host_ascii)
        if len(found) >= max_links:
            break

    # Bare domains without a scheme (e.g. "free-gift dot example.com").
    if len(found) < max_links:
        for match in re.finditer(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b", cleaned):
            candidate = match.group(0)
            if not candidate.lower().endswith((".com.", ".org.")) and candidate not in ("www.com",):
                url = "https://" + candidate
                parsed = parse_url(url)
                if parsed.valid and parsed.host_ascii not in seen_hosts:
                    found.append(url)
                    seen_hosts.add(parsed.host_ascii)
            if len(found) >= max_links:
                break
    return found
