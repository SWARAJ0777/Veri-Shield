"""Shared data structures used by the detection engine."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITY_WEIGHTS = {
    "info": 0.0,
    "low": 6.0,
    "medium": 16.0,
    "high": 30.0,
    "critical": 55.0,
}
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Indicator:
    """A single piece of evidence with an explicit contribution to risk."""

    id: str
    title: str
    description: str
    severity: str
    source: str  # "heuristic" | "intel" | "network"
    evidence: str = ""
    weight: float | None = None

    def __post_init__(self) -> None:
        if self.weight is None:
            self.weight = SEVERITY_WEIGHTS.get(self.severity, 0.0)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["weight"] = round(float(data["weight"] or 0.0), 2)
        return data


@dataclass
class ParsedUrl:
    raw: str
    url: str = ""
    scheme: str = ""
    host: str = ""
    host_ascii: str = ""
    port: int | None = None
    path: str = ""
    query: str = ""
    fragment: str = ""
    subdomain: str = ""
    registrable_domain: str = ""
    suffix: str = ""
    is_ip: bool = False
    ip_address: str = ""
    is_shortener: bool = False
    non_ascii_host: bool = False
    userinfo: str = ""
    valid: bool = False
    error: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class IntelResult:
    provider: str
    status: str  # match | no_match | not_configured | unavailable | error | rate_limited
    detail: str
    severity: str = "info"
    evidence: str = ""
    http_status: int | None = None
    checked: bool = False
    cached: bool = False
    target: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class NetworkHop:
    url: str
    status: int | None
    location: str = ""
    server: str = ""
    content_type: str = ""
    hsts: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class NetworkResult:
    status: str  # ok | blocked | unavailable | disabled | skipped
    detail: str = ""
    initial_url: str = ""
    final_url: str = ""
    hops: list[NetworkHop] = field(default_factory=list)
    resolved_ips: list[str] = field(default_factory=list)
    redirect_count: int = 0
    final_scheme: str = ""
    hsts: bool = False
    tls_valid: bool | None = None
    tls_info: dict | None = None
    rdap_info: dict | None = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["hops"] = [hop.to_dict() for hop in self.hops]
        return data
