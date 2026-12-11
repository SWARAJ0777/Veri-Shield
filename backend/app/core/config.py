"""Application settings, loaded from environment variables / .env file.

Secrets (API keys) are read here on the backend only and are never exposed
through the API. The /api/meta/status endpoint reports only whether a key is
configured, never its value.
"""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # App
    app_name: str = "PhishGuard"
    environment: str = "development"
    api_prefix: str = "/api"

    # Storage
    database_url: str = "sqlite:///./data/scans.db"
    store_raw_content: bool = True

    # Network / HTTP
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    rate_limit_per_minute: int = 60
    request_timeout_seconds: float = 5.0
    enable_network_checks: bool = True
    max_redirects: int = 5
    cache_ttl_seconds: int = 1800

    # Input limits
    max_url_length: int = 2048
    max_message_length: int = 20000
    max_links_per_message: int = 5

    # Threat intelligence providers. Keys stay on the backend.
    google_safe_browsing_key: str = ""
    virustotal_api_key: str = ""
    urlhaus_enabled: bool = True
    urlhaus_auth_key: str = ""

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def safe_browsing_configured(self) -> bool:
        return bool(self.google_safe_browsing_key.strip())

    @property
    def virustotal_configured(self) -> bool:
        return bool(self.virustotal_api_key.strip())

    @property
    def urlhaus_configured(self) -> bool:
        return self.urlhaus_enabled and bool(self.urlhaus_auth_key.strip())


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
