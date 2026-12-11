"""Pydantic request/response schemas with strict input validation."""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator

from .core.config import settings


class UrlScanRequest(BaseModel):
    input: str = Field(min_length=1, max_length=settings.max_url_length)
    save: bool = Field(default=True, description="Persist this scan in history")

    @field_validator("input")
    @classmethod
    def clean(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("URL must not be empty")
        return value


class MessageScanRequest(BaseModel):
    input: str = Field(min_length=1, max_length=settings.max_message_length)
    save: bool = Field(default=True, description="Persist this scan in history")

    @field_validator("input")
    @classmethod
    def clean(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Message must not be empty")
        return value


class ScanResponse(BaseModel):
    report: dict
    saved: bool


class BatchUrlScanRequest(BaseModel):
    inputs: list[str] = Field(min_length=1, max_length=10)
    save: bool = Field(default=True, description="Persist these scans in history")

    @field_validator("inputs")
    @classmethod
    def clean_inputs(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for v in values:
            item = v.strip()
            if not item:
                continue
            if len(item) > settings.max_url_length:
                raise ValueError(f"Each URL must be at most {settings.max_url_length} characters")
            cleaned.append(item)
        if not cleaned:
            raise ValueError("At least one non-empty URL is required")
        return cleaned


class BatchScanResponse(BaseModel):
    results: list[ScanResponse]
    total: int


class HistoryItem(BaseModel):
    id: str
    scan_type: str
    classification: str
    risk_score: int
    confidence: str
    input_preview: str
    domain: str | None = None
    has_raw_content: bool = False
    created_at: str


class HistoryListResponse(BaseModel):
    items: list[HistoryItem]
    total: int
    limit: int
    offset: int
