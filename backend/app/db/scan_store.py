"""Persistence for scan reports.

Raw message text is only stored when STORE_RAW_CONTENT=true (default, for
rescan support). The history list never returns raw content; it returns a
redacted preview and a hash so sensitive text is not broadcast to the UI.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Column, DateTime, Integer, String, Text, delete, func, select
from sqlalchemy.orm import Session

from ..core.database import Base


class ScanRecord(Base):
    __tablename__ = "scans"

    id = Column(String(36), primary_key=True)
    scan_type = Column(String(16), nullable=False, index=True)
    classification = Column(String(16), nullable=False, index=True)
    risk_score = Column(Integer, nullable=False)
    confidence = Column(String(16), nullable=False)
    input_preview = Column(Text, nullable=False)
    input_hash = Column(String(64), nullable=False, index=True)
    domain = Column(String(512), nullable=True, index=True)
    raw_content = Column(Text, nullable=True)
    report_json = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, index=True)


def save(db: Session, report: dict[str, Any]) -> ScanRecord:
    target = report.get("target") or {}
    message = report.get("message") or {}
    record = ScanRecord(
        id=report["id"],
        scan_type=report["scan_type"],
        classification=report["classification"],
        risk_score=int(report["risk_score"]),
        confidence=report["confidence"],
        input_preview=str(report.get("input_preview", ""))[:1000],
        input_hash=report.get("input_hash", ""),
        domain=(target.get("registrable_domain") if target else None)
        or (message.get("link_findings") or [{}])[0].get("domain"),
        raw_content=report.get("input_value") or None,
        report_json=json.dumps(report, ensure_ascii=False),
        created_at=datetime.fromisoformat(report["created_at"]),
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def to_summary(record: ScanRecord) -> dict[str, Any]:
    return {
        "id": record.id,
        "scan_type": record.scan_type,
        "classification": record.classification,
        "risk_score": record.risk_score,
        "confidence": record.confidence,
        "input_preview": record.input_preview,
        "domain": record.domain,
        "has_raw_content": bool(record.raw_content),
        "created_at": record.created_at.isoformat() if record.created_at else "",
    }


def to_detail(record: ScanRecord) -> dict[str, Any]:
    data = to_summary(record)
    data["report"] = json.loads(record.report_json)
    data["raw_content"] = record.raw_content
    return data


def list_records(
    db: Session,
    search: str = "",
    classification: str = "",
    scan_type: str = "",
    limit: int = 20,
    offset: int = 0,
) -> tuple[list[dict[str, Any]], int]:
    query = select(ScanRecord)
    if search:
        pattern = f"%{search}%"
        query = query.where(
            ScanRecord.input_preview.ilike(pattern)
            | ScanRecord.domain.ilike(pattern)
            | ScanRecord.id.ilike(pattern)
        )
    if classification:
        query = query.where(ScanRecord.classification == classification)
    if scan_type:
        query = query.where(ScanRecord.scan_type == scan_type)

    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.scalars(query.order_by(ScanRecord.created_at.desc()).limit(limit).offset(offset)).all()
    return [to_summary(r) for r in rows], int(total)


def get_record(db: Session, record_id: str) -> ScanRecord | None:
    return db.get(ScanRecord, record_id)


def delete_record(db: Session, record_id: str) -> bool:
    record = get_record(db, record_id)
    if not record:
        return False
    db.delete(record)
    db.commit()
    return True


def clear_all(db: Session) -> int:
    count = db.scalar(select(func.count()).select_from(ScanRecord)) or 0
    db.execute(delete(ScanRecord))
    db.commit()
    return int(count)


def stats(db: Session) -> dict[str, Any]:
    rows = db.execute(select(ScanRecord.classification, func.count()).group_by(ScanRecord.classification)).all()
    counts = {str(name): int(value) for name, value in rows}
    total = sum(counts.values())
    return {
        "total": total,
        "by_classification": {
            "Safe": counts.get("Safe", 0),
            "Suspicious": counts.get("Suspicious", 0),
            "Malicious": counts.get("Malicious", 0),
            "Unknown": counts.get("Unknown", 0),
        },
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
