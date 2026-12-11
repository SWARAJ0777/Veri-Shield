"""Scan history endpoints: list, view, rescan data, delete and clear."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from ...db import scan_store as store
from ...core.database import get_db
from ...schemas import HistoryListResponse

router = APIRouter(prefix="/history", tags=["history"])

CLASSIFICATIONS = {"Safe", "Suspicious", "Malicious", "Unknown"}
SCAN_TYPES = {"url", "message"}


@router.get("", response_model=HistoryListResponse)
def list_history(
    response: Response,
    search: str = Query(default="", max_length=200),
    classification: str = Query(default=""),
    scan_type: str = Query(default=""),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    if classification and classification not in CLASSIFICATIONS:
        raise HTTPException(status_code=422, detail="Invalid classification filter")
    if scan_type and scan_type not in SCAN_TYPES:
        raise HTTPException(status_code=422, detail="Invalid scan type filter")
    items, total = store.list_records(db, search, classification, scan_type, limit, offset)
    response.headers["Cache-Control"] = "no-store"
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/stats")
def history_stats(db: Session = Depends(get_db)):
    return store.stats(db)


@router.get("/{record_id}")
def get_history_item(record_id: str, db: Session = Depends(get_db)):
    record = store.get_record(db, record_id)
    if not record:
        raise HTTPException(status_code=404, detail="Scan record not found")
    return store.to_detail(record)


@router.delete("/{record_id}")
def delete_history_item(record_id: str, db: Session = Depends(get_db)):
    if not store.delete_record(db, record_id):
        raise HTTPException(status_code=404, detail="Scan record not found")
    return {"deleted": record_id}


@router.delete("")
def clear_history(db: Session = Depends(get_db)):
    count = store.clear_all(db)
    return {"deleted": count}
