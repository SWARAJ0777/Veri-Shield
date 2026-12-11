"""Scanning endpoints."""

from __future__ import annotations

import asyncio
import logging

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from ... import __version__
from ...db import scan_store as store
from ...core.database import get_db
from ...detection import engine
from ...schemas import BatchScanResponse, BatchUrlScanRequest, MessageScanRequest, ScanResponse, UrlScanRequest

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/scan", tags=["scan"])


def _context(request: Request):
    return request.app.state.settings, request.app.state.http_client


@router.post("/url", response_model=ScanResponse)
async def scan_url(payload: UrlScanRequest, request: Request, db: Session = Depends(get_db)):
    settings, client = _context(request)
    try:
        report = await engine.scan_url(payload.input, client, settings)
    except Exception:  # noqa: BLE001
        logger.exception("URL scan failed")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Scan failed unexpectedly")
    if payload.save:
        store.save(db, report)
    return {"report": report, "saved": payload.save}


@router.post("/message", response_model=ScanResponse)
async def scan_message(payload: MessageScanRequest, request: Request, db: Session = Depends(get_db)):
    settings, client = _context(request)
    try:
        report = await engine.scan_message(payload.input, client, settings)
    except Exception:  # noqa: BLE001
        logger.exception("Message scan failed")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Scan failed unexpectedly")
    if payload.save:
        store.save(db, report)
    return {"report": report, "saved": payload.save}


@router.post("/batch", response_model=BatchScanResponse)
async def scan_batch(payload: BatchUrlScanRequest, request: Request, db: Session = Depends(get_db)):
    settings, client = _context(request)
    try:
        reports = await asyncio.gather(
            *(engine.scan_url(item, client, settings) for item in payload.inputs)
        )
    except Exception:  # noqa: BLE001
        logger.exception("Batch URL scan failed")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Batch scan failed unexpectedly")
    results = []
    for report in reports:
        if payload.save:
            store.save(db, report)
        results.append({"report": report, "saved": payload.save})
    return {"results": results, "total": len(results)}
