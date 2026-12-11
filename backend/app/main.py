"""FastAPI application entry point."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import __version__
from .api.routes import history, meta, scan
from .core.config import settings
from .core.database import Base, engine
from .core.security import RateLimitMiddleware, SecurityHeadersMiddleware

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("phishguard")


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    app.state.settings = settings
    app.state.http_client = httpx.AsyncClient(
        timeout=httpx.Timeout(settings.request_timeout_seconds, connect=min(3.0, settings.request_timeout_seconds)),
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=5),
        follow_redirects=False,
        trust_env=False,  # ignore ambient proxies for outbound checks
    )
    logger.info("%s v%s started (%s)", settings.app_name, __version__, settings.environment)
    try:
        yield
    finally:
        await app.state.http_client.aclose()


app = FastAPI(
    title=f"{settings.app_name} API",
    description="Scam & phishing detection: URL analysis, message analysis and threat intelligence.",
    version=__version__,
    docs_url=f"{settings.api_prefix}/docs",
    openapi_url=f"{settings.api_prefix}/openapi.json",
    redoc_url=None,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
    max_age=600,
)
app.add_middleware(RateLimitMiddleware, limit=settings.rate_limit_per_minute)
app.add_middleware(SecurityHeadersMiddleware)

app.include_router(scan.router, prefix=settings.api_prefix)
app.include_router(history.router, prefix=settings.api_prefix)
app.include_router(meta.router, prefix=settings.api_prefix)


@app.get("/", include_in_schema=False)
def root():
    return {
        "name": settings.app_name,
        "version": __version__,
        "api_docs": f"{settings.api_prefix}/docs",
        "health": f"{settings.api_prefix}/health",
    }


@app.get("/health", include_in_schema=False)
def health_alias():
    """Conventional health-check path used by process supervisors."""
    return {"status": "ok", "version": __version__}
