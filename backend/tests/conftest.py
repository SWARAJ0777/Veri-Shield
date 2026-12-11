"""Pytest configuration: isolate tests from network and real history data."""

import os

# Must be set before importing the app: settings/database are created at import.
os.environ["DATABASE_URL"] = "sqlite:///./data/test_scans.db"
os.environ["ENABLE_NETWORK_CHECKS"] = "false"
os.environ["URLHAUS_ENABLED"] = "false"
os.environ["STORE_RAW_CONTENT"] = "true"
os.environ["RATE_LIMIT_PER_MINUTE"] = "10000"
os.environ["ENVIRONMENT"] = "test"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.core.database import Base, engine  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(autouse=True)
def clean_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def client():
    with TestClient(app) as test_client:
        yield test_client
