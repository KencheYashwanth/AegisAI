"""Shared pytest fixtures: avoid 5s Mongo startup timeouts & isolate rate-limiter state."""

from __future__ import annotations

import pytest

from app.core import rate_limit
from app.database.mongodb import mongo_manager


@pytest.fixture(autouse=True)
def _fast_unit_test_lifespan(monkeypatch: pytest.MonkeyPatch):
    """Skip live MongoDB connection during unit tests that inject FakeDatabase."""

    async def _noop_connect() -> None:
        return None

    async def _noop_disconnect() -> None:
        return None

    monkeypatch.setattr(mongo_manager, "connect", _noop_connect)
    monkeypatch.setattr(mongo_manager, "disconnect", _noop_disconnect)
    rate_limit._limiter = None
    rate_limit._strict_limiter = None
    yield
    rate_limit._limiter = None
    rate_limit._strict_limiter = None
