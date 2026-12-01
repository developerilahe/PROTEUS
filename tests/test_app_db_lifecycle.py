"""Application lifespan behavior with PostgreSQL available/unavailable."""
from __future__ import annotations

import asyncio
import os
from types import SimpleNamespace

import pytest

import app as app_module
import core.inspection.browser as browser_module
from db.config import DatabaseConfigurationError

APP_URL = os.environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()

pytestmark = pytest.mark.skipif(
    not APP_URL,
    reason="set PROTEUS_TEST_DATABASE_URL",
)


class FakeBrowser:
    last_instance: "FakeBrowser | None" = None

    def __init__(self, config=None) -> None:
        self.config = config
        self.started = False
        self.stopped = False
        FakeBrowser.last_instance = self

    async def start(self) -> None:
        self.started = True

    async def stop(self) -> None:
        self.stopped = True


class FakeApp:
    def __init__(self) -> None:
        self.state = SimpleNamespace()


@pytest.fixture()
def fake_inspection(monkeypatch):
    monkeypatch.setattr(browser_module, "BrowserService", FakeBrowser)
    monkeypatch.setattr(
        app_module, "create_inspection_orchestrator", lambda **kwargs: object()
    )


def _run(coro):
    return asyncio.run(coro)


def test_startup_with_database_available(monkeypatch, fake_inspection) -> None:
    monkeypatch.setenv("PROTEUS_DATABASE_URL", APP_URL)
    fake_app = FakeApp()

    async def scenario() -> None:
        async with app_module.app_lifespan(fake_app):
            assert fake_app.state.db.available is True
            assert fake_app.state.db.engine is not None
            assert FakeBrowser.last_instance is not None
            assert FakeBrowser.last_instance.started is True
        assert fake_app.state.db.available is False
        assert fake_app.state.db.engine is None
        assert FakeBrowser.last_instance.stopped is True

    _run(scenario())


def test_startup_continues_when_database_unavailable(
    monkeypatch, fake_inspection
) -> None:
    monkeypatch.setenv(
        "PROTEUS_DATABASE_URL",
        "postgresql+asyncpg://proteus_app:unused@127.0.0.1:59999/proteus",
    )
    monkeypatch.setenv("PROTEUS_DB_CONNECT_TIMEOUT", "1")
    fake_app = FakeApp()

    async def scenario() -> None:
        async with app_module.app_lifespan(fake_app):
            assert fake_app.state.db.configured is True
            assert fake_app.state.db.available is False
            assert FakeBrowser.last_instance.started is True
        assert fake_app.state.db.engine is None

    _run(scenario())


def test_startup_without_database_configuration(monkeypatch, fake_inspection) -> None:
    monkeypatch.delenv("PROTEUS_DATABASE_URL", raising=False)
    fake_app = FakeApp()

    async def scenario() -> None:
        async with app_module.app_lifespan(fake_app):
            assert fake_app.state.db.configured is False
            assert fake_app.state.db.available is False
            assert FakeBrowser.last_instance.started is True

    _run(scenario())


def test_malformed_database_configuration_fails_startup(
    monkeypatch, fake_inspection
) -> None:
    monkeypatch.setenv("PROTEUS_DATABASE_URL", "sqlite:///proteus.db")
    fake_app = FakeApp()

    async def scenario() -> None:
        with pytest.raises(DatabaseConfigurationError):
            async with app_module.app_lifespan(fake_app):
                pass

    _run(scenario())
