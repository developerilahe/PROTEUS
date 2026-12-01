"""Isolate DIE-02 evaluation tests from CI-wide database configuration.

The backend CI job exports PROTEUS_DATABASE_URL and related variables for the
application suite. Evaluation tests must prove offline behavior by clearing
those values, not by weakening `evaluation.offline.offline_boundary()`.
"""
from __future__ import annotations

import os

import pytest

_ENV_NAMES = (
    "PROTEUS_DATABASE_URL",
    "PROTEUS_MIGRATION_DATABASE_URL",
    "PROTEUS_TEST_DATABASE_URL",
    "PROTEUS_TEST_MIGRATION_DATABASE_URL",
    "PROTEUS_TEST_MAINT_DATABASE_URL",
    "PROTEUS_TEST_OPERATOR_DATABASE_URL",
    "PROTEUS_TEST_SUPERUSER_DATABASE_URL",
    "PROTEUS_TEST_DB_AUTHORIZATION",
    "PROTEUS_TEST_DB_MARKER",
)


@pytest.fixture(autouse=True)
def _offline_evaluation_environment(monkeypatch):
    for name in _ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    for name in list(os.environ):
        if name.startswith("NEON_"):
            monkeypatch.delenv(name, raising=False)
