"""Offline fixture resolver with a guarded opt-in hook for live lookups."""
from __future__ import annotations

import json
from pathlib import Path

from .models import DnsFacts, Resolver
from .normalize import from_ascii, to_ascii


class FixtureResolver:
    def __init__(self, fixture_path: str | Path):
        self.path = Path(fixture_path)
        self._data: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        with self.path.open(encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, dict) and isinstance(raw.get("domains"), dict):
            raw = raw["domains"]
        self._data = {k.lower(): v for k, v in raw.items()}

    @staticmethod
    def _keys(registrable: str) -> set[str]:
        keys = {registrable.lower()}
        try:
            keys.add(to_ascii(registrable).lower())
        except Exception:
            pass
        try:
            keys.add(from_ascii(registrable).lower())
        except Exception:
            pass
        return keys

    def lookup(self, registrable: str) -> DnsFacts | None:
        for key in self._keys(registrable):
            if key in self._data:
                return DnsFacts.from_dict(self._data[key])
        return None


class NoopResolver:
    def lookup(self, registrable: str) -> DnsFacts | None:
        return None


def assert_offline_safe(resolver: Resolver) -> None:
    if isinstance(resolver, (FixtureResolver, NoopResolver)):
        return
    raise RuntimeError(
        f"Resolver {type(resolver).__name__} is not offline-safe. "
        "Live resolvers must be explicitly opted in and locally cached."
    )
