"""Explicitly inventoried restricted artifacts, inherited deadlines and deletion.

Never recursively deletes an arbitrary directory. Tombstones contain relative
artifact paths only, not domains or raw content. Readers purge before access.
Callers serialize writes with the existing checkpoint execution lock.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path


class RetentionExpired(ValueError):
    pass


def content_deadline(value, fallback):
    """Earliest acquisition-derived deadline; source observation dates are not TTLs."""
    deadlines = []
    if isinstance(value, dict):
        if value.get("source_id") == "predictive_generation":
            return fallback
        days = min(30, value.get("retention_days", value.get("source_metadata", {}).get("retention_days", 30)))
        for key in ("acquired_at", "collected_at", "acquired_epoch"):
            if value.get(key) is not None:
                try:
                    if key == "acquired_epoch":
                        stamp = float(value[key])
                    else:
                        moment = datetime.fromisoformat(value[key].replace("Z", "+00:00"))
                        stamp = (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp()
                    deadlines.append(stamp + days * 86400)
                except (ValueError, TypeError):
                    deadlines.append(0)
        for child in value.values():
            if isinstance(child, (dict, list)):
                deadlines.append(content_deadline(child, fallback))
    elif isinstance(value, list):
        deadlines.extend(content_deadline(child, fallback) for child in value)
    return min(deadlines, default=fallback)


def retained_json(path):
    """Adopt explicitly requested legacy files, then enforce physical expiry."""
    path = Path(path)
    root = next((p for p in path.parents if (p / ".retention.json").exists()), path.parent)
    store = RetentionStore(root)
    name = path.relative_to(root).as_posix()
    if name not in store.entries:
        value = json.loads(path.read_text(encoding="utf-8"))
        store.register(name, expires=content_deadline(value, path.stat().st_mtime + 30 * 86400))
    return store.read(name)


class RetentionStore:
    def __init__(self, root: Path, *, clock=time.time):
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.clock = clock
        self.index = self.root / ".retention.json"
        self.entries = json.loads(self.index.read_text()) if self.index.exists() else {}

    def path(self, name):
        relative = Path(name)
        candidate = self.root / relative
        if relative.is_absolute() or ".." in relative.parts or candidate.is_symlink():
            raise ValueError("unsafe retention path")
        if not candidate.resolve().is_relative_to(self.root) or candidate == self.index:
            raise ValueError("unsafe retention path")
        return candidate

    def save(self):
        temporary = self.index.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.entries, indent=2), encoding="utf-8")
        temporary.replace(self.index)

    def deadline(self, name):
        entry = self.entries.get(name)
        if not entry or entry.get("deleted") or entry["expires"] <= self.clock():
            raise RetentionExpired("restricted evidence unavailable or expired")
        return entry["expires"]

    def register(self, name, *, expires, parents=()):
        self.path(name)
        previous = self.entries.get(name, {})
        if previous.get("deleted"):
            raise RetentionExpired("deleted evidence cannot be restored")
        deadline = min([expires, previous.get("expires", expires)] +
                       [self.deadline(parent) for parent in parents])
        self.entries[name] = {"expires": deadline, "deleted": False}
        self.save()
        if deadline <= self.clock():
            self.purge()
            raise RetentionExpired("restricted evidence expired")

    def write(self, name, value, *, expires, parents=()):
        self.register(name, expires=expires, parents=parents)
        path = self.path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value), encoding="utf-8")

    def purge(self):
        deleted = 0
        for name, entry in self.entries.items():
            if entry.get("deleted") or entry["expires"] <= self.clock():
                path = self.path(name)
                if path.is_file():
                    path.unlink()
                    deleted += 1
                entry["deleted"] = True
        self.save()
        return deleted

    def read(self, name):
        self.purge()
        self.deadline(name)
        return json.loads(self.path(name).read_text(encoding="utf-8"))
