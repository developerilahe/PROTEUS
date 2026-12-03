"""Tenant-bound experimental capture storage, integrity and physical expiry."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import time
from uuid import UUID, uuid4


class EvidenceStore:
    def __init__(self, root: Path):
        self.root = root.resolve()
        if self.root.is_relative_to(Path(__file__).resolve().parents[2]):
            raise ValueError("external_evidence_directory_required")

    def _tenant(self, tenant):
        return self.root / str(UUID(str(tenant)))

    def purge_all(self):
        removed = 0
        if self.root.exists():
            for tenant in self.root.iterdir():
                if tenant.is_dir():
                    removed += self.purge(tenant.name)
        return removed

    def purge(self, tenant, now=None):
        now = time.time() if now is None else now
        removed = 0
        for path in self._tenant(tenant).glob("*/record.json"):
            record = json.loads(path.read_text())
            if record["expires_at"] <= now:
                shutil.rmtree(path.parent)
                removed += 1
        return removed

    def put(self, tenant, metadata, *, screenshot=None, html=None, ttl=86400):
        if not 0 < ttl <= 30*86400:
            raise ValueError("invalid_retention")
        if screenshot is not None and (len(screenshot) > 8_000_000 or not screenshot.startswith(b"\x89PNG\r\n\x1a\n")):
            raise ValueError("invalid_screenshot")
        raw_html = html.encode("utf-8") if html is not None else None
        if raw_html is not None and len(raw_html) > 262144:
            raise ValueError("html_limit")
        self.purge(tenant)
        tenant_root = self._tenant(tenant)
        size = sum(p.stat().st_size for p in self.root.rglob("*") if p.is_file())
        if size + len(screenshot or b"") + len(raw_html or b"") + 100000 > 250_000_000:
            raise ValueError("storage_quota_exceeded")
        identifier = str(uuid4())
        path = tenant_root / identifier
        path.mkdir(parents=True)
        record = {**metadata, "id": identifier, "organization_id": str(UUID(str(tenant))),
                  "stored_at": time.time(), "expires_at": time.time()+ttl, "artifacts": {}}
        try:
            for name, raw in (("screenshot.png", screenshot), ("snapshot.html", raw_html)):
                if raw is not None:
                    (path/name).write_bytes(raw)
                    record["artifacts"][name] = {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
            (path/"record.json").write_text(json.dumps(record, allow_nan=False)+"\n", encoding="utf-8")
        except Exception:
            shutil.rmtree(path)
            raise
        return record

    def get(self, tenant, identifier):
        self.purge(tenant)
        path = self._tenant(tenant) / str(UUID(identifier)) / "record.json"
        record = json.loads(path.read_text())
        if record["organization_id"] != str(UUID(str(tenant))):
            raise FileNotFoundError("evidence_not_found")
        return record

    def artifact(self, tenant, identifier, kind):
        if kind not in {"screenshot.png", "snapshot.html"}:
            raise FileNotFoundError("artifact_not_found")
        record = self.get(tenant, identifier)
        expected = record["artifacts"].get(kind)
        if expected is None:
            raise FileNotFoundError("artifact_unavailable")
        path = self._tenant(tenant) / str(UUID(identifier)) / kind
        raw = path.read_bytes()
        if len(raw) != expected["bytes"] or hashlib.sha256(raw).hexdigest() != expected["sha256"]:
            raise ValueError("artifact_integrity_failure")
        return raw

    def list(self, tenant):
        self.purge(tenant)
        return sorted([json.loads(p.read_text()) for p in self._tenant(tenant).glob("*/record.json")],
                      key=lambda r: r["stored_at"], reverse=True)[:100]


async def retention_worker(root):
    import asyncio
    store = EvidenceStore(Path(root)/"evidence")
    while True:
        await asyncio.to_thread(store.purge_all)
        await asyncio.sleep(60)
