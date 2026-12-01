"""DIE-09 content-addressed artifact storage behind a narrow abstraction.

Metadata lives in PostgreSQL; the bytes live on a local filesystem rooted at a
single configured directory.  Object identity is an opaque UUID derived from
(tenant, SHA-256 of the bytes), so the same bytes are deduplicated *within* a
tenant but never shared across tenants -- a caller cannot learn whether another
tenant already stored the same content.  Neither the descriptor nor any API
built on it exposes a filesystem path.

Durability limits.  Writes are atomic (temporary file, fsync, rename) and the
parent directory is fsynced where the platform allows it, so committed bytes
survive an ordinary process restart.  They do NOT survive container replacement,
an ephemeral volume, volume re-creation or loss of the host.  Deployments that
need that guarantee must mount a persistent volume at ``root``; PostgreSQL
metadata alone cannot recover bytes that were never durably mounted.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

_HEX64 = frozenset("0123456789abcdef")
_NAMESPACE = uuid.UUID("6ba7b812-9dad-11d1-80b4-00c04fd430c8")


def artifact_id_for(tenant_id: uuid.UUID | str, sha256_hex: str) -> uuid.UUID:
    """Opaque, tenant-scoped artifact identity for a known content digest."""
    tenant = tenant_id if isinstance(tenant_id, uuid.UUID) else uuid.UUID(str(tenant_id))
    return uuid.uuid5(_NAMESPACE, f"{tenant.hex}:{str(sha256_hex).lower()}")


class ArtifactStorageError(RuntimeError):
    """Raised when an artifact cannot be safely read or written."""


@dataclass(frozen=True)
class ArtifactDescriptor:
    """Opaque handle returned to callers.  Contains no filesystem location."""

    artifact_id: uuid.UUID
    sha256: str
    media_type: str
    byte_length: int
    purpose: str

    def to_dict(self) -> dict[str, str | int]:
        return {
            "artifact_id": str(self.artifact_id),
            "sha256": self.sha256,
            "media_type": self.media_type,
            "byte_length": self.byte_length,
            "purpose": self.purpose,
        }


@runtime_checkable
class ArtifactStorage(Protocol):
    def put(
        self, tenant_id: uuid.UUID | str, data: bytes, *,
        media_type: str, purpose: str,
    ) -> ArtifactDescriptor: ...

    def get(
        self, tenant_id: uuid.UUID | str, artifact_id: uuid.UUID | str,
    ) -> bytes | None: ...

    def delete(
        self, tenant_id: uuid.UUID | str, artifact_id: uuid.UUID | str,
    ) -> bool: ...


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _as_uuid(value: uuid.UUID | str, field: str) -> uuid.UUID:
    try:
        return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValueError(f"invalid {field}") from exc


class FilesystemArtifactStorage:
    """Local, tenant-partitioned, content-addressed artifact backend."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self._lock = threading.RLock()

    def _object_paths(
        self, tenant_id: uuid.UUID | str, artifact_id: uuid.UUID | str,
    ) -> tuple[Path, Path]:
        tenant = _as_uuid(tenant_id, "tenant_id").hex
        artifact = _as_uuid(artifact_id, "artifact_id").hex
        directory = self.root / "tenants" / tenant / "objects"
        return directory / f"{artifact}.bin", directory / f"{artifact}.json"

    @staticmethod
    def _fsync_directory(directory: Path) -> None:
        # Windows does not allow opening a directory with os.open; the rename
        # itself is still atomic and the file was fsynced before it.
        try:
            fd = os.open(directory, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    @staticmethod
    def _write_atomic(path: Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=".die09-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
        FilesystemArtifactStorage._fsync_directory(path.parent)

    def _within_root(self, *paths: Path) -> bool:
        try:
            root = self.root.resolve()
        except OSError:
            return False
        return all(
            path.resolve().is_relative_to(root) for path in paths
        )

    @staticmethod
    def _descriptor_from_sidecar(sidecar: dict) -> ArtifactDescriptor:
        try:
            return ArtifactDescriptor(
                artifact_id=uuid.UUID(str(sidecar["artifact_id"])),
                sha256=str(sidecar["sha256"]),
                media_type=str(sidecar["media_type"]),
                byte_length=int(sidecar["byte_length"]),
                purpose=str(sidecar["purpose"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ArtifactStorageError("invalid artifact sidecar") from exc

    @staticmethod
    def _reads_correctly(content: Path, descriptor: ArtifactDescriptor) -> bool:
        try:
            data = content.read_bytes()
        except OSError:
            return False
        return (
            len(data) == descriptor.byte_length
            and len(descriptor.sha256) == 64
            and all(character in _HEX64 for character in descriptor.sha256)
            and sha256_hex(data) == descriptor.sha256
        )

    def put(
        self, tenant_id: uuid.UUID | str, data: bytes, *,
        media_type: str, purpose: str,
    ) -> ArtifactDescriptor:
        if not isinstance(data, bytes):
            raise TypeError("artifact data must be bytes")
        tenant = _as_uuid(tenant_id, "tenant_id")
        digest = sha256_hex(data)
        artifact_id = uuid.uuid5(_NAMESPACE, f"{tenant.hex}:{digest}")
        content, sidecar_path = self._object_paths(tenant, artifact_id)
        descriptor = ArtifactDescriptor(
            artifact_id=artifact_id,
            sha256=digest,
            media_type=str(media_type),
            byte_length=len(data),
            purpose=str(purpose),
        )
        with self._lock:
            if sidecar_path.exists():
                try:
                    existing = self._descriptor_from_sidecar(
                        json.loads(sidecar_path.read_text(encoding="utf-8"))
                    )
                    if (
                        existing.artifact_id == artifact_id
                        and existing.sha256 == digest
                        and self._reads_correctly(content, existing)
                    ):
                        return existing
                except (ArtifactStorageError, OSError, ValueError, json.JSONDecodeError):
                    pass  # repair an interrupted or corrupted write below
            payload = json.dumps(descriptor.to_dict(), sort_keys=True).encode("utf-8")
            self._write_atomic(content, data)
            self._write_atomic(sidecar_path, payload)
        return descriptor

    def get(
        self, tenant_id: uuid.UUID | str, artifact_id: uuid.UUID | str,
    ) -> bytes | None:
        content, sidecar_path = self._object_paths(tenant_id, artifact_id)
        with self._lock:
            try:
                descriptor = self._descriptor_from_sidecar(
                    json.loads(sidecar_path.read_text(encoding="utf-8"))
                )
            except (OSError, ValueError, json.JSONDecodeError, ArtifactStorageError):
                return None
            if descriptor.artifact_id != _as_uuid(artifact_id, "artifact_id"):
                return None
            return content.read_bytes() if self._reads_correctly(content, descriptor) else None

    def list_objects(
        self, tenant_id: uuid.UUID | str, *, limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Bounded, read-only inventory of one tenant's on-disk objects.

        Returns opaque metadata only: no raw content and no filesystem path.
        Every object is hash-verified so a reconciliation caller can identify
        interrupted, missing or corrupted writes without trusting the sidecar.
        """
        try:
            size = int(limit)
        except (TypeError, ValueError) as exc:
            raise ValueError("invalid limit") from exc
        if size < 1 or size > 1000:
            raise ValueError("invalid limit")
        tenant = _as_uuid(tenant_id, "tenant_id").hex
        directory = self.root / "tenants" / tenant / "objects"
        if not directory.is_dir():
            return []
        inventory: list[dict[str, Any]] = []
        with self._lock:
            for path in sorted(directory.glob("*.bin"))[:size]:
                sidecar_path = directory / f"{path.stem}.json"
                if not self._within_root(path, sidecar_path):
                    continue
                item: dict[str, Any] = {
                    "artifact_id": path.stem, "sha256": None,
                    "byte_length": None, "state": "SIDECAR_MISSING_OR_INVALID",
                }
                try:
                    descriptor = self._descriptor_from_sidecar(
                        json.loads(sidecar_path.read_text(encoding="utf-8"))
                    )
                except (OSError, ValueError, json.JSONDecodeError,
                        ArtifactStorageError):
                    inventory.append(item)
                    continue
                item["sha256"] = descriptor.sha256
                item["byte_length"] = descriptor.byte_length
                item["artifact_id"] = str(descriptor.artifact_id)
                item["state"] = (
                    "VALID"
                    if descriptor.artifact_id == uuid.UUID(path.stem)
                    and self._reads_correctly(path, descriptor)
                    else "CONTENT_MISSING_OR_CORRUPT"
                )
                inventory.append(item)
        return inventory

    def delete(
        self, tenant_id: uuid.UUID | str, artifact_id: uuid.UUID | str,
    ) -> bool:
        content, sidecar_path = self._object_paths(tenant_id, artifact_id)
        if not self._within_root(content, sidecar_path):
            raise ArtifactStorageError("artifact path outside configured root")
        with self._lock:
            removed = False
            for path in (content, sidecar_path):
                try:
                    path.unlink()
                    removed = True
                except FileNotFoundError:
                    pass
            return removed
