"""Append-only JSONL with restart-safe deduplication and per-tenant files."""
import json
import logging
import os
import threading
import time
from contextlib import contextmanager
from uuid import UUID

from .config import WazuhConfig
from .events import SecurityEvent

logger = logging.getLogger(__name__)
_PROCESS_LOCK = threading.Lock()


@contextmanager
def _file_lock(path):
    # Separate lock file survives log rotation. Never wait indefinitely for a
    # second worker. Local filesystems only; NFS locking is not supported.
    with path.open("a+b") as lock:
        lock.seek(0, os.SEEK_END)
        if not lock.tell():
            lock.write(b"0")
            lock.flush()
        deadline = time.monotonic() + 1
        while True:
            try:
                lock.seek(0)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("SIEM log lock unavailable") from None
                time.sleep(0.01)
        try:
            yield
        finally:
            lock.seek(0)
            if os.name == "nt":
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(lock, fcntl.LOCK_UN)


class JsonlExporter:
    def __init__(self, config=None):
        self.config = config or WazuhConfig.from_env()
        self.failed = False

    def write(self, events):
        """Return appended count. Errors never propagate into scan execution.

        The JSONL journal is the deduplication authority (including rotated
        *.jsonl archives). No fragile sidecar transaction is needed. A partial
        last line from a terminated writer is removed before the next append.
        """
        self.failed = False
        if not self.config.enabled:
            return 0
        count = 0
        try:
            grouped = {}
            for event in events:
                event = SecurityEvent.model_validate(event)
                grouped.setdefault(str(event.organization_id), []).append(event)
            for tenant, batch in grouped.items():
                tenant = str(UUID(tenant))
                folder = self.config.log_directory / tenant
                folder.mkdir(parents=True, exist_ok=True, mode=0o700)
                with _PROCESS_LOCK, _file_lock(folder / ".writer.lock"):
                    path = folder / "events.jsonl"
                    seen = set()
                    for journal in folder.glob("*.jsonl"):
                        with journal.open("rb") as stream:
                            for line in stream:
                                if not line.endswith(b"\n"):
                                    if journal != path:
                                        raise ValueError("incomplete archived SIEM journal")
                                    break
                                record = json.loads(line)
                                if record.get("organization_id") != tenant:
                                    raise ValueError("SIEM journal tenant mismatch")
                                seen.add(record["event_id"])
                    with path.open("a+b") as stream:
                        stream.seek(0)
                        end = 0
                        for line in stream:
                            if not line.endswith(b"\n"):
                                break
                            end = stream.tell()
                        stream.seek(end)
                        stream.truncate()
                        for event in batch:
                            key = str(event.event_id)
                            if key in seen:
                                continue
                            start = stream.tell()
                            try:
                                stream.write((event.model_dump_json() + "\n").encode("utf-8"))
                                stream.flush()
                                os.fsync(stream.fileno())
                            except Exception:
                                stream.seek(start)
                                stream.truncate()
                                raise
                            seen.add(key)
                            count += 1
        except Exception:
            self.failed = True
            # Do not log exception text, event payloads, paths or credentials.
            logger.warning("PROTEUS SIEM export unavailable; scan execution continues")
        return count
