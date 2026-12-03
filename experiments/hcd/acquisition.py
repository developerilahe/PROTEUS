"""Checkpoint-scoped durable acquisition, cache and entitlement reservations."""
from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

from .authenticated import AuthLedger, AuthLedgerEntry, OPERATIONS, ProviderBlocked, fetch
from .retention import RetentionStore, retained_json, RetentionExpired

LIMITS = {"DNSniffer": 80, "WhoisFreaks": 20, "WhoisJSON": 30, "OTX": 30,
          "Pulsedive": 15, "abuse.ch": 10, "IPinfo": 20, "AbuseIPDB": 20}


class Acquisition:
    """One local checkpoint owner; caller serializes access across all runs."""

    def __init__(self, external: Path, ledger_path: Path):
        self.external = external
        self.ledger_path = ledger_path
        self.ledger = AuthLedger(max_requests=sum(LIMITS.values()), provider_limits=LIMITS)
        self.cache_hits = 0
        self.acquired_at = ""
        self.checkpoint = "PEEP-02-HCD3"
        runtime_ledger = external / "runtime-ledger.json"
        if (external / ".retention.json").exists():
            RetentionStore(external).purge()
        source = runtime_ledger if runtime_ledger.exists() else ledger_path
        if source.exists():
            saved = json.loads(source.read_text())
            self.ledger.entries = [AuthLedgerEntry(**e) for e in saved["entries"]]
            for field in ("bytes_transferred", "credits_consumed", "blocked_until",
                          "verified_free_credits"):
                setattr(self.ledger, field, saved.get(field, getattr(self.ledger, field)))
        self.external.mkdir(parents=True, exist_ok=True)

    def save(self):
        receipt = {
            **self.ledger.as_dict(), "checkpoint": self.checkpoint,
        }
        for entry in receipt["entries"]:
            operation = OPERATIONS[entry["operation"]]
            entry["url"] = f"https://{operation.host}{operation.path}"
            if entry.get("error_message"):
                entry["error_message"] = "Provider error details omitted from durable accounting"
        # No domain identifiers or raw error text in durable accounting. Deleted
        # legacy receipts stay deleted; the sanitized public ledger retains caps.
        if not RetentionStore(self.external).entries.get("runtime-ledger.json", {}).get("deleted"):
            (self.external / "runtime-ledger.json").write_text(
                json.dumps(receipt, indent=2), encoding="utf-8")
        self.ledger_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")

    def request(self, operation: str, *, params=None, form=None, path_suffix=""):
        fingerprint = hashlib.sha256(json.dumps(
            [operation, params, form, path_suffix], sort_keys=True,
        ).encode()).hexdigest()
        path = self.external / f"{fingerprint}.json"
        store = RetentionStore(self.external)
        store.purge()
        if store.entries.get(path.name, {}).get("deleted"):
            raise ProviderBlocked("retained response expired or deleted")
        if path.exists():
            try:
                cached = retained_json(path)
            except RetentionExpired:
                raise ProviderBlocked("retained response expired") from None
            if time.time() - cached["acquired_epoch"] >= 30 * 86400:
                try:
                    store.register(path.name, expires=0)
                except RetentionExpired:
                    pass
                raise ProviderBlocked("retained response expired")
            if cached.get("failure"):
                raise ProviderBlocked("previous failed attempt; explicit recovery required")
            self.cache_hits += 1
            self.acquired_at = datetime.fromtimestamp(
                cached["acquired_epoch"], timezone.utc).isoformat()
            return cached["payload"]
        op = OPERATIONS[operation]
        # Finite balances are bootstrapped by one permitted diagnostic response.
        # Subsequent calls reserve half of that balance, including failed attempts.
        for header in ("remaining-requests", "x-requests-remaining-day",
                       "x-requests-remaining-month"):
            receipts = [(i, e) for i, e in enumerate(self.ledger.entries)
                        if e.provider == op.provider and header in e.response_headers]
            if receipts:
                index, first = receipts[0]
                remaining = int(first.response_headers[header])
                subsequent = sum(e.provider == op.provider
                                 for e in self.ledger.entries[index + 1:])
                if subsequent + 1 > remaining // 2:
                    raise ProviderBlocked("presentation quota reserve reached")
        before = self.ledger.attempted
        if sum(p.stat().st_size for p in self.external.rglob("*") if p.is_file()) > 498_000_000:
            raise ProviderBlocked("research storage reserve reached")
        try:
            payload = fetch(operation, self.ledger, params=params, form=form,
                            path_suffix=path_suffix)
            if operation == "whoisfreaks.usage" and isinstance(payload, dict):
                payload.pop("apiKey", None)
            self.acquired_at = datetime.now(timezone.utc).isoformat()
            store.write(path.name, {
                "operation": operation, "acquired_epoch": time.time(), "payload": payload,
            }, expires=time.time() + 30 * 86400)
            return payload
        except Exception:
            if self.ledger.attempted > before:
                store.write(path.name, {
                    "operation": operation, "acquired_epoch": time.time(), "failure": True,
                }, expires=time.time() + 30 * 86400)
            raise
        finally:
            self.save()
