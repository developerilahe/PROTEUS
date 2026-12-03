"""Explicit per-tenant automatic selection with durable campaign reservations."""
import json
from pathlib import Path
import sqlite3
import time
import socket
import ssl
from uuid import UUID
from datetime import datetime, timezone

from .inspection_policy import eligibility
from .inspection_transport import resolve_public, fetch_public
from .inspection_evidence import EvidenceStore


class Controller:
    def __init__(self, root):
        self.root = Path(root)
        EvidenceStore(self.root/"evidence")  # validates external boundary
        self.root.mkdir(parents=True, exist_ok=True)
        with self.db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS configuration(tenant TEXT PRIMARY KEY, enabled INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS reservations(
                  id INTEGER PRIMARY KEY, tenant TEXT, hostname TEXT, created REAL,
                  reserved_bytes INTEGER, state TEXT, reason TEXT, actual_bytes INTEGER DEFAULT 0);
            """)

    def db(self):
        return sqlite3.connect(self.root/"inspection-control.sqlite", timeout=10)

    def configure(self, tenant, enabled):
        tenant = str(UUID(str(tenant)))
        with self.db() as db:
            db.execute("INSERT INTO configuration VALUES (?,?) ON CONFLICT(tenant) DO UPDATE SET enabled=excluded.enabled",
                       (tenant, int(enabled)))

    def scope(self):
        # Operator-authored allowlist, never derived from brand resemblance.
        path = self.root/"approved-hcd5-inspection-scope.json"
        if not path.exists():
            return {}
        data = json.loads(path.read_text())
        if data.get("cohort") != "existing-HCD5" or len(data.get("targets", [])) > 32:
            raise ValueError("invalid_approved_scope")
        return {r["hostname"]: r for r in data["targets"]
                if r.get("permission") == "ordinary-public-viewing" and r.get("permission_basis")}

    def run(self, tenant, run, capture):
        tenant = str(UUID(str(tenant)))
        with self.db() as db:
            configured = db.execute("SELECT enabled FROM configuration WHERE tenant=?", (tenant,)).fetchone()
        if not configured or not configured[0]:
            return {"status": "DISABLED", "considered": 0, "records": [], "skipped": []}
        if run.get("checkpoint") != "HCD5":
            raise ValueError("existing_hcd5_cohort_required")
        scope = self.scope()
        records, skipped = [], []
        for original in run.get("candidates", []):
            host = original["canonical_hostname"]
            if host not in scope:
                skipped.append({"identity": host, "reason": "SCOPE_OR_PERMISSION_UNESTABLISHED"})
                continue
            verification = original.get("verification") or {}
            source = next((s for s in original.get("source_ids", []) if s in scope[host]["permitted_sources"]), None)
            if not original.get("observed") or not verification.get("investigation_ready") or source is None:
                skipped.append({"identity": host, "reason": "INELIGIBLE_VERIFIED_CANDIDATE"})
                continue
            # At most one sequential context per invocation, campaign reservation
            # prevents concurrent captures across organizations/processes.
            with self.db() as db:
                db.execute("BEGIN IMMEDIATE")
                count, reserved = db.execute("SELECT count(*), coalesce(sum(reserved_bytes),0) FROM reservations").fetchone()
                distinct = db.execute("SELECT count(DISTINCT hostname) FROM reservations").fetchone()[0]
                fresh = db.execute("SELECT 1 FROM reservations WHERE tenant=? AND hostname=? AND state='SUCCESS' AND created>?",
                                   (tenant, host, time.time()-3600)).fetchone()
                busy = db.execute("SELECT 1 FROM reservations WHERE state='RUNNING'").fetchone()
                seen = db.execute("SELECT 1 FROM reservations WHERE hostname=?", (host,)).fetchone()
                # Reserve six hops per attempt, giving <=60 potential navigations.
                if count >= 10 or reserved+2_000_000 > 150_000_000 or (distinct >= 32 and not seen) or busy or fresh:
                    skipped.append({"identity": host, "reason": "QUOTA_FRESHNESS_OR_BUSY"})
                    continue
                cursor = db.execute("INSERT INTO reservations(tenant,hostname,created,reserved_bytes,state) VALUES (?,?,?,?,'RUNNING')",
                                    (tenant, host, time.time(), 2_000_000))
                reservation = cursor.lastrowid
            state, reason, actual = "FAILED", "NOT_COMPLETED", 0
            try:
                addresses = resolve_public(host)
                candidate = {**original, "source": source, "investigation_ready": True,
                             "resolved_at": datetime.now(timezone.utc).isoformat(), "public_addresses": addresses}
                valid, reason = eligibility(candidate, {
                    "enabled": True, "approved_scope": list(scope), "permitted_sources": scope[host]["permitted_sources"],
                    "isolated_transport_verified": True}, remaining=1)
                if not valid:
                    skipped.append({"identity": host, "reason": reason})
                    continue
                acquired = fetch_public("https://"+host+"/", set(scope), max_bytes=262144, timeout=10)
                actual = acquired["bytes"]
                if acquired["status"] in (401, 403, 429) or not any(
                    "text/html" in v.lower() for k,v in acquired["headers"].items() if k.lower() == "content-type"):
                    raise ValueError("ACCESS_RESTRICTED_OR_NON_HTML")
                records.extend(capture(acquired))
                state, reason = "SUCCESS", "PUBLIC_HTML_OFFLINE_RENDER"
            except Exception as exc:
                reason = ("DNS_FAILURE" if isinstance(exc, socket.gaierror) else
                          "TLS_FAILURE" if isinstance(exc, ssl.SSLError) else
                          "NAVIGATION_TIMEOUT" if isinstance(exc, TimeoutError) else
                          str(exc) if isinstance(exc, ValueError) else "CAPTURE_FAILURE")
                skipped.append({"identity": host, "reason": reason})
            finally:
                with self.db() as db:
                    db.execute("UPDATE reservations SET state=?,reason=?,actual_bytes=? WHERE id=?",
                               (state, reason, actual, reservation))
        return {"status": "COMPLETE", "considered": len(run.get("candidates", [])),
                "records": records, "skipped": skipped,
                "rendering": "network-none static HTML replay; external page assets unavailable"}
