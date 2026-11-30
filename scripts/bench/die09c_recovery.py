#!/usr/bin/env python3
"""DIE-09C cross-system recovery / retention benchmark artifact generator.

Runs the real DIE-09C test module against a verified disposable loopback
PostgreSQL and records the measured per-case outcomes, denominators and hashes
in two JSON artifacts. No Neon endpoint, no new migration, no new storage
service, no deployment and no recurring destructive cleanup is involved.

Run (from the repository root):
  PYTHONDONTWRITEBYTECODE=1 python scripts/bench/die09c_recovery.py
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

ARTIFACTS = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
TEST_FILE = "tests/test_die09c_recovery.py"
SCHEMA = "die09c-recovery-v1"
DB_URL = os.environ.get(
    "DIE09C_DATABASE_URL",
    "postgresql+asyncpg://postgres:test_superuser_pw@127.0.0.1:55434/proteus",
).strip()
SYNC_URL = DB_URL.replace("postgresql+asyncpg://", "postgresql+psycopg://")

IMPL_FILES = (
    "core/artifacts/storage.py",
    "persistence/durable_store.py",
)

# (test name, case id, outcome that the case asserts)
RECOVERY_CASES = (
    ("test_write_failure_before_metadata_persistence", "F01", "write failure before metadata: no committed row"),
    ("test_successful_write_then_db_rollback_leaves_no_available_artifact", "F02", "bytes written then DB rollback: no available artifact, orphan identified"),
    ("test_process_termination_after_write_before_metadata_commit", "F03", "termination after write: bytes survive restart but metadata absent, orphan identified"),
    ("test_committed_metadata_referencing_missing_content_is_unavailable", "F04", "committed metadata + missing bytes: unavailable"),
    ("test_corrupted_bytes_fail_verification", "F05", "corrupted bytes fail hash verification"),
    ("test_concurrent_identical_artifact_writes_preserve_references", "F06", "concurrent identical writes: one identity, correct observation reference"),
    ("test_concurrent_different_artifact_writes_distinct", "F07", "concurrent different writes: distinct identities"),
    ("test_repeated_recovery_execution_is_idempotent", "F08", "repeated recovery execution: idempotent"),
    ("test_repair_requires_matching_content", "S01", "repair requires matching authorized content"),
    ("test_failed_transaction_does_not_corrupt_valid_reference", "S02", "failed transaction preserves valid references"),
    ("test_orphan_detection_bounded_dry_run_and_opaque", "S03", "orphan detection bounded, read-only, opaque"),
    ("test_expired_and_deleted_content_denied_at_store", "P01", "expired/revoked content denied at store"),
    ("test_audit_events_contain_no_restricted_content", "P02", "audit events contain no restricted raw content"),
)
RETENTION_CASES = (
    ("test_shared_reference_one_tenant_two_investigations", "R01", "one reference expires, artifact remains via other; final expiry yields eligible"),
    ("test_cross_tenant_identical_content_has_separate_identities", "R02", "cross-tenant identical bytes: separate identities, no disclosure/deletion"),
    ("test_dry_run_matches_apply_and_repeat_is_idempotent", "C01", "dry-run scope matches apply; repeated apply idempotent"),
    ("test_concurrent_cleanup_keeps_newly_referenced_artifact", "C02", "concurrent cleanup cannot remove newly referenced artifact"),
    ("test_foreign_tenant_cannot_trigger_deletion", "C03", "foreign tenant cannot trigger deletion"),
    ("test_recurring_destructive_cleanup_disabled", "C04", "recurring destructive cleanup disabled"),
)

LIMITATIONS = [
    "Filesystem bytes are written before the metadata transaction commits; there is no "
    "distributed/atomic transaction across the two systems. A crash between them can leave "
    "an orphan file or a metadata row without bytes; no atomicity is claimed.",
    "detect_orphans is a bounded, read-only dry run. Actual deletion stays in storage.delete "
    "and the explicit retention sweep; both are tenant-scoped and root-confined, and no "
    "automatic deletion is inferred from the dry run.",
    "The concurrency case widens the race window with pg_sleep(0.4) and proves the observed "
    "schedule is safe; it is not a proof of linearizability for every possible schedule.",
    "Historical APIs, screenshot endpoints, reference endpoints, reports, exports and AI "
    "context are implemented in service.py, routes.py and app.py, which are outside this "
    "subagent's ownership. Store-level lifecycle/restriction gates are measured here; those "
    "downstream surfaces are not claimed as verified by this artifact.",
    "Retention invocation authorization is enforced at the route layer (also outside this "
    "ownership). The measured C03 case proves tenant scoping of the store, not end-user "
    "authorization of a retention request.",
    "Filesystem bytes survive an ordinary process restart on the same volume; container, "
    "ephemeral-volume or host replacement is not covered.",
    "Audit events record opaque artifact/observation identifiers and reason codes only; no "
    "raw content or filesystem path is written to them.",
]

CORRECTIONS = [
    {
        "file": "persistence/durable_store.py",
        "change": "_assert_artifacts_active now SELECTs ... FOR UPDATE in deterministic "
                  "artifact_id order, so reference creation locks the same artifact rows "
                  "that retention candidate selection locks with SKIP LOCKED.",
        "reason": "A cleanup sweep could previously delete bytes for an artifact that a "
                  "concurrent observation had just started referencing.",
    },
    {
        "file": "persistence/durable_store.py",
        "change": "retention candidate SQL orders by artifact_id before LIMIT/SKIP LOCKED and "
                  "re-checks live ACTIVE references with a fresh statement while locks are held.",
        "reason": "The candidate predicate ran on an older statement snapshot; a writer that "
                  "committed while locks were acquired was invisible to it.",
    },
    {
        "file": "core/artifacts/storage.py",
        "change": "Added bounded, read-only list_objects() with hash verification and an "
                  "explicit root-confinement check used by both listing and delete().",
        "reason": "No safe way existed to identify orphaned files after a partial write or "
                  "process termination.",
    },
    {
        "file": "persistence/durable_store.py",
        "change": "Added bounded, read-only detect_orphans() reconciliation API.",
        "reason": "Cross-system reconciliation required a dry-run that reports files without "
                  "metadata and metadata without valid bytes, without deleting anything.",
    },
]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def verify_disposable() -> dict[str, Any] | None:
    if any(name.startswith("NEON_") and value.strip()
           for name, value in os.environ.items()):
        return None
    if not DB_URL:
        return None
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url

    parsed = make_url(DB_URL)
    host = (parsed.host or "").lower()
    if host not in {"127.0.0.1", "localhost", "::1"} or parsed.port != 55434:
        return None
    if (parsed.database or "") != "proteus":
        return None
    engine = create_engine(SYNC_URL, connect_args={"connect_timeout": 5})
    try:
        with engine.connect() as connection:
            identity = connection.execute(text(
                "select current_database(), current_user, inet_server_addr()::text"
            )).one()
            marker = connection.execute(text(
                "select environment, marker from public.proteus_disposable_marker where id=1"
            )).one()
            version = connection.execute(text("select version_num from alembic_version")).one()
        if marker[0] != "disposable-test" or marker[1] != "die07b-disposable-marker":
            return None
        return {
            "classification": "DISPOSABLE_LOOPBACK_POSTGRESQL",
            "database": identity[0], "role": identity[1],
            "server_address": identity[2], "marker": marker[1],
            "alembic_version": version[0], "neon": False,
        }
    except Exception:
        return None
    finally:
        engine.dispose()


def git_head() -> str:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=str(ROOT),
            capture_output=True, text=True, timeout=30,
        )
        return result.stdout.strip() if result.returncode == 0 else "unavailable"
    except Exception:
        return "unavailable"


def run_pytest() -> tuple[str, dict[str, str]]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    command = [sys.executable, "-m", "pytest", TEST_FILE, "-v", "--tb=line"]
    result = subprocess.run(
        command, cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=600,
    )
    outcomes: dict[str, str] = {}
    for line in (result.stdout + result.stderr).splitlines():
        match = re.search(r"::(test_[A-Za-z0-9_]+)\s+(PASSED|FAILED|ERROR|SKIPPED|XFAILED)", line)
        if match:
            outcomes[match.group(1)] = match.group(2)
    summary = result.stdout.strip()[-2000:] + result.stderr.strip()[-2000:]
    return summary, outcomes


def case_records(cases: tuple[tuple[str, str, str], ...], outcomes: dict[str, str]) -> list[dict[str, Any]]:
    return [
        {
            "id": case_id, "test": name, "asserted_outcome": description,
            "outcome": outcomes.get(name, "NOT_RUN"),
        }
        for name, case_id, description in cases
    ]


def denominators(cases: list[dict[str, Any]], required: int) -> dict[str, Any]:
    passed = sum(1 for case in cases if case["outcome"] == "PASSED")
    return {
        "required_cases": required,
        "executed_cases": sum(1 for case in cases if case["outcome"] != "NOT_RUN"),
        "passed_cases": passed,
        "failed_cases": sum(1 for case in cases
                            if case["outcome"] in {"FAILED", "ERROR"}),
        "all_required_cases_passed": passed == required == len(cases),
        "note": "denominator is the declared case list, not a sampled subset",
    }


def write_artifact(name: str, payload: dict[str, Any]) -> None:
    (ARTIFACTS / f"{name}.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def main() -> int:
    identity = verify_disposable()
    impl = {path: sha256_file(ROOT / path) for path in IMPL_FILES}
    test_sha = sha256_file(ROOT / TEST_FILE)
    script_sha = sha256_file(Path(__file__))
    config = {
        "database_marker": "die07b-disposable-marker",
        "port": 55434, "database": "proteus",
        "artifact_retention_days": 180, "observation_retention_days": 180,
        "storage_root": "approved temporary directory, removed after each case",
        "storage_backend": "FilesystemArtifactStorage",
        "bytecode": "PYTHONDONTWRITEBYTECODE=1",
        "neon": False, "recurring_cleanup": False,
    }
    config_hashes = {
        "database_identity": sha256_json(identity or {}),
        "retention_policy": sha256_json({
            k: config[k] for k in
            ("artifact_retention_days", "observation_retention_days", "recurring_cleanup")
        }),
        "storage_policy": sha256_json({
            k: config[k] for k in ("storage_root", "storage_backend", "bytecode")
        }),
    }
    summary, outcomes = run_pytest()
    execution_sha = sha256_json({
        "schema": SCHEMA, "git_head": git_head(), "implementation": impl,
        "test_sha256": test_sha, "script_sha256": script_sha,
        "config_hashes": config_hashes, "command": [TEST_FILE, "-v", "--tb=line"],
    })
    common = {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "status": "MEASURED" if identity is not None else "UNAVAILABLE",
        "execution_sha": execution_sha,
        "implementation_sha": {
            "git_head": git_head(), "files": impl,
        },
        "config_hashes": config_hashes,
        "database_identity": identity,
        "python": sys.version.split()[0],
        "pytest_summary_tail": summary,
        "corrections": CORRECTIONS,
        "consistency_limitations": LIMITATIONS,
        "atomicity_claimed": False,
        "recurring_destructive_cleanup": False,
        "neon_used": False,
    }

    recovery = case_records(RECOVERY_CASES, outcomes)
    retention = case_records(RETENTION_CASES, outcomes)
    write_artifact("die09c_recovery", {
        **common,
        "artifact": "die09c_recovery",
        "scope": "Eight storage-failure scenarios plus repair, transaction-safety, "
                 "orphan-detection and audit gates on the verified disposable database.",
        "cases": recovery,
        "denominators": denominators(recovery, required=13),
    })
    write_artifact("die09c_retention", {
        **common,
        "artifact": "die09c_retention",
        "scope": "Shared-reference retention, cross-tenant isolation, cleanup correctness "
                 "and concurrent-reference safety on the verified disposable database.",
        "cases": retention,
        "denominators": denominators(retention, required=6),
        "shared_reference_policy": {
            "same_tenant_two_investigations": "one reference expiry keeps bytes; final permitted "
                                              "expiry makes the artifact a cleanup candidate",
            "cross_tenant_identical_bytes": "separate identities, no existence disclosure, "
                                            "no cross-tenant retrieval or deletion",
            "cleanup": "explicit dry-run then apply; idempotent; no recurring job",
        },
    })
    failed = [case for case in recovery + retention if case["outcome"] != "PASSED"]
    print(f"die09c: cases={len(recovery) + len(retention)} "
          f"passed={len(recovery) + len(retention) - len(failed)} "
          f"failed={len(failed)} execution_sha={execution_sha}")
    return 1 if failed or identity is None else 0


if __name__ == "__main__":
    raise SystemExit(main())
