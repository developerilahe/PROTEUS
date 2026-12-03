"""Fail closed before browser authentication or application requests."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import time

from sqlalchemy.engine import make_url
from db_safety import ALL_DB_VARS, verify_test_database


def validate_environment(env):
    required = {
        "PROTEUS_ENV": "development",
        "PROTEUS_ACCEPTANCE_MODE": "disposable-local",
        "PROTEUS_API_TARGET": "http://127.0.0.1:8000",
        "PROTEUS_ACCEPTANCE_ORIGIN": "http://127.0.0.1:3000",
        "PROTEUS_ENABLE_EXPERIMENTAL_DISCOVERY": "1",
        "PROTEUS_ENABLE_EXPERIMENTAL_DETECTION": "1",
        "PYTHON_DOTENV_DISABLED": "1",
    }
    if any(env.get(k) != v for k, v in required.items()):
        raise ValueError("acceptance_environment_mismatch")
    if len(env.get("PROTEUS_ACCEPTANCE_NONCE", "")) < 32:
        raise ValueError("acceptance_nonce_missing")
    for key, value in env.items():
        if value and (key.upper() in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "VITE_API_BASE_URL"}
                      or key.upper().startswith("NEON_")):
            raise ValueError("external_routing_configuration")
    names = set(ALL_DB_VARS) | {k for k in env if "DATABASE_URL" in k}
    for key in names:
        value = env.get(key)
        if not value:
            if key in ALL_DB_VARS:
                raise ValueError("missing_database_configuration")
            continue
        url = make_url(value)
        if url.host != "127.0.0.1" or url.port != 55440 or url.database != "proteus":
            raise ValueError("non_disposable_database")
        if url.query:
            raise ValueError("database_routing_override")
    if env["PROTEUS_DATABASE_URL"] != env["PROTEUS_TEST_DATABASE_URL"]:
        raise ValueError("application_database_mismatch")
    if env["PROTEUS_MIGRATION_DATABASE_URL"] != env["PROTEUS_TEST_MIGRATION_DATABASE_URL"]:
        raise ValueError("migration_database_mismatch")


def validate_receipt(receipt, env, listeners, now):
    if receipt.get("nonce") != env["PROTEUS_ACCEPTANCE_NONCE"]:
        raise ValueError("server_nonce_mismatch")
    if not 0 <= now - receipt.get("created", 0) <= 3600:
        raise ValueError("server_receipt_expired")
    if receipt.get("frontend") != env["PROTEUS_ACCEPTANCE_ORIGIN"]:
        raise ValueError("frontend_origin_mismatch")
    if receipt.get("api") != env["PROTEUS_API_TARGET"]:
        raise ValueError("hosted_proxy_rejected")
    if receipt.get("host") != "127.0.0.1" or receipt.get("proxy_count") != 1:
        raise ValueError("unexpected_proxy_routing")
    if listeners.get(3000) != receipt.get("pid"):
        raise ValueError("frontend_listener_mismatch")
    if listeners.get(8000) != receipt.get("backend_pid"):
        raise ValueError("backend_listener_mismatch")
    if receipt.get("database_verified") is not True:
        raise ValueError("backend_database_unverified")


def preflight():
    validate_environment(os.environ)
    receipt = json.loads(Path(os.environ["PROTEUS_ACCEPTANCE_RECEIPT"]).read_text())
    # Inspect local socket owners without making any application request.
    raw = subprocess.check_output([
        "powershell.exe", "-NoProfile", "-Command",
        "Get-NetTCPConnection -State Listen | Where-Object {$_.LocalPort -in @(3000,8000)} "
        "| Select-Object LocalAddress,LocalPort,OwningProcess | ConvertTo-Json -Compress",
    ], text=True)
    entries = json.loads(raw)
    if isinstance(entries, dict):
        entries = [entries]
    if any(row["LocalAddress"] != "127.0.0.1" for row in entries):
        raise ValueError("non_loopback_listener")
    listeners = {row["LocalPort"]: row["OwningProcess"] for row in entries}
    validate_receipt(receipt, os.environ, listeners, time.time())
    if verify_test_database() != "B":
        raise ValueError("disposable_database_required")
    return receipt
