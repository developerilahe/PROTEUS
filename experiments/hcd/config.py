"""Secure, explicit environment loading for HCD2.

Resolves the discrepancy between the application runtime (which used
``load_dotenv()`` from the working directory) and the evaluation runner (which
read no .env at all). No value is ever returned in a report, printed, hashed
or written to Git.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any, Mapping

from .qualification import ENV_KEYS

POLICY_VERSION = "hcd2-config-v1"
ENV_FILE_VAR = "PROTEUS_ENV_FILE"


class ConfigurationError(RuntimeError):
    """Raised when an explicitly configured env file cannot be used."""


def _candidate_paths(root: Path) -> list[Path]:
    explicit = os.environ.get(ENV_FILE_VAR, "").strip()
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    else:
        candidates.append(root / ".env")
        candidates.append(root.parent / "proteus" / ".env")
        candidates.append(Path.home() / "proteus" / ".env")
    return candidates


def resolve_env_path(root: Path | None = None, environ: Mapping[str, str] | None = None) -> Path | None:
    base = Path(root) if root is not None else Path.cwd()
    source = os.environ if environ is None else environ
    explicit = str(source.get(ENV_FILE_VAR, "")).strip()
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            raise ConfigurationError("explicitly configured env file does not exist")
        return path.resolve()
    for path in _candidate_paths(base):
        if path.is_file():
            return path.resolve()
    return None


def load_environment(root: Path | None = None, *, override: bool = False,
                     providers_only: bool = False) -> dict[str, str]:
    """Load the resolved .env into os.environ for runtime and runner parity.

    Only keys that are absent (or explicitly overridden) are injected. The
    returned mapping contains only key names and presence booleans, never
    values.
    """
    path = resolve_env_path(root)
    if path is None:
        return credential_status()
    try:
        from dotenv import dotenv_values  # type: ignore

        values = dotenv_values(str(path))
    except Exception as exc:  # pragma: no cover - defensive
        raise ConfigurationError(f"env file could not be parsed: {type(exc).__name__}") from exc
    if not isinstance(values, dict):
        raise ConfigurationError("env file did not yield a mapping")
    for key, value in values.items():
        if providers_only and key not in ENV_KEYS:
            continue
        if not isinstance(key, str) or not key.isidentifier():
            continue
        if value is None:
            continue
        if override or key not in os.environ:
            os.environ[key] = str(value)
    return credential_status()


def credential_status(environ: Mapping[str, str] | None = None,
                      root: Path | None = None) -> dict[str, str]:
    """Report PRESENT / MISSING / CONFIGURATION_ERROR. No values returned."""
    try:
        resolve_env_path(root, environ)
    except ConfigurationError:
        return {key: "CONFIGURATION_ERROR" for key in ENV_KEYS}
    source = os.environ if environ is None else environ
    status: dict[str, str] = {}
    for key in ENV_KEYS:
        raw = source.get(key)
        if raw is None or not str(raw).strip():
            status[key] = "MISSING"
        elif len(str(raw).strip()) < 8:
            status[key] = "CONFIGURATION_ERROR"
        else:
            status[key] = "PRESENT"
    return status


def git_tracks_env(root: Path | None = None) -> bool:
    base = Path(root) if root is not None else Path.cwd()
    try:
        tracked = subprocess.check_output(
            ["git", "-C", str(base), "ls-files", "--", ".env"],
            stderr=subprocess.DEVNULL, text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return False
    return bool(tracked.strip())


def env_file_receipt(root: Path | None = None) -> dict[str, Any]:
    """Metadata only: resolved path name, byte length, tracked status."""
    path = resolve_env_path(root)
    return {
        "schema": POLICY_VERSION,
        "env_file_resolved": path is not None,
        "env_file_name": path.name if path else None,
        "env_file_bytes": path.stat().st_size if path else 0,
        "env_file_ignored": not git_tracks_env(root),
        "env_file_variable": ENV_FILE_VAR,
        "values_disclosed": False,
    }
