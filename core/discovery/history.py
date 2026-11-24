"""Persist and compare PROTEUS discovery results across scans.

A first-seen candidate is new to the monitoring history; it is not
necessarily newly registered, live, or malicious.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from ..normalize import to_ascii


@dataclass(frozen=True)
class HistoryComparison:
    newly_discovered: tuple[str, ...]
    previously_seen: tuple[str, ...]
    no_longer_present: tuple[str, ...]


def _normalize_domains(domains: Iterable[str]) -> set[str]:
    output: set[str] = set()
    for domain in domains:
        if not isinstance(domain, str):
            raise ValueError("All domains must be strings")
        normalized = to_ascii(domain).strip().lower()
        if not normalized or "." not in normalized:
            raise ValueError(f"Invalid domain: {domain!r}")
        output.add(normalized)
    return output


def load_history(path: str | Path) -> set[str]:
    """Load a stored list of domains. A missing file means no prior scan."""
    path = Path(path)
    if not path.exists():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"Cannot read discovery history: {path}") from error
    if not isinstance(data, dict) or not isinstance(data.get("domains"), list):
        raise ValueError("Discovery history must have a 'domains' list")
    return _normalize_domains(data["domains"])


def compare_history(
    current_domains: Iterable[str],
    previous_domains: Iterable[str],
) -> HistoryComparison:
    """Compare complete snapshots without changing either collection."""
    current = _normalize_domains(current_domains)
    previous = _normalize_domains(previous_domains)
    return HistoryComparison(
        newly_discovered=tuple(sorted(current - previous)),
        previously_seen=tuple(sorted(current & previous)),
        no_longer_present=tuple(sorted(previous - current)),
    )


def save_history(path: str | Path, domains: Iterable[str]) -> None:
    """Explicitly save the latest complete scan snapshot."""
    path = Path(path)
    payload = {"domains": sorted(_normalize_domains(domains))}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
