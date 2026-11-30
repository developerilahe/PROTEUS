"""Opt-in configuration; no Wazuh credentials or network client required."""
import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class WazuhConfig:
    enabled: bool = False
    log_directory: Path = Path("data/siem")

    @classmethod
    def from_env(cls):
        return cls(
            enabled=os.getenv("PROTEUS_SIEM_ENABLED", "").lower() in {"1", "true", "yes"},
            log_directory=Path(os.getenv("PROTEUS_SIEM_LOG_DIRECTORY", "data/siem")),
        )
