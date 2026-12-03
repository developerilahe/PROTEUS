"""HCD5 checkpoint policy: provider ceilings for verification enrichment.

Opt-in only; never changes HCD3/HCD4 defaults or production behaviour.
Bulk authoritative RDAP is intentionally absent: registry terms forbid
high-volume automated access, so registration evidence comes from the
existing entitled provider accounts instead.
"""
from pathlib import Path

from .acquisition import Acquisition
from .authenticated import OPERATIONS

LIMITS = {"DNSniffer": 30, "WhoisFreaks": 80, "WhoisJSON": 100, "OTX": 60,
          "Pulsedive": 30, "abuse.ch": 20, "IPinfo": 50, "AbuseIPDB": 50,
          "WhoisDS": 0}  # HCD4-only snapshot source; disabled in HCD5.
REPO = Path(__file__).resolve().parents[2]


class HCD5Acquisition(Acquisition):
    def __init__(self, external, ledger_path=None):
        super().__init__(external, ledger_path or REPO / "docs/peep/manifests/peep02_hcd5_acquisition_ledger.json")
        self.checkpoint = "PEEP-02-HCD5"
        self.ledger.provider_limits = LIMITS.copy()
        self.ledger.max_requests = sum(LIMITS.values())
        self.ledger.max_bytes = 100_000_000
        self.ledger.max_credits = 250
        self.ledger.whoisfreaks_credit_limit = 100
        self.ledger.operation_limits = {k: LIMITS[op.provider] for k, op in OPERATIONS.items()}