"""HCD4 checkpoint policy; opt-in only, never changes production defaults."""
from pathlib import Path

from .acquisition import Acquisition
from .authenticated import OPERATIONS

LIMITS = {"DNSniffer": 150, "WhoisFreaks": 50, "WhoisJSON": 60, "OTX": 40,
          "Pulsedive": 25, "abuse.ch": 15, "IPinfo": 30, "AbuseIPDB": 30, "WhoisDS": 5}
REPO = Path(__file__).resolve().parents[2]


class HCD4Acquisition(Acquisition):
    def __init__(self, external, ledger_path=None):
        super().__init__(external, ledger_path or REPO / "docs/peep/manifests/peep02_hcd4_acquisition_ledger.json")
        self.checkpoint = "PEEP-02-HCD4"
        self.ledger.provider_limits = LIMITS.copy()
        self.ledger.max_requests = sum(LIMITS.values())
        self.ledger.max_bytes = 300_000_000
        self.ledger.max_credits = 250
        self.ledger.whoisfreaks_credit_limit = 100
        self.ledger.operation_limits = {k: LIMITS[op.provider] for k, op in OPERATIONS.items()}
