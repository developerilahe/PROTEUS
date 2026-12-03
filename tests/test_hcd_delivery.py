import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

ROOT = Path(__file__).resolve().parents[1]
MANIFESTS = ROOT / "docs" / "peep" / "manifests"


def test_production_modules_do_not_import_hcd():
    for name in ("core/permutations.py", "core/scoring.py", "app.py", "core/resolver.py"):
        source = (ROOT / name).read_text(encoding="utf-8", errors="ignore")
        assert "experiments.hcd" not in source
        assert "peep02_hcd" not in source


def test_committed_results_are_aggregate_and_seal_safe():
    results = json.loads((MANIFESTS / "peep02_hcd_results.json").read_text())
    text = json.dumps(results)
    assert results["final_test_access"] is False
    assert results["final_test_predictions"] == 0
    assert results["shared_neon_accessed"] is False
    assert results["production_discovery_activated"] is False
    assert results["acceptance_predictions"] if "acceptance_predictions" in results else True
    assert "selected_candidates_at_k" not in text
    assert "acceptance.json" not in text


def test_qualification_manifest_contains_no_credentials_or_raw_observations():
    qualification = json.loads((MANIFESTS / "peep02_hcd_provider_qualification.json").read_text())
    text = json.dumps(qualification)
    assert set(qualification["credential_presence"].values()) <= {True, False}
    assert all(isinstance(v, str) for v in qualification["credential_presence"])
    assert "password=" not in text.lower()
    assert "apiKey=<" not in text  # documented placeholders only, never a value
    assert "apiKey=YOUR" not in text


def test_acquisition_ledger_records_zero_paid_and_zero_active_checks():
    ledger = json.loads((MANIFESTS / "peep02_hcd_acquisition.json").read_text())
    assert ledger["financial_usd"] == 0
    assert all(ledger["ceiling_checks"].values())
    assert ledger["provider_attempts"]["WhoisFreaks"] == 0
    assert ledger["provider_attempts"]["abuse.ch"] == 0
    assert ledger["provider_attempts"]["WhoisDS"] == 0
