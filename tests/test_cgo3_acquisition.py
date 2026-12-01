import importlib.util
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("cgo3_acquisition", ROOT / "scripts/eval/peep02_cgo3_acquire.py")
acquire = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acquire)


def test_budget_refuses_before_request():
    ledger = {"requests": [{"url": "https://example.org"}] * 400,
              "reserved_tool_bytes": 0}
    with pytest.raises(ValueError, match="request"):
        acquire.check_budget(ledger, 1024)


def test_reserved_bytes_count_against_limit():
    with pytest.raises(ValueError, match="transfer"):
        acquire.check_budget({"requests": [], "reserved_tool_bytes": 750_000_000}, 1)
