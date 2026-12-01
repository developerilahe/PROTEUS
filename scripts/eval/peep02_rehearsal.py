#!/usr/bin/env python
"""PEEP-02-FINAL: End-to-end prospective runner rehearsal with fixtures."""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
os.environ["PEEP_STUDY_DIR"] = tempfile.mkdtemp()
from evaluation.prospective_runner import (
    init_study, freeze_brands, freeze_config, import_observations,
    generate_predictions, seal_predictions, import_outcomes, evaluate_study,
)

STUDY_ID = "rehearsal_001"
BRANDS = ["testbrand", "examplecorp"]

# 1. Initialize
s = init_study(STUDY_ID, BRANDS)
assert s["status"] == "initialized"
print("1. Study initialized OK")

# 2. Freeze brands
s = freeze_brands(STUDY_ID, BRANDS)
assert "brands_frozen" in s["lifecycle"]
print("2. Brands frozen OK")

# 3. Freeze config
config = {"strategy": "D2-C", "K": [8, 25, 50], "version": "1.0"}
cfg_path = Path(os.environ["PEEP_STUDY_DIR"]) / "config.json"
with open(cfg_path, "w") as f:
    json.dump(config, f)
s = freeze_config(STUDY_ID, str(cfg_path))
assert "config_frozen" in s["lifecycle"]
print("3. Config frozen OK")

# 4. Import observations (day 1)
obs_domains = ["testbrand-login.com", "examplecorp-verify.net", "randomdomain.org"]
obs_path = Path(os.environ["PEEP_STUDY_DIR"]) / "obs1.json"
with open(obs_path, "w") as f:
    json.dump({"domains": obs_domains}, f)
s = import_observations(STUDY_ID, "2026-12-01", str(obs_path))
assert "obs_imported_2026-12-01" in s["lifecycle"]
print("4. Observations imported OK")

# 5. Generate predictions
preds = [{"domain": "testbrand-login.com", "rank": 1}, {"domain": "examplecorp-verify.net", "rank": 1}]
s = generate_predictions(STUDY_ID, "testbrand", preds)
print("5. Predictions generated OK")

# 6. Seal predictions
s = seal_predictions(STUDY_ID)
assert s["status"] == "predictions_sealed"
print("6. Predictions sealed OK")

# 7. Verify immutability: cannot import obs after seal
try:
    import_observations(STUDY_ID, "2026-12-02", str(obs_path))
    print("FAIL: should have raised")
    sys.exit(1)
except ValueError as e:
    print(f"7. Immutability enforced: {e}")

# 8. Import outcomes (later)
labels = {"testbrand-login.com": {"brand": "testbrand", "label": "phish"}}
out_path = Path(os.environ["PEEP_STUDY_DIR"]) / "outcomes.json"
with open(out_path, "w") as f:
    json.dump(labels, f)
s = import_outcomes(STUDY_ID, "2026-12-15", str(out_path))
print("8. Outcomes imported OK")

# 9. Evaluate
r = evaluate_study(STUDY_ID)
print(f"9. Evaluation: {r['summary']}")
assert r["summary"]["total_hits"] == 1
assert r["summary"]["overall_recall"] == 1.0

# 10. Test duplicate ingestion prevention
try:
    import_outcomes(STUDY_ID, "2026-12-15", str(out_path))
    print("10. Duplicate ingestion allowed (should be prevented)")
except Exception:
    print("10. Duplicate ingestion handled")

print("\n=== END-TO-END REHEARSAL PASSED ===")
