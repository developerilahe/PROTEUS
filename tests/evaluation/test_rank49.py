"""Rank-49 investigation: real generator + real scheduler, fully offline.

Target: historical CP9.2A positive ``kuronekoyamato.top`` for official brand
``kuronekoyamato.co.jp`` (dataset brand id ``yamatotransport``). The point of
this test is that rank 49 is NOT a naive Top-8 pick: the actual
VerificationScheduler denies it because the 8-request budget is exhausted.
"""
from __future__ import annotations

import csv
import importlib.util
import json
import sys
from pathlib import Path

import pytest

# See test_baseline.py: `tests/evaluation` shadows the repository package under
# pytest's default import mode.
_REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO_ROOT))
_EVALUATION_PKG = _REPO_ROOT / "evaluation"
if "die02_eval" not in sys.modules:
    _spec = importlib.util.spec_from_file_location(
        "die02_eval", _EVALUATION_PKG / "__init__.py",
        submodule_search_locations=[str(_EVALUATION_PKG)],
    )
    _module = importlib.util.module_from_spec(_spec)
    sys.modules["die02_eval"] = _module
    _spec.loader.exec_module(_module)

from die02_eval.adapters.baseline import (
    BaselineAdapter,
    VERIFICATION_REQUEST_CAP,
    to_ascii,
)
from die02_eval.offline import offline_boundary
from die02_eval.replay import attribute_loss

REPO_ROOT = Path(__file__).resolve().parents[2]
CP92A_DATA = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\cp92a-data")
BRANDS_CSV = CP92A_DATA / "brands.csv"
BASELINE_RESULTS = REPO_ROOT / "tests" / "cp92a" / "data" / "baseline_results.json"
ARTIFACT_PATH = (
    REPO_ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
    / "die02_rank49_trace.json"
)

OFFICIAL_BRAND = "kuronekoyamato.co.jp"
DATASET_BRAND_ID = "yamatotransport"
TARGET = "kuronekoyamato.top"
EXPECTED_ZERO_BASED_RANK = 48
EXPECTED_TOTAL_CANDIDATES = 419


def verify_official_brand_from_cp92a_data() -> dict | None:
    """Resolve the exact brand id/official domain from the external snapshot."""
    if not BRANDS_CSV.exists():
        return None
    with BRANDS_CSV.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            website = (row.get("website") or "").strip()
            host = website.split("//", 1)[-1].split("/", 1)[0].lower()
            if host in {OFFICIAL_BRAND, "www." + OFFICIAL_BRAND}:
                return {
                    "brand_id": row["identifier"],
                    "brand_name": row["name"],
                    "website": website,
                    "official_domain": host.removeprefix("www."),
                }
    return None


def verify_committed_rank() -> dict | None:
    """Cross-check the historical 0-based rank from the committed result JSON."""
    if not BASELINE_RESULTS.exists():
        return None
    data = json.loads(BASELINE_RESULTS.read_text(encoding="utf-8"))
    matches = []
    for task in data.get("tasks", {}).values():
        matches.extend(
            item for item in task.get("matched", [])
            if item.get("domain") == TARGET
        )
    return matches[0] if matches else None


def trace_rank49() -> dict:
    """Replay rank 49 through the ACTUAL production generator and scheduler."""
    adapter = BaselineAdapter()
    with offline_boundary():
        candidates = adapter.generate(OFFICIAL_BRAND, rank=True)
        target_indexes = [
            index for index, candidate in enumerate(candidates)
            if candidate.domain == TARGET
        ]
        if len(target_indexes) != 1:
            raise AssertionError(f"expected one generated target, got {target_indexes}")
        index = target_indexes[0]
        candidate = candidates[index]
        plan = adapter.plan(candidates, max_requests=VERIFICATION_REQUEST_CAP)
        decision = next(
            item for item in plan.decisions
            if to_ascii(item.domain).lower() == TARGET
        )
        assessment = adapter.assess_selected(OFFICIAL_BRAND, candidate, decision)
        finding = adapter.heuristic(
            OFFICIAL_BRAND, candidate, {to_ascii(OFFICIAL_BRAND).lower()}
        ) if decision.action in {"verify", "inspect", "reuse_evidence"} else None
        trace = adapter.trace_candidate(
            candidate,
            brand=OFFICIAL_BRAND,
            rank=index,
            total_generated=len(candidates),
            decision=decision,
            assessment=assessment,
            finding=finding,
            allowlist=[OFFICIAL_BRAND],
            emitted=False,
        )
        attribution = attribute_loss(trace)

    allowed = {to_ascii(OFFICIAL_BRAND).lower()}
    selected = [
        to_ascii(item.domain).lower() for item in plan.decisions
        if item.action in {"reuse_evidence", "verify", "inspect"}
    ]
    return {
        "official_brand": OFFICIAL_BRAND,
        "dataset_brand_id": DATASET_BRAND_ID,
        "target": TARGET,
        "generation": {
            "zero_based_rank": index,
            "one_based_rank": index + 1,
            "total_candidates": len(candidates),
            "technique": candidate.technique,
            "rule": candidate.rule,
            "weight": candidate.weight,
            "valid_domain": True,
            "contributing_techniques": list(adapter.contributing_techniques(candidate)),
        },
        "dedup_and_allowlist": {
            "duplicate_key": candidate.ascii_form.lower(),
            "registrable": candidate.registrable,
            "canonical_technique": candidate.technique,
            "allowlist": sorted(allowed),
            "suppressed": candidate.registrable.lower() in allowed,
        },
        "scheduler": {
            "implementation": "core.intelligence.orchestrator.VerificationScheduler",
            "max_requests": VERIFICATION_REQUEST_CAP,
            "requests_used": plan.counters.requests,
            "budget_exhausted": plan.counters.budget_exhausted,
            "selected_count": len(selected),
            "selected_domains_ascii": selected,
            "target_action": decision.action,
            "target_stage": decision.stage,
            "target_reason": decision.reason,
            "target_selected": TARGET in selected,
        },
        "evidence": {
            "observation": assessment.observation.value,
            "eligible": assessment.eligible,
            "reason": assessment.reason,
            "polarity": assessment.polarity.value,
        },
        "classification": {
            "heuristic_finding_emitted": finding is not None,
            "finding_emitted": False,
        },
        "funnel_attribution": attribution,
        "trace_events": [
            {
                "stage": event.stage,
                "status": event.status,
                "reason_code": event.reason_code,
                "detail": event.detail,
            }
            for event in trace.events
        ],
        "method_note": (
            "Generation Recall@K here is regeneration of a known label, not "
            "independent discovery or maliciousness detection. No live "
            "collection or database access was performed."
        ),
    }


def write_rank49_artifact() -> Path:
    """Explicit opt-in writer; never called by pytest automatically."""
    result = trace_rank49()
    ARTIFACT_PATH.parent.mkdir(parents=True, exist_ok=True)
    ARTIFACT_PATH.write_text(
        json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return ARTIFACT_PATH


# ------------------------------------------------------------------- tests --
def test_official_brand_matches_external_cp92a_snapshot():
    verified = verify_official_brand_from_cp92a_data()
    if verified is None:
        pytest.skip("external cp92a-data snapshot unavailable on this host")
    assert verified["brand_id"] == DATASET_BRAND_ID
    assert verified["official_domain"] == OFFICIAL_BRAND


def test_committed_rank_is_48_zero_based():
    committed = verify_committed_rank()
    assert committed is not None
    assert committed["rank"] == EXPECTED_ZERO_BASED_RANK
    assert committed["technique"] == "tld_substitution"
    assert committed["official_domain"] == OFFICIAL_BRAND


def test_rank49_actual_scheduler_outcome():
    result = trace_rank49()
    generation = result["generation"]
    scheduler = result["scheduler"]
    assert generation["zero_based_rank"] == EXPECTED_ZERO_BASED_RANK
    assert generation["one_based_rank"] == 49
    assert generation["total_candidates"] == EXPECTED_TOTAL_CANDIDATES
    assert generation["technique"] == "tld_substitution"
    assert generation["contributing_techniques"] == ["tld_substitution"]
    assert result["dedup_and_allowlist"]["suppressed"] is False
    assert scheduler["max_requests"] == 8
    assert scheduler["requests_used"] == 8
    assert scheduler["budget_exhausted"] == EXPECTED_TOTAL_CANDIDATES - 8
    assert scheduler["selected_count"] == 8
    assert scheduler["target_selected"] is False
    assert scheduler["target_action"] == "unverified_budget"
    assert scheduler["target_stage"] == 4
    assert result["evidence"]["observation"] == "INCONCLUSIVE"
    assert result["evidence"]["eligible"] is False
    assert result["classification"]["heuristic_finding_emitted"] is False
    assert result["classification"]["finding_emitted"] is False
    assert result["funnel_attribution"]["primary_stage"] == "budget_selection"
    assert result["funnel_attribution"]["primary_reason"] == "BUDGET_EXHAUSTED"
    assert len(result["trace_events"]) == 19
    assert json.loads(json.dumps(result)) == result
