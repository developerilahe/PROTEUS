"""DIE-09C: regression tests for the reconciled temporal comparison benchmark.

All comparisons are pure, local and synthetic. No test activates a provider,
opens a socket, changes a score or edits a DIE-09 artifact.
"""
from __future__ import annotations

import json
import socket
from dataclasses import fields
from pathlib import Path

import pytest

from core.temporal import ChangeEngine, ChangeOutcome, NO_THREAT_VERDICT
from scripts.bench.die09c_temporal import (
    FROZEN_ARTIFACT,
    OUTPUT_ARTIFACT,
    ROOT,
    canonical,
    run_reconciliation,
    sha256,
)

ENGINE = ChangeEngine()


def _observation(values, **overrides):
    observation = {
        "entity_key": "controlled.example",
        "observation_id": "before-1",
        "status": "OBSERVED",
        "sources": ["SYNTHETIC_CONTROLLED"],
        "values": dict(values),
    }
    observation.update(overrides)
    return observation


def _by_field(results):
    return {result.field: result for result in results}


# --- implementation-defect regressions ----------------------------------------

def test_set_only_absence_is_unavailable_not_a_removal_verdict():
    previous = _observation({"A": ["198.51.100.10", "198.51.100.12"]})
    current = _observation({"A": ["198.51.100.10"]}, observation_id="after-1")
    result = _by_field(ENGINE.compare(previous, current, kind="dns"))["A"]
    assert result.outcome is ChangeOutcome.UNAVAILABLE
    assert "not removal evidence" in result.reason
    assert result.outcome is not ChangeOutcome.REMOVED_AUTHORITATIVE


def test_authoritative_absence_still_yields_removal():
    previous = _observation({"A": ["198.51.100.10"]})
    current = _observation({"A": []}, status="NXDOMAIN", observation_id="after-1")
    result = _by_field(ENGINE.compare(previous, current, kind="dns"))["A"]
    assert result.outcome is ChangeOutcome.REMOVED_AUTHORITATIVE


def test_addition_and_mixed_set_change_keep_their_outcomes():
    previous = _observation({"A": ["198.51.100.10"]})
    added = _observation({"A": ["198.51.100.10", "198.51.100.12"]}, observation_id="after-1")
    assert _by_field(ENGINE.compare(previous, added, kind="dns"))["A"].outcome is ChangeOutcome.ADDED
    mixed = _observation({"A": ["198.51.100.12"]}, observation_id="after-2")
    assert _by_field(ENGINE.compare(previous, mixed, kind="dns"))["A"].outcome is ChangeOutcome.CHANGED
    reordered = _observation({"A": ["198.51.100.12", "198.51.100.10"]}, observation_id="after-3")
    assert _by_field(ENGINE.compare(added, reordered, kind="dns"))["A"].outcome is ChangeOutcome.UNCHANGED


def test_status_context_is_not_compared_as_an_rdap_field():
    previous = _observation({"registrar": "Controlled Registrar"})
    current = _observation({"registrar": "Other Controlled Registrar"}, observation_id="after-1")
    results = _by_field(ENGINE.compare(previous, current, kind="rdap"))
    assert "status" not in results
    assert results["registrar"].outcome is ChangeOutcome.CHANGED


def test_one_sided_rdap_redaction_is_unavailable_not_a_registrant_change():
    previous = _observation({"registrant": " Controlled Holder"})
    current = _observation({"registrant": "REDACTED"}, observation_id="after-1")
    result = _by_field(ENGINE.compare(previous, current, kind="rdap"))["registrant"]
    assert result.outcome is ChangeOutcome.UNAVAILABLE
    assert "not evidence of a registrant change" in result.reason


def test_scalar_validity_end_date_is_a_change_not_incomparable():
    previous = _observation({"fingerprint": "100", "validity": "2026-12-01"})
    current = _observation({"fingerprint": "101", "validity": "2027-03-01"}, observation_id="after-1")
    results = _by_field(ENGINE.compare(previous, current, kind="tls"))
    assert results["validity"].outcome is ChangeOutcome.CHANGED
    assert results["fingerprint"].outcome is ChangeOutcome.CHANGED


# --- preserved DIE-09 semantics -------------------------------------------------

def test_timeout_outage_and_policy_denial_are_not_removal():
    previous = _observation({"A": ["198.51.100.10"]})
    for status in ("TIMEOUT", "OUTAGE", "POLICY_DENIED", "UNAVAILABLE"):
        current = _observation({}, status=status, observation_id="after-1")
        result = _by_field(ENGINE.compare(previous, current, kind="dns"))["A"]
        assert result.outcome is ChangeOutcome.UNAVAILABLE
        assert result.outcome is not ChangeOutcome.REMOVED_AUTHORITATIVE


def test_tls_ct_and_live_are_incomparable():
    previous = _observation({"fingerprint": "aabbcc"}, sources=["CT:transparency-log"])
    current = _observation({"fingerprint": "aabbcc"}, observation_id="after-1",
                           sources=["TLS:live"])
    result = _by_field(ENGINE.compare(previous, current, kind="tls"))["fingerprint"]
    assert result.outcome is ChangeOutcome.INCOMPARABLE
    assert "not interchangeable" in result.reason


def test_reference_version_mismatch_is_incomparable():
    meta = {"reference": {"reference_id": "ref/controlled.example", "version": "controlled-1"},
            "artifact": {"sha256": "a" * 64, "expires_at": "2099-01-01T00:00:00Z"},
            "method": "visual:controlled", "version": "die08-visual-1"}
    previous = _observation({"screenshot": "sha256:aaaa"}, **meta)
    changed = dict(meta)
    changed["reference"] = {"reference_id": "ref/controlled.example", "version": "controlled-2"}
    current = _observation({"screenshot": "sha256:aaaa"}, observation_id="after-1", **changed)
    result = _by_field(ENGINE.compare(previous, current, kind="visual"))["screenshot"]
    assert result.outcome is ChangeOutcome.INCOMPARABLE
    assert "reference" in result.reason.lower() and "version" in result.reason.lower()


def test_missing_or_expired_artifact_is_not_removal_or_safety():
    meta = {"reference": {"reference_id": "ref/controlled.example", "version": "controlled-1"},
            "artifact": {"sha256": "a" * 64, "expires_at": "2099-01-01T00:00:00Z"}}
    previous = _observation({"screenshot": "sha256:aaaa"}, **meta)
    missing_meta = dict(meta)
    missing_meta["artifact"] = None
    missing = _observation({"screenshot": "sha256:aaaa"}, observation_id="after-1", **missing_meta)
    assert _by_field(ENGINE.compare(previous, missing, kind="visual"))["screenshot"].outcome is ChangeOutcome.UNAVAILABLE
    expired_meta = dict(meta)
    expired_meta["artifact"] = {"sha256": "a" * 64, "expires_at": "2020-01-01T00:00:00Z"}
    expired = _observation({"screenshot": "sha256:aaaa"}, observation_id="after-1", **expired_meta)
    assert _by_field(ENGINE.compare(previous, expired, kind="visual"))["screenshot"].outcome is ChangeOutcome.STALE


def test_comparison_carries_no_verdict_or_score_field():
    previous = _observation({"A": ["198.51.100.10"]})
    current = _observation({"A": ["198.51.100.12"]}, observation_id="after-1")
    result = ENGINE.compare(previous, current, kind="dns")[0]
    assert not {"score", "risk", "points", "verdict"} & {item.name for item in fields(result)}
    assert NO_THREAT_VERDICT == "NO_THREAT_VERDICT"
    assert canonical(previous) and canonical(current)


# --- frozen benchmark reconciliation -------------------------------------------

def test_frozen_artifact_is_preserved():
    raw = json.loads(FROZEN_ARTIFACT.read_text(encoding="utf-8"))
    assert sha256(FROZEN_ARTIFACT.read_bytes().replace(b"\r\n", b"\n")) == json.loads(
        OUTPUT_ARTIFACT.read_text(encoding="utf-8"))["frozen_artifact_sha256"]
    assert raw["case_count"] == 19
    assert raw["agreement_counts"]["agree"] == 10
    assert raw["agreement_counts"]["disagree"] == 1
    assert raw["agreement_counts"]["not_comparable"] == 8


def test_reconciled_totals_and_unexplained_disagreements():
    artifact = run_reconciliation()
    counts = artifact["after"]["counts"]
    assert counts["total"] == 19
    assert counts["agree"] + counts["disagree"] + counts["not_comparable"] + counts["unsupported"] == 19
    assert counts["agree"] == 14
    assert counts["disagree"] == 0
    assert counts["not_comparable"] == 0
    assert counts["unsupported"] == 5
    assert artifact["after"]["unexplained_disagreements"] == []
    assert [row["case_id"] for row in artifact["after"]["cases"] if row["actual_outcome"] == "UNSUPPORTED"] == [
        "reference_version_change", "provider_outage", "permission_change",
        "missing_artifact", "expired_artifact",
    ]


def test_committed_artifact_is_immutable_and_matches_fresh_execution():
    committed = json.loads(OUTPUT_ARTIFACT.read_text(encoding="utf-8"))
    fresh = run_reconciliation()
    for key in ("execution_sha256", "implementation_sha256", "config_hash",
                "harness_sha256", "frozen_artifact_sha256"):
        assert committed[key] == fresh[key], key
    payload = {"schema": fresh["schema_version"], "counts": fresh["after"]["counts"],
               "cases": fresh["after"]["cases"]}
    assert committed["execution_sha256"] == sha256(canonical(payload))
    for row in fresh["after"]["cases"]:
        if row["scope"] == "OUT_OF_SCOPE":
            assert row["observed_outcomes"] == []
            assert row["actual_removal"] is None


def test_reconciliation_opens_no_socket(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("network access attempted during temporal reconciliation")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    assert run_reconciliation()["after"]["counts"]["total"] == 19


@pytest.mark.parametrize("case_id", [
    "ip_removed", "rdap_redaction", "registrar_change", "cert_renewal",
])
def test_corrected_cases_have_semantic_justification(case_id):
    rows = {row["case_id"]: row for row in run_reconciliation()["after"]["cases"]}
    row = rows[case_id]
    assert row["classification"] == "implementation defect (corrected)"
    assert row["required_correction"] != "none"
    assert row["failure_or_disagreement_reason"]
    assert row["actual_outcome"] == "AGREE"


def test_paths_are_inside_the_owned_workspace():
    assert ROOT == Path(__file__).resolve().parents[1]
    assert OUTPUT_ARTIFACT.parent == FROZEN_ARTIFACT.parent
