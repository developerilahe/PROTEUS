"""DIE-05D real-data experiment tests.

No acquisition, provider call, DNS query, Neon, credential or production
integration. Raw domains are read only from the approved temp directory and
never appear in an artifact. Label-dependent metrics stay UNKNOWN.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Iterator

import pytest

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

_SPEC = importlib.util.spec_from_file_location(
    "die05d_experiment", _ROOT / "scripts" / "eval" / "die05d_experiment.py"
)
assert _SPEC is not None and _SPEC.loader is not None
exp = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = exp
_SPEC.loader.exec_module(exp)

from experiments.discovery import whoisds as w  # noqa: E402

ARTIFACTS = _ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
NAMES = exp.ARTIFACT_NAMES

# The real WhoisDS snapshot is internal-use only and lives outside Git. CI is
# deliberately offline and credential-free, so these tests skip cleanly when
# that frozen input is not present on the machine.
_RAW_AVAILABLE = (
    exp.ZIP_PATH.is_file()
    and exp.TEXT_PATH.is_file()
    and exp.APPROVED_TEMP.is_dir()
)
pytestmark = pytest.mark.skipif(
    not _RAW_AVAILABLE,
    reason="requires the internal WhoisDS snapshot outside Git (offline CI has none)",
)


@pytest.fixture(scope="module")
def config() -> dict[str, Any]:
    return exp.freeze_config()


@pytest.fixture(scope="module")
def artifacts() -> dict[str, Any]:
    return exp.run_evaluation(exp.freeze_config()["sha256"])


@pytest.fixture(scope="module")
def deterministic() -> tuple[dict[str, Any], ...]:
    return exp._build_deterministic_artifacts()


def _walk(value: Any) -> Iterator[dict[str, Any]]:
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from _walk(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk(item)


# --- frozen config, hashes and determinism -------------------------------------


def test_frozen_config_is_deterministic(config: dict[str, Any]) -> None:
    again = exp.freeze_config()
    assert again == config
    assert exp.config_sha256(config) == config["sha256"]
    assert config["freeze_precedes_evaluation"] is True
    assert config["data"]["data_classification"] == "WHOISDS_FREE_NRD_REAL"
    assert config["data"]["permission_scope"] == "INTERNAL_RESEARCH_ONLY"
    assert config["data"]["raw_domains_in_artifacts"] is False
    assert config["restrictions"]["live_verification_of_selections"] is False
    assert config["budgets"] == {
        "generation": 2000, "retention": 250, "investigation_selection": 8
    }


def test_evaluation_refuses_changed_frozen_hash() -> None:
    with pytest.raises(ValueError, match="frozen config mismatch"):
        exp.run_evaluation("0" * 64)


def test_frozen_source_hashes_are_verified(config: dict[str, Any]) -> None:
    manifest, brands = exp.load_frozen_inputs()
    assert manifest["sha256"] == config["data"]["acquisition_manifest_sha256"]
    assert brands["sha256"] == config["data"]["brand_profiles_sha256"]
    assert config["data"]["raw_zip_sha256"].startswith("f81c61c6")
    assert config["data"]["extracted_text_sha256"].startswith("7ba337a7")


def test_deterministic_recomputation_and_committed_files(deterministic, config) -> None:
    again = exp._build_deterministic_artifacts()
    assert again == deterministic
    for name, rebuilt in zip(NAMES[:-1], deterministic):
        on_disk = json.loads((ARTIFACTS / f"{name}.json").read_text(encoding="utf-8"))
        assert on_disk == rebuilt, name
        assert rebuilt["frozen_config_sha256"] == config["sha256"]


# --- adapter safety, provenance, identity --------------------------------------


def test_adapter_rejects_malformed_and_oversized_lines() -> None:
    bad = [
        "", "a b.example.com", "user@example.com", "https://example.com",
        "*.example.com", "x" * 600 + ".com", "bad..example.com", "-bad.com",
    ]
    for line in bad:
        assert w.line_to_observation(line, 0) is None, line
    good = w.line_to_observation("example.com", 7)
    assert good is not None
    assert good.source_record_id == f"{w.DEFAULT_SNAPSHOT_ID}:L0000007"
    assert good.canonical_hostname == "example.com"
    assert good.registrable_domain == "example.com"
    assert good.observed_at == w.OBSERVED_AT
    assert good.collected_at == w.COLLECTED_AT
    assert good.observation_type.value == "NRD_LISTING"
    assert good.origin.value == "INDEPENDENT_OBSERVATION"
    assert good.provenance.value == "PROVIDER_REPORTED"
    assert good.license_ref == w.DEFAULT_LICENSE_REF
    assert good.transformation_version == w.TRANSFORMATION_VERSION
    assert good.source_metadata["observation_date_source"] == "LIST_CREATION_DATE"
    assert good.source_metadata["registration_timestamp_used"] is False
    assert not w.eligibility_reasons(good)


def test_adapter_license_and_limit_fail_closed() -> None:
    with pytest.raises(w.LicenseError):
        w.check_license(w.REAL_MODE, w.DEFAULT_LICENSE_REF, "WRONG")
    with pytest.raises(w.LicenseError):
        w.check_license(w.REAL_MODE, "UNRESOLVED", w.LICENSE_AUTHORIZATION)
    with pytest.raises(ValueError):
        w.WhoisDSLimits(max_batch_lines=0)
    with pytest.raises(ValueError):
        w.WhoisDSLimits(max_batch_lines=20, max_total_lines=10)


def test_identity_accounting_is_separate(artifacts: dict[str, Any]) -> None:
    manifest = artifacts["die05d_real_observation_manifest"]
    counts = manifest["counts"]
    assert counts["lines_read"] == 70000
    assert counts["observations_emitted"] == counts["lines_read"] - (
        counts["lines_rejected"] + counts["duplicates_dropped"] + counts["ineligible_dropped"]
    )
    assert manifest["duplicate_rate"]["numerator"] == counts["duplicates_dropped"]
    assert manifest["duplicate_rate"]["denominator"] == counts["lines_read"]
    for bid, volume in manifest["per_brand_candidate_volume"].items():
        layers = volume["identity_layers"]
        assert layers["canonical_hostnames"] <= volume["union_entities"]
        assert layers["icann_registrable_domains"] <= layers["canonical_hostnames"]
        assert layers["hosted_tenants"] >= 0
        assert layers["urls"] >= 0
        assert volume["union_entities"] == (
            volume["generated_entities"] + volume["observed_entities"]
            - volume["overlap_entities"]
        )


# --- equal budgets, ranking depths and source contribution ---------------------


def test_equal_budgets_and_depths_do_not_raise_budgets(artifacts, deterministic) -> None:
    per_brand = artifacts["die05d_per_brand_results"]["brands"]
    assert per_brand == deterministic[1]["brands"]
    for bid, report in per_brand.items():
        assert report["budgets"] == exp.BUDGETS
        for name, arm in report["source_arms"].items():
            assert arm["retained"]["value"] <= exp.BUDGETS["retention"]
            assert arm["selected"]["value"] <= exp.BUDGETS["investigation_selection"]
            assert arm["unfilled_slots"]["value"] == (
                exp.BUDGETS["investigation_selection"] - arm["selected"]["value"]
            )
            for k in exp.K_VALUES:
                diag = arm["at_k"][str(k)]
                assert diag["retained"] <= k
                assert diag["unfilled_slots"] == max(0, k - diag["retained"])
        assert report["overlap"]["value"] + report["observed_not_generated"]["value"] >= 0
    p0 = artifacts["die05d_p0_production_reference"]["brands"]
    for bid, row in p0.items():
        assert row["generated"] <= exp.BUDGETS["generation"]
        assert row["selected"] == exp.BUDGETS["investigation_selection"]


def test_source_arms_report_independent_accounting(artifacts: dict[str, Any]) -> None:
    for bid, report in artifacts["die05d_per_brand_results"]["brands"].items():
        arms = report["source_arms"]
        assert arms["D0_GENERATION_ONLY"]["source_population"] > 0
        assert arms["D1_OBSERVATION_ONLY"]["source_population"] >= 0
        assert arms["D2_UNION"]["source_population"] == (
            arms["D0_GENERATION_ONLY"]["source_population"]
            + arms["D1_OBSERVATION_ONLY"]["source_population"]
            - report["overlap"]["value"]
        )
        assert arms["D2_UNION"]["matcher_selected"]["value"] == (
            arms["D0_GENERATION_ONLY"]["matcher_selected"]["value"]
            + arms["D1_OBSERVATION_ONLY"]["matcher_selected"]["value"]
        )
        assert set(arms) == set(exp.SOURCE_ARMS)


def test_schedulers_share_frozen_union_and_label_free_selection(artifacts) -> None:
    schedulers = artifacts["die05d_scheduler_results"]
    assert schedulers["held_out_labels_used_in_selection"] is False
    assert schedulers["label_based_tuning"] is False
    for bid, report in schedulers["brands"].items():
        digests = {arm["union_digest"] for arm in report["arms"].values()}
        assert len(digests) == 1
        assert set(report["arms"]) == set(exp.SCHEDULER_ARMS)
        for arm in report["arms"].values():
            assert arm["selected"] <= exp.BUDGETS["investigation_selection"]
            assert arm["matched"] <= arm["union_entities"]


# --- replay/resume and honest unknown metrics ----------------------------------


def test_replay_resume_is_exact(artifacts: dict[str, Any]) -> None:
    resume = artifacts["die05d_performance"]["measured_local"]["resume_correctness"]
    assert resume["pass"] is True
    assert resume["full_status"] == "COMPLETE"
    assert resume["resumed_status"] == "COMPLETE"
    assert resume["tail_equal"] is True
    assert resume["bad_checkpoint_status"] == "FAILED"
    assert resume["data_kind"] == "SYNTHETIC_CONTROLLED"


def test_label_dependent_metrics_are_unknown_not_zero(artifacts: dict[str, Any]) -> None:
    unknown = [
        row for row in _walk(artifacts)
        if row.get("status") == "UNKNOWN" and "name" in row
    ]
    assert unknown
    for row in unknown:
        assert row["value"] is None
        assert row["numerator"] is None
        assert row["denominator"] is None
        assert row["undefined_reason"] == "independent_labels_blocked"
        assert row["value"] != 0
    for name in NAMES:
        assert artifacts[name]["classification"] == "NO_THREAT_VERDICT"


# --- safety: no raw domains, no threat verdict, no network ---------------------


def test_no_raw_domain_or_personal_data_in_artifacts(artifacts: dict[str, Any]) -> None:
    raw = exp.TEXT_PATH.read_text(encoding="utf-8").splitlines()
    sample = [line.strip() for line in raw[::97] if len(line.strip()) > 12][:200]
    blobs = [json.dumps(artifacts[name], sort_keys=True).lower() for name in NAMES]
    for domain in sample:
        for blob in blobs:
            assert domain.lower() not in blob, domain
    for name in NAMES:
        text = (ARTIFACTS / f"{name}.json").read_text(encoding="utf-8").lower()
        assert "@" not in text
        assert "registrant" not in text


def test_no_threat_verdict_and_no_live_verification(artifacts: dict[str, Any]) -> None:
    for name in NAMES:
        artifact = artifacts[name]
        assert artifact["classification"] == "NO_THREAT_VERDICT"
        assert artifact["data_classification"] == "WHOISDS_FREE_NRD_REAL"
        assert artifact["permission_scope"] == "INTERNAL_RESEARCH_ONLY"
        if "live_verification_of_selections" in artifact:
            assert artifact["live_verification_of_selections"] is False
    for row in _walk(artifacts):
        assert row.get("is_malicious") is not True
        if "threat_verdict" in row:
            assert row["threat_verdict"] == "NO_THREAT_VERDICT"
    assert artifacts["die05d_real_observation_manifest"]["provider_calls"] is False
    assert artifacts["die05d_real_observation_manifest"]["neon"] is False
    assert artifacts["die05d_real_observation_manifest"]["production_integration"] is False
    assert artifacts["die05d_performance"]["no_live_verification_of_selections"] is True


def test_performance_is_measured_not_extrapolated(artifacts: dict[str, Any]) -> None:
    perf = artifacts["die05d_performance"]
    measured = perf["measured_local"]
    assert perf["extrapolation"] == "NOT_PERFORMED"
    assert perf["runs_complete"] is True
    assert perf["incomplete_runs"] == []
    for stage in ("parse_stream", "canonicalize", "match", "rank"):
        assert measured[stage]["records"] > 0
        assert measured[stage]["seconds_local"] > 0
        assert measured[stage]["records_per_second_local"] > 0
    assert measured["wall_seconds_local"] > 0
    # A cached recomputation may build no new objects; the committed run measured peak.
    assert measured["peak_memory_bytes_local"] >= 0
    committed = json.loads(
        (ARTIFACTS / "die05d_performance.json").read_text(encoding="utf-8")
    )
    assert committed["measured_local"]["peak_memory_bytes_local"] > 0
    assert measured["input_bytes"] > 0
    assert measured["observation_output_bytes"] > measured["input_bytes"]
    assert measured["storage_amplification"] > 0
    assert measured["duplicate_rate"]["denominator"] == 70000
