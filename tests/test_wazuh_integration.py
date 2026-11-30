"""Offline SIEM contracts, real finding mappings, writer and worker hooks."""
import asyncio
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
from uuid import UUID, uuid4
import xml.etree.ElementTree as ET

import pytest
from pydantic import ValidationError

from core.models import DnsFacts
from core.permutations import generate
from core.schemas import FindingSchema, ScanResults, Status, VerificationSchema
from core.verification import assess_verification
from integrations.wazuh.config import WazuhConfig
from integrations.wazuh.events import SecurityEvent, failure_event, scan_events
from integrations.wazuh.exporter import JsonlExporter
from integrations.wazuh import service

TENANT = UUID("11111111-1111-1111-1111-111111111111")
OTHER = UUID("22222222-2222-2222-2222-222222222222")
NOW = datetime(2026, 11, 30, tzinfo=timezone.utc)


def results(*, inspection=None):
    # Use the existing generator and verification engine, not invented event
    # inputs. DNS answers are controlled test evidence, never a live demo.
    candidate = generate("example.com", max_candidates=1)[0]
    facts = DnsFacts(a_records=("192.0.2.1",), source="LIVE PUBLIC",
                     dns_status="resolved", observed_at=NOW.isoformat())
    if inspection is not None:
        inspection = {"domain": candidate.domain, "url": f"https://{candidate.domain}",
                      "final_url": f"https://{candidate.domain}", "timestamp": NOW,
                      "inspection_duration_ms": 10, **inspection}
    verification = assess_verification("example.com", candidate, facts, inspection=inspection)
    finding = FindingSchema(
        brand="example.com", candidate={**candidate.__dict__, "provenance": {}},
        facts=facts.__dict__, tier="HIGH", score=70, similarity_pct=95,
        mutation_type="test", status="LIVE INFRA", inspection=inspection,
        verification=VerificationSchema.from_assessment(verification),
    )
    return ScanResults(scan_id=uuid4(), brand="example.com", scan_pass=1,
                       online_enrich=True, inspect_websites=inspection is not None,
                       generated=1, tiers={}, impact={}, findings=[finding],
                       geo=[], clusters=[], completed_at=NOW)


def writer(tmp_path):
    return JsonlExporter(WazuhConfig(True, tmp_path))


def read_events(tmp_path, tenant=TENANT):
    return [json.loads(line) for line in (tmp_path / str(tenant) / "events.jsonl").read_text().splitlines()]


def test_real_finding_maps_to_information_not_phishing():
    scan = results()
    event, = scan_events(scan, TENANT)
    assert event.event_type == "lookalike_domain_observed"
    assert event.alert_level == 3  # legacy high heuristic score cannot escalate
    assert event.candidate == scan.findings[0].candidate.domain
    assert event.risk_score == 70
    assert event.confidence is None
    assert event.timestamp == NOW
    assert SecurityEvent.model_validate_json(event.model_dump_json()) == event
    assert "unconfirmed" in event.description
    assert event.evidence_refs[0].endswith("/verification")


@pytest.mark.parametrize("changes", [
    {"observation": "GENERATED_ONLY"}, {"observation": "HISTORICAL_OBSERVATION"},
    {"observation": "LEGACY_UNKNOWN"}, {"polarity": "NEGATIVE"},
    {"polarity": "INCONCLUSIVE"}, {"eligible": False},
    {"contradictory": True}, {"provenance": "fixture"},
    {"disposition": "DISCOVERY_CANDIDATE"},
])
def test_unknown_generated_negative_and_fixture_evidence_does_not_alert(changes):
    scan = results()
    scan.findings[0].verification = VerificationSchema.model_validate({
        **scan.findings[0].verification.model_dump(mode="json"), **changes,
    })
    assert scan_events(scan, TENANT) == []


def test_missing_verification_and_offline_scan_do_not_alert():
    scan = results()
    scan.online_enrich = False
    assert not scan_events(scan, TENANT)
    scan.online_enrich = True
    scan.findings[0].verification = VerificationSchema()
    assert not scan_events(scan, TENANT)


def test_fixture_status_and_protected_domain_are_excluded():
    scan = results()
    scan.findings[0].status = Status.FIXTURE
    assert not scan_events(scan, TENANT)
    scan.findings[0].status = Status.LIVE_INFRA
    scan.findings[0].candidate.domain = scan.brand
    assert not scan_events(scan, TENANT)


@pytest.mark.parametrize("inspection,kind,level", [
    ({"brand_mentions": ["example"]}, "potential_impersonation", 8),
    ({"forms": [{"form_index": 0, "fields": [{"type": "password"}]}]}, "credential_form_detected", 10),
    ({"forms": [{"form_index": 0, "form_type": "otp"}], "brand_mentions": ["example"]}, "credential_form_detected", 10),
    ({"forms": [{"form_index": 0, "fields": [{"name": "search"}]}]}, "lookalike_domain_observed", 3),
])
def test_website_events_and_strongest_only(inspection, kind, level):
    event, = scan_events(results(inspection=inspection), TENANT)
    assert (event.event_type, event.alert_level) == (kind, level)


def test_redirect_to_legitimate_site_cannot_emit_credential_or_impersonation():
    scan = results(inspection={"final_url": "https://example.com/login?token=SECRET",
                              "brand_mentions": ["example"],
                              "forms": [{"form_index": 0, "form_type": "login"}]})
    event, = scan_events(scan, TENANT)
    assert event.event_type == "lookalike_domain_observed"


def test_suspicious_severity_uses_existing_assessment():
    scan = results()
    assessment = scan.findings[0].threat_assessment
    assessment.assessment_version = "cp91d-1"
    assessment.threat_risk_tier = "WATCH"
    assessment.threat_risk_score = 25
    assessment.evidence_confidence_score = 60
    event, = scan_events(scan, TENANT)
    assert (event.alert_level, event.risk_score, event.confidence) == (5, 25, 60)


def with_change(scan, outcome="CHANGED", entity=None):
    scan.findings[0].historical_intelligence.status = "available"
    scan.findings[0].historical_intelligence.change_summary = [{
        "available": True, "changes": [{
            "entity_key": entity or scan.findings[0].candidate.domain,
            "field": "A", "outcome": outcome,
            "previous_observation_id": "old", "current_observation_id": "new",
        }],
    }]
    return scan


def test_actual_change_engine_output_maps_to_change_event():
    from core.temporal import ChangeEngine
    from persistence.service import _comparison_result_dict
    scan = with_change(results())
    entity = scan.findings[0].candidate.domain
    before = dict(entity_key=entity, observation_id="old", observed_at=NOW.isoformat(),
                  sources=["DNS:system"], status="OBSERVED", values={"A": ["192.0.2.1"]})
    after = {**before, "observation_id": "new", "values": {"A": ["192.0.2.2"]}}
    change, = ChangeEngine().compare(before, after, kind="dns")
    scan.findings[0].historical_intelligence.change_summary[0]["changes"] = [_comparison_result_dict(change)]
    events = scan_events(scan, TENANT)
    assert [event.event_type for event in events] == ["lookalike_domain_observed", "domain_infrastructure_changed"]
    assert events[1].evidence_status == "verified_change"


@pytest.mark.parametrize("outcome", ["UNCHANGED", "UNAVAILABLE", "STALE", "CONFLICTED", "INCOMPARABLE"])
def test_non_changes_do_not_emit_change_event(outcome):
    assert len(scan_events(with_change(results(), outcome), TENANT)) == 1


def test_scan_wide_change_is_not_attributed_to_other_candidates():
    assert len(scan_events(with_change(results(), entity="unrelated.example"), TENANT)) == 1
    scan = with_change(results())
    scan.findings[0].historical_intelligence.change_summary[0]["changes"][0]["current_observation_id"] = "old"
    assert len(scan_events(scan, TENANT)) == 1


def test_secrets_and_untrusted_provenance_are_not_exported():
    scan = results(inspection={"visible_text": "SECRET", "metadata": {"token": "SECRET"},
                              "forms": [{"form_index": 0, "action": "https://x.test/?password=SECRET",
                                         "fields": [{"type": "password", "name": "SECRET"}]}]})
    scan.findings[0].osint = {"organization_id": str(OTHER), "password": "SECRET"}
    event, = scan_events(scan, TENANT)
    assert "SECRET" not in event.model_dump_json()
    assert event.organization_id == TENANT


@pytest.mark.parametrize("change", [
    {"alert_level": 15}, {"timestamp": "2026-01-01T00:00:00"},
    {"source": "other"}, {"password": "SECRET"}, {"risk_score": 101},
    {"evidence_status": "current_observation"}, {"description": "confirmed phishing"},
    {"candidate": "https://user:SECRET@example.com"},
])
def test_schema_rejects_invalid_events(change):
    event = failure_event(uuid4(), TENANT, NOW).model_dump(mode="json")
    with pytest.raises((ValidationError, ValueError)):
        SecurityEvent.model_validate({**event, **change})


def test_persistent_dedup_and_append(tmp_path):
    scan = results()
    events = scan_events(scan, TENANT)
    assert writer(tmp_path).write(events + events) == 1
    assert writer(tmp_path).write(scan_events(scan, TENANT)) == 0
    assert writer(tmp_path).write([failure_event(uuid4(), TENANT)]) == 1
    assert len(read_events(tmp_path)) == 2


def test_parallel_writers_keep_lines_intact(tmp_path):
    events = [failure_event(uuid4(), TENANT) for _ in range(12)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        counts = list(pool.map(lambda _: writer(tmp_path).write(events), range(4)))
    assert sum(counts) == 12
    assert len(read_events(tmp_path)) == 12


def _write_in_process(directory, payload):
    return writer(Path(directory)).write([SecurityEvent.model_validate_json(item) for item in payload])


def test_cross_process_writers_deduplicate(tmp_path):
    events = [failure_event(uuid4(), TENANT).model_dump_json() for _ in range(6)]
    with ProcessPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(_write_in_process, str(tmp_path), events) for _ in range(4)]
        assert sum(future.result(timeout=30) for future in futures) == 6
    assert len(read_events(tmp_path)) == 6


def test_organization_isolation_and_identity(tmp_path):
    scan = results()
    a = scan_events(scan, TENANT)
    b = scan_events(scan, OTHER)
    assert a[0].event_id != b[0].event_id
    assert writer(tmp_path).write(a + b) == 2
    assert {item["organization_id"] for item in read_events(tmp_path)} == {str(TENANT)}
    assert {item["organization_id"] for item in read_events(tmp_path, OTHER)} == {str(OTHER)}


def test_partial_tail_recovery_and_rotation(tmp_path):
    event = failure_event(uuid4(), TENANT)
    assert writer(tmp_path).write([event]) == 1
    path = tmp_path / str(TENANT) / "events.jsonl"
    path.rename(path.with_name("events.1.jsonl"))
    path.write_bytes(b'{"event_id":"incomplete')
    assert writer(tmp_path).write([event, failure_event(uuid4(), TENANT)]) == 1
    assert len(read_events(tmp_path)) == 1


def test_write_error_is_fail_open(tmp_path, caplog):
    tmp_path.joinpath(str(TENANT)).write_text("blocked")
    assert writer(tmp_path).write([failure_event(uuid4(), TENANT)]) == 0
    assert "export unavailable" in caplog.text


def test_failed_flush_can_be_retried(tmp_path, monkeypatch):
    import integrations.wazuh.exporter as exporter
    event = failure_event(uuid4(), TENANT)
    with monkeypatch.context() as patch:
        patch.setattr(exporter.os, "fsync", lambda _: (_ for _ in ()).throw(OSError("SECRET")))
        assert writer(tmp_path).write([event]) == 0
    assert writer(tmp_path).write([event]) == 1
    assert len(read_events(tmp_path)) == 1


def test_mixed_tenant_journal_is_rejected(tmp_path):
    writer(tmp_path).write([failure_event(uuid4(), TENANT)])
    path = tmp_path / str(TENANT) / "events.jsonl"
    path.write_text(failure_event(uuid4(), OTHER).model_dump_json() + "\n")
    assert writer(tmp_path).write([failure_event(uuid4(), TENANT)]) == 0


def test_disabled_export_does_not_touch_disk(tmp_path):
    assert JsonlExporter(WazuhConfig(False, tmp_path / "absent")).write([failure_event(uuid4(), TENANT)]) == 0
    assert not (tmp_path / "absent").exists()


def test_backend_hooks_export_and_survive_bad_input(tmp_path, monkeypatch):
    monkeypatch.setenv("PROTEUS_SIEM_ENABLED", "true")
    monkeypatch.setenv("PROTEUS_SIEM_LOG_DIRECTORY", str(tmp_path))
    scan = results()
    assert asyncio.run(service.export_scan(scan, TENANT)) == 1
    assert asyncio.run(service.export_scan(scan, TENANT)) == 0
    assert asyncio.run(service.export_failure(uuid4(), TENANT)) == 1
    assert service._export(object(), uuid4(), TENANT) == 0


def test_worker_error_emits_safe_failure(tmp_path, monkeypatch):
    import app
    async def fail(*args):
        raise RuntimeError("password=SECRET")
    monkeypatch.setattr(app, "_run_scan_job", fail)
    monkeypatch.setattr(app.app.state, "db", None, raising=False)
    monkeypatch.setenv("PROTEUS_SIEM_ENABLED", "true")
    monkeypatch.setenv("PROTEUS_SIEM_LOG_DIRECTORY", str(tmp_path))
    asyncio.run(app.run_scan_job(uuid4(), TENANT, "test-worker"))
    event, = read_events(tmp_path)
    assert event["event_type"] == "scan_failed"
    assert "SECRET" not in json.dumps(event)


@pytest.mark.parametrize("persistence_fails", [False, True])
def test_real_scan_worker_exports_only_after_commit(tmp_path, monkeypatch, persistence_fails):
    from contextlib import asynccontextmanager
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    import app
    from core.enrichment.models import DomainEnrichment
    from core.schemas import ScanRequest
    from domain_ownership.integration import OwnershipContext
    from persistence.service import DurableOutcome

    candidate = generate("example.com", max_candidates=1)[0]
    facts = DnsFacts(a_records=("192.0.2.1",), source="LIVE PUBLIC", dns_status="resolved",
                     observed_at=NOW.isoformat())
    resolver = SimpleNamespace(resolve=lambda *args: (facts, DomainEnrichment(candidate.domain, candidate.registrable)))

    class Manager:
        @asynccontextmanager
        async def session(self):
            yield SimpleNamespace(commit=AsyncMock())

    monkeypatch.setattr(app.app.state, "db", Manager(), raising=False)
    monkeypatch.setattr(app, "generate", lambda *args, **kwargs: [candidate])
    monkeypatch.setattr(app, "_build_progressive_resolver", lambda **kwargs: resolver)
    monkeypatch.setattr(app, "set_organization_context", AsyncMock())
    monkeypatch.setattr(app, "load_ownership_context", AsyncMock(return_value=OwnershipContext(TENANT)))
    monkeypatch.setattr(app.persistence_service, "claim_scan", AsyncMock(return_value=SimpleNamespace(
        request=ScanRequest(brand="example.com", online_enrich=True))))
    monkeypatch.setattr(app.persistence_service, "update_progress_in_session", AsyncMock(return_value=True))
    monkeypatch.setattr(app.persistence_service, "prepare_durable_evidence", AsyncMock(
        return_value=DurableOutcome(False, "controlled_test")))
    committed = []

    async def persist(*args, **kwargs):
        assert not list(tmp_path.glob("*/events.jsonl"))
        if persistence_fails:
            raise app.persistence_service.PersistenceError("controlled failure")
        committed.append(kwargs["results"])

    monkeypatch.setattr(app.persistence_service, "persist_results", persist)
    monkeypatch.setenv("PROTEUS_SIEM_ENABLED", "true")
    monkeypatch.setenv("PROTEUS_SIEM_LOG_DIRECTORY", str(tmp_path))
    if persistence_fails:
        with pytest.raises(app.persistence_service.PersistenceError):
            asyncio.run(app._run_scan_job(uuid4(), TENANT, "controlled-worker"))
        assert not list(tmp_path.glob("*/events.jsonl"))
    else:
        asyncio.run(app._run_scan_job(uuid4(), TENANT, "controlled-worker"))
        assert len(committed) == 1
        event, = read_events(tmp_path)
        assert event["scan_id"] == str(committed[0].scan_id)
        assert event["candidate"] == candidate.domain


def test_rules_match_generated_events_and_no_evidence_is_silent():
    root = ET.parse(Path(__file__).parents[1] / "integrations/wazuh/rules/proteus_rules.xml").getroot()
    cases = [scan_events(results(), TENANT)[0],
             scan_events(results(inspection={"brand_mentions": ["example"]}), TENANT)[0],
             scan_events(results(inspection={"forms": [{"form_index": 0, "form_type": "login"}]}), TENANT)[0],
             scan_events(with_change(results()), TENANT)[1], failure_event(uuid4(), TENANT)]
    scan = results()
    scan.findings[0].threat_assessment.assessment_version = "cp91d-1"
    scan.findings[0].threat_assessment.threat_risk_tier = "WATCH"
    cases.append(scan_events(scan, TENANT)[0])
    import re
    for event in cases:
        payload = event.model_dump(mode="json")
        matches = [rule for rule in root.findall("rule") if rule.find("if_sid") is not None
                   and all(re.search(field.text, str(payload.get(field.attrib["name"], "")))
                           for field in rule.findall("field"))]
        assert len(matches) == 1
        assert int(matches[0].attrib["level"]) == event.alert_level


def test_cli_sample_and_schema(monkeypatch, capsys):
    from integrations.wazuh.__main__ import main
    monkeypatch.setattr("sys.argv", ["wazuh", "sample"])
    assert main() == 0
    event = SecurityEvent.model_validate_json(capsys.readouterr().out)
    assert event.event_type == "scan_failed"
    monkeypatch.setattr("sys.argv", ["wazuh", "schema"])
    assert main() == 0
    schema = json.loads(capsys.readouterr().out)
    assert "event_type" in schema["required"]


def test_cli_replay_is_idempotent_and_reports_storage_failure(tmp_path, monkeypatch, capsys):
    from integrations.wazuh.__main__ import main
    scan = results()
    path = tmp_path / "scan.json"
    path.write_text(scan.model_dump_json())
    logs = tmp_path / "logs"
    monkeypatch.setattr("sys.argv", ["wazuh", "replay", str(path), "--organization-id", str(TENANT),
                                    "--log-directory", str(logs)])
    assert main() == 0
    assert "Appended 1" in capsys.readouterr().out
    assert main() == 0
    assert "Appended 0" in capsys.readouterr().out
    assert len(read_events(logs)) == 1
    # A file cannot be used as the requested directory.
    logs.joinpath(str(TENANT), "events.jsonl").write_text("corrupt\n")
    with pytest.raises(SystemExit) as error:
        main()
    assert error.value.code == 1
