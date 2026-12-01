import csv
import io
import json
import uuid

import pytest

ORG = str(uuid.uuid4())
SCAN = str(uuid.uuid4())


def record():
    return {
        "organization_id": ORG, "investigation_id": SCAN,
        "canonical_entity": "example.com", "identity_digest": "a" * 64,
        "source_observed_at": "2026-11-30T12:00:00Z",
        "collected_at": "2026-11-30T12:01:00Z",
        "source": "first_party", "provenance": {"permission": "ALLOWED"},
        "restrictions": [], "uncertainty": ["uncalibrated"],
        "lifecycle_status": "ACTIVE", "retention_until": None,
        "payload": {"observation": "<script>alert(1)</script>"},
    }


def test_report_preserves_scope_and_reproducible_formats():
    from core.reporting.formats import build_report, render
    from pypdf import PdfReader
    import stix2
    report = build_report(ORG, "investigation", SCAN, [record()])
    assert report["facts"][0]["canonical_entity"] == "example.com"
    assert report["ai_narrative"] is None
    assert report["assessment"]["calibration"] == "NOT_DEMONSTRATED"
    for kind in ("json", "csv", "pdf", "stix"):
        content, media = render(report, kind)
        assert content == render(report, kind)[0]
        assert len(content) < 262144
        if kind == "pdf":
            pdf = PdfReader(io.BytesIO(content))
            assert "example.com" in "".join(page.extract_text() for page in pdf.pages)
            assert "/OpenAction" not in pdf.trailer["/Root"]
        if kind == "stix":
            parsed = stix2.parse(content.decode(), allow_custom=False)
            assert parsed.type == "bundle"
            assert all(obj.type != "indicator" for obj in parsed.objects)
        if kind == "csv":
            assert list(csv.DictReader(io.StringIO(content.decode())))


@pytest.mark.parametrize("change", [
    {"organization_id": str(uuid.uuid4())}, {"restrictions": ["NO_EXPORT"]},
    {"provenance": {"permission": "UNKNOWN"}}, {"lifecycle_status": "RETIRED"},
    {"retention_until": "2020-01-01T00:00:00Z"},
    {"provenance": {"provider_id": "unknown-provider", "permission": "ALLOWED"}},
])
def test_report_does_not_export_forbidden_evidence(change):
    from core.reporting.formats import build_report
    from core.integrations.protocol import DeliveryPolicyError
    with pytest.raises(DeliveryPolicyError):
        build_report(ORG, "investigation", SCAN, [{**record(), **change}])


def test_event_identity_and_category_are_not_external_severity():
    from core.reporting.formats import build_report
    from core.integrations.events import security_event
    report = build_report(ORG, "investigation", SCAN, [record()])
    event = security_event(report, event_type="monitoring.observation",
                           source_id=str(uuid.uuid4()), version=1,
                           condition_id=str(uuid.uuid4()), analyst_priority=None)
    assert event["event_id"] == security_event(
        report, event_type="monitoring.observation",
        source_id=event["occurrence_id"], version=1,
        condition_id=event["condition_id"], analyst_priority=None)["event_id"]
    assert event["category"] == "security_observation"
    assert "severity" not in event
    assert event["downstream_incident_created"] is False
    assert event["evidence"][0]["identity_digest"] == "a" * 64


def test_stix_accepts_database_timestamp_offsets():
    from core.reporting.formats import build_report, render
    import stix2
    row = {**record(), "source_observed_at": "2026-11-30T12:00:00.123456+00:00"}
    report = build_report(ORG, "investigation", SCAN, [row])
    assert stix2.parse(render(report, "stix")[0].decode()).type == "bundle"
