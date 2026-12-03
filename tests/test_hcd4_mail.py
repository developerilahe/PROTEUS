from datetime import datetime, timezone

from experiments.hcd.mail import mail_evidence

NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)
STAMP = "2026-12-01T00:00:00Z"


def payload(records, status="ok"):
    return {"data": {"domain": "example.test", "status": (
        {"status": status, "checked_at": STAMP} if status else None), "records": records}}


def test_unknown_empty_and_null_mx_are_distinct():
    assert mail_evidence("DNSniffer", payload([], None), STAMP, now=NOW)["mx_state"] == "EVIDENCE_UNAVAILABLE"
    assert mail_evidence("DNSniffer", payload([]), STAMP, now=NOW)["mx_state"] == "NO_EXPLICIT_MX_OBSERVED"
    assert mail_evidence("DNSniffer", payload([{"type":"MX","value":"0 ."}]), STAMP, now=NOW)["mx_state"] == "NULL_MX"


def test_mx_spf_dmarc_provenance_without_threat_promotion():
    p = payload([{"type":"MX","value":"10 mx.example.test","current":True},
                 {"type":"TXT","value":"v=spf1 -all"},
                 {"type":"TXT","name":"_dmarc.example.test","value":"v=DMARC1; p=reject"}])
    r = mail_evidence("DNSniffer", p, STAMP, now=NOW)
    assert r["mx_state"] == "MX_PRESENT"
    assert r["spf_state"] == "PRESENT"
    assert r["dmarc_policy"] == "reject"
    assert r["maliciousness"] == "UNKNOWN"
    assert r["observed_at"] == STAMP


def test_old_observation_is_expired_even_when_freshly_acquired():
    p = payload([{"type":"MX","value":"10 mx.example.test","current":True}])
    p["data"]["status"]["checked_at"] = "2025-01-01"
    r = mail_evidence("DNSniffer", p, STAMP, now=NOW)
    assert r["mx_state"] == "EVIDENCE_EXPIRED"
    assert r["infrastructure_current"] is False


def test_apex_txt_is_not_dmarc_policy():
    r = mail_evidence("DNSniffer", payload([{"type":"TXT","value":"v=DMARC1; p=reject"}]), STAMP, now=NOW)
    assert r["dmarc_state"] == "EVIDENCE_UNAVAILABLE"
