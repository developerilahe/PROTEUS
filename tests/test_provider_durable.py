"""DIE-07B durable quota accounting tests (offline, injected transports only).

No live request, no Neon/DB connection, no provider activation and no migration
are involved. A fake accountant records the full reserve/finalize protocol and
every transport is deterministic and in memory.
"""
from __future__ import annotations

import json
import socket
import urllib.request
from dataclasses import replace
from pathlib import Path

import pytest

from core.providers import ipinfo as ip
from core.providers import orchestration as orch
from core.providers import whoisjson as wj

IP = "8.8.8.8"
DOMAIN = "example.com"
KEY = "durable-unit-test-secret-DO-NOT-PRINT"
OWNER = "owner-approved-durable-test"
EPOCH = 1_767_225_600.0
LITE = {
    "ip": IP, "asn": "AS15169", "as_name": "Google LLC", "as_domain": "google.com",
    "country_code": "US", "country": "United States",
    "continent_code": "NA", "continent": "North America",
}
WHOIS = {
    "name": DOMAIN, "registered": True, "status": ["clientTransferProhibited"],
    "nameserver": ["a.iana-servers.net."], "created": "1995-08-14 04:00:00",
    "registrar": {"id": "376", "name": "IANA"},
}


@pytest.fixture(autouse=True)
def no_live_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("a live network call was attempted")

    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket.socket, "connect_ex", forbidden)


class FakeAccountant:
    """Records reserve/finalize calls and enforces simple idempotency/quota."""

    def __init__(self, *, allow: bool = True, max_reservations: int | None = None) -> None:
        self.allow = allow
        self.max_reservations = max_reservations
        self.calls: list[dict] = []
        self.finals: list[dict] = []
        self.closed = False
        self._sequence = 0
        self._by_key: dict[str, object] = {}
        self._reservations: dict[str, object] = {}

    def reserve(self, *, provider_id, capability, organization_id=None,
                investigation_id=None, request_key=None, now=None):
        self.calls.append({
            "provider_id": provider_id, "capability": capability,
            "organization_id": organization_id, "investigation_id": investigation_id,
            "request_key": request_key, "now": now,
        })
        previous = self._by_key.get(request_key)
        if previous is not None:
            return previous
        self._sequence += 1
        allowed = bool(self.allow) and (
            self.max_reservations is None or self._sequence <= self.max_reservations
        )
        reservation = ip.DurableReservation(
            reservation_id=f"reservation-{self._sequence:04d}",
            provider_id=provider_id, capability=capability,
            organization_id=organization_id, investigation_id=investigation_id,
            status=ip.accounting_status("RESERVED" if allowed else "CANCELLED"),
            reserved_at=EPOCH if now is None else now,
            reason_code="RESERVED" if allowed else "QUOTA_EXHAUSTED",
            allowed=allowed,
        )
        self._reservations[reservation.reservation_id] = reservation
        self._by_key[request_key] = reservation
        return reservation

    def finalize(self, reservation_id, *, status, provider_remaining=None,
                 uncertainty=False, transport_started=None, proof=None):
        self.finals.append({
            "reservation_id": reservation_id, "status": ip.status_value(status),
            "provider_remaining": provider_remaining, "uncertainty": uncertainty,
            "transport_started": transport_started, "proof": proof,
        })
        previous = self._reservations[reservation_id]
        updated = replace(previous, status=status, reason_code=ip.status_value(status))
        self._reservations[reservation_id] = updated
        return updated

    def report(self, *, provider_id=None):
        return {"backend": "fake", "durable": True, "provider_id": provider_id,
                "used": len(self.calls)}

    def close(self):
        self.closed = True


class Clock:
    def __init__(self, value: float = EPOCH) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


class IpTransport:
    def __init__(self, accountant, *responses, exc=None, on_request=None) -> None:
        self.accountant = accountant
        self.responses = list(responses)
        self.exc = exc
        self.on_request = on_request
        self.calls: list[dict] = []

    def request(self, request):
        self.calls.append({
            "safe": request.safe_dict(),
            "reservations_at_call": len(self.accountant.calls),
            "finals_at_call": len(self.accountant.finals),
        })
        if self.on_request is not None:
            self.on_request()
        if self.exc is not None:
            raise self.exc
        if not self.responses:
            raise AssertionError("unexpected transport call")
        return self.responses.pop(0)


class WhoisTransport:
    def __init__(self, accountant, *responses, exc=None, on_request=None) -> None:
        self.accountant = accountant
        self.responses = list(responses)
        self.exc = exc
        self.on_request = on_request
        self.calls: list[dict] = []

    def request(self, request):
        self.calls.append({
            "safe": request.safe_dict(),
            "reservations_at_call": len(self.accountant.calls),
            "finals_at_call": len(self.accountant.finals),
        })
        if self.on_request is not None:
            self.on_request()
        if self.exc is not None:
            raise self.exc
        if not self.responses:
            raise AssertionError("unexpected transport call")
        return self.responses.pop(0)


def ip_result(payload=LITE, *, status: int = 200):
    return ip.TransportResponse(status, json.dumps(payload, sort_keys=True).encode("utf-8"))


def whois_result(payload=WHOIS, *, status: int = 200, remaining: str | None = "1000"):
    headers = {} if remaining is None else {"Remaining-Requests": remaining}
    return wj.TransportResponse(
        status, json.dumps(payload, sort_keys=True).encode("utf-8"), headers
    )


def ip_adapter(accountant, transport, **kwargs):
    return ip.IpinfoLiteAdapter(
        enabled=True, token=ip.Secret(KEY), owner_authorization=OWNER,
        transport=transport, accountant=accountant, clock=lambda: EPOCH,
        organization_id="org-1", investigation_id="inv-1", **kwargs,
    )


def whois_adapter(accountant, transport, clock=None, **kwargs):
    return wj.WhoisJsonFallbackAdapter(
        api_key=wj.Secret(KEY), transport=transport, accountant=accountant,
        clock=clock or Clock(), organization_id="org-1", investigation_id="inv-1",
        **kwargs,
    )


# --- 1. reservation-before-transport and SUCCESS finalize ---------------------

def test_reservation_precedes_transport_and_success_is_finalized():
    accountant = FakeAccountant()
    transport = IpTransport(accountant, ip_result())
    result = ip_adapter(accountant, transport).fetch(IP)

    assert result.status is ip.EnrichmentStatus.COLLECTED
    assert transport.calls[0]["reservations_at_call"] == 1
    assert transport.calls[0]["finals_at_call"] == 0  # finalize once, after transport
    assert [entry["status"] for entry in accountant.finals] == ["SUCCESS"]
    assert accountant.finals[0]["transport_started"] is True
    assert accountant.calls[0]["organization_id"] == "org-1"
    assert accountant.calls[0]["investigation_id"] == "inv-1"
    assert result.request.reservation_id == "reservation-0001"
    assert result.request.durable_quota is True
    assert result.request.as_dict()["accounting_status"] == "SUCCESS"
    assert KEY not in json.dumps(result.as_dict())


def test_whoisjson_reservation_precedes_transport_and_forwards_header():
    accountant = FakeAccountant()
    transport = WhoisTransport(accountant, whois_result(remaining="997"))
    adapter = whois_adapter(accountant, transport)
    evidence = adapter.collect_whois(DOMAIN, rdap_result=object())

    assert evidence.collection_outcome is wj.CollectionOutcome.SUCCESS
    assert evidence.request_id.startswith("wj-0001-")
    assert transport.calls[0]["reservations_at_call"] == 1
    assert [entry["status"] for entry in accountant.finals] == ["SUCCESS"]
    assert accountant.finals[-1]["transport_started"] is True
    assert accountant.finals[-1]["provider_remaining"] == 997
    assert accountant.finals[-1]["uncertainty"] is False
    assert adapter.safe_report()["accounting"]["durable"] is True


# --- 2. terminal statuses -----------------------------------------------------

def test_timeout_and_parse_failure_finalize_uncertain():
    accountant = FakeAccountant()
    transport = IpTransport(accountant, exc=TimeoutError("GET with secret"))
    assert ip_adapter(accountant, transport).fetch(IP).error_kind == "TIMEOUT"
    assert accountant.finals[-1]["status"] == "UNCERTAIN"
    assert accountant.finals[-1]["uncertainty"] is True

    accountant2 = FakeAccountant()
    transport2 = IpTransport(accountant2, ip.TransportResponse(200, b"not json"))
    assert ip_adapter(accountant2, transport2).fetch(IP).error_kind == "MALFORMED"
    assert accountant2.finals[-1]["status"] == "UNCERTAIN"


def test_worker_death_finalizes_uncertain_and_is_not_swallowed():
    class WorkerDeath(BaseException):
        transport_occurred = True

    accountant = FakeAccountant()
    transport = IpTransport(accountant, exc=WorkerDeath())
    with pytest.raises(WorkerDeath):
        ip_adapter(accountant, transport).fetch(IP)
    assert accountant.finals[-1]["status"] == "UNCERTAIN"


def test_uncharged_statuses_require_actual_proof():
    class Uncharged(Exception):
        transport_occurred = False

    class Confirmed(Exception):
        transport_occurred = False
        confirmed_uncharged = True

    class ChargedButFailed(Exception):
        pass

    for exc, expected in (
        (Uncharged(), "FAILED_UNCHARGED"),
        (Confirmed(), "CONFIRMED_UNCHARGED"),
        (ChargedButFailed(), "UNCERTAIN"),
    ):
        accountant = FakeAccountant()
        transport = IpTransport(accountant, exc=exc)
        with pytest.raises(type(exc)):
            ip_adapter(accountant, transport).fetch(IP)
        assert accountant.finals[-1]["status"] == expected
        if expected == "UNCERTAIN":
            assert accountant.finals[-1]["uncertainty"] is True
            assert accountant.finals[-1]["transport_started"] is True
        else:
            assert accountant.finals[-1]["transport_started"] is False
            assert accountant.finals[-1]["proof"].startswith("no_transport:")


def test_cancellation_after_reservation_finalizes_cancelled():
    accountant = FakeAccountant()
    cancel = ip.CancellationToken()
    transport = IpTransport(
        accountant, exc=ip.Cancelled("operation was cancelled"),
        on_request=cancel.cancel,
    )
    adapter = ip_adapter(accountant, transport, cancellation_token=cancel)
    with pytest.raises(ip.Cancelled):
        adapter.fetch(IP)
    assert accountant.finals[-1]["status"] == "CANCELLED"
    assert accountant.finals[-1]["uncertainty"] is False


def test_whoisjson_timeout_parse_failure_and_cancellation_statuses():
    accountant = FakeAccountant()
    transport = WhoisTransport(accountant, exc=TimeoutError("timeout"))
    evidence = whois_adapter(accountant, transport).collect_whois(
        DOMAIN, rdap_result=object()
    )
    assert evidence.collection_outcome is wj.CollectionOutcome.FAILURE
    assert accountant.finals[-1]["status"] == "UNCERTAIN"

    accountant2 = FakeAccountant()
    bad = WhoisTransport(accountant2, wj.TransportResponse(200, b"{not json", {}))
    evidence2 = whois_adapter(accountant2, bad).collect_whois(
        DOMAIN, rdap_result=object()
    )
    assert evidence2.collection_outcome is wj.CollectionOutcome.FAILURE
    assert accountant2.finals[-1]["status"] == "UNCERTAIN"

    accountant3 = FakeAccountant()
    cancelled = WhoisTransport(accountant3, exc=ip.Cancelled("cancelled"))
    evidence3 = whois_adapter(accountant3, cancelled).collect_whois(
        DOMAIN, rdap_result=object()
    )
    assert evidence3.collection_outcome is wj.CollectionOutcome.BLOCKED_ACTIVATION
    assert "CANCELLED" in evidence3.failure_reasons
    assert accountant3.finals[-1]["status"] == "CANCELLED"
    assert accountant3.finals[-1]["uncertainty"] is False


# --- 3. backend unavailable / no process-local fallback in production --------

def test_ipinfo_live_transport_fails_closed_without_durable_backend(monkeypatch):
    monkeypatch.setattr(ip, "ACCOUNTING_AVAILABLE", False)
    with pytest.raises(ip.AccountingUnavailable):
        ip.IpinfoLiteAdapter(
            enabled=True, token=ip.Secret(KEY), owner_authorization=OWNER,
            enable_live_transport=True,
        )


def test_whoisjson_live_transport_fails_closed_without_durable_backend(monkeypatch):
    monkeypatch.setattr(wj, "ACCOUNTING_AVAILABLE", False)
    with pytest.raises(wj.TransportBlocked):
        wj.WhoisJsonFallbackAdapter(
            api_key=wj.Secret(KEY), allow_live_transport=True, clock=Clock()
        )


def test_controlled_inprocess_standin_is_explicitly_non_durable():
    adapter = ip.IpinfoLiteAdapter(
        enabled=True, token=ip.Secret(KEY), owner_authorization=OWNER,
        transport=IpTransport(FakeAccountant()), clock=lambda: EPOCH,
    )
    report = adapter.safe_report()
    assert report["durable_quota"] is False
    assert report["accounting"]["backend"] == "in_process_controlled_test_only"
    assert report["accounting"]["durable"] is False


# --- 4. duplicate reservation, quota exhaustion and cache dedup ---------------

def test_duplicate_request_key_is_idempotent_and_cache_hit_spends_no_quota():
    accountant = FakeAccountant()
    transport = IpTransport(accountant, ip_result())
    adapter = ip_adapter(accountant, transport)
    first = adapter.fetch(IP)
    second = adapter.fetch(IP)
    assert first.status is ip.EnrichmentStatus.COLLECTED
    assert second.status is ip.EnrichmentStatus.CACHE_HIT
    assert second.record == first.record
    assert second.provenance.cache_hit is True
    assert second.provenance.cache_lineage[-1].startswith("cache_reuse@")
    assert len(transport.calls) == 1
    assert len(accountant.calls) == 1
    assert len(accountant.finals) == 1  # no extra reservation/finalize on reuse

    assert accountant.reserve(
        provider_id=ip.PROVIDER_ID, capability="ip_geolocation", request_key="dup"
    ) is accountant.reserve(
        provider_id=ip.PROVIDER_ID, capability="ip_geolocation", request_key="dup"
    )


def test_durable_quota_exhaustion_blocks_before_transport():
    accountant = FakeAccountant(allow=False)
    transport = IpTransport(accountant, ip_result())
    with pytest.raises(ip.QuotaDenied):
        ip_adapter(accountant, transport).fetch(IP)
    assert transport.calls == []
    assert accountant.finals == []


def test_app_caps_still_apply_alongside_the_durable_ceiling():
    accountant = FakeAccountant()
    transport = IpTransport(accountant, ip_result(), ip_result())
    adapter = ip_adapter(accountant, transport, max_requests_per_scan=1,
                         account_request_ceiling=1)
    assert adapter.fetch(IP).collected
    with pytest.raises(ip.BudgetExceeded):
        adapter.fetch("1.1.1.1")
    assert len(transport.calls) == 1
    assert adapter.safe_report()["account_request_ceiling"] == 1


def test_whoisjson_cache_and_dedup_do_not_reserve_again():
    accountant = FakeAccountant()
    clock = Clock()
    transport = WhoisTransport(accountant, whois_result())
    adapter = whois_adapter(accountant, transport, clock=clock)
    first = adapter.collect_whois(DOMAIN, rdap_result=object())
    second = adapter.collect_whois(DOMAIN, rdap_result=object())
    assert second.from_cache is True and second.cost_charged == 0
    clock.advance(wj.CACHE_TTL_SECONDS + 1)
    third = adapter.collect_whois(DOMAIN, rdap_result=object())
    assert third.dedup_hit is True and third.cost_charged == 0
    assert third.request_id == first.request_id
    assert len(transport.calls) == 1
    assert len(accountant.calls) == 1
    assert adapter.safe_report()["ledger"]["cache_hits"] == 1
    assert adapter.safe_report()["ledger"]["dedup_hits"] == 1


# --- 5. WhoisJSON header reconciliation ---------------------------------------

def test_remaining_header_reduces_allowance_and_records_external_consumption():
    accountant = FakeAccountant()
    clock = Clock()
    transport = WhoisTransport(
        accountant, whois_result(remaining="10"),
        whois_result({**WHOIS, "name": "example.org"}, remaining="8"),
    )
    adapter = whois_adapter(accountant, transport, clock=clock)
    adapter.collect_whois(DOMAIN, rdap_result=object())
    clock.advance(4.0)
    adapter.collect_whois("example.org", rdap_result=object())

    ledger = adapter.safe_report()["ledger"]
    assert ledger["remaining_reported"] == 8
    assert ledger["external_consumption"] == 1  # expected 9, provider reported 8
    assert accountant.finals[-1]["provider_remaining"] == 8
    assert ledger["remaining_estimated"] <= 8


def test_unknown_or_inconsistent_header_tightens_limits():
    accountant = FakeAccountant()
    clock = Clock()
    transport = WhoisTransport(
        accountant, whois_result(remaining="5"),
        whois_result({**WHOIS, "name": "example.org"}, remaining="9"),
        whois_result({**WHOIS, "name": "example.net"}, remaining=None),
    )
    adapter = whois_adapter(accountant, transport, clock=clock)
    adapter.collect_whois(DOMAIN, rdap_result=object())
    clock.advance(4.0)
    adapter.collect_whois("example.org", rdap_result=object())
    clock.advance(4.0)
    adapter.collect_whois("example.net", rdap_result=object())

    ledger = adapter.safe_report()["ledger"]
    assert ledger["header_inconsistent"] is True
    assert ledger["header_unknown"] is True
    assert ledger["remaining_reported"] == 5  # never raised by a higher value
    # An unknown header lowers the reported allowance rather than being
    # mistaken for an unrestricted account.
    assert accountant.finals[-1]["provider_remaining"] == 5
    assert ledger["remaining_reported"] <= 5


def test_forced_refresh_stays_disabled_without_reservation_or_retry():
    accountant = FakeAccountant()
    transport = WhoisTransport(accountant, whois_result())
    adapter = whois_adapter(accountant, transport)
    evidence = adapter.collect_whois(
        DOMAIN, rdap_result=object(), force_refresh=True
    )
    assert evidence.collection_outcome is wj.CollectionOutcome.BLOCKED_CAPABILITY
    assert "FORCED_REFRESH_DISABLED" in evidence.failure_reasons
    assert accountant.calls == []
    assert transport.calls == []


# --- 6. activation gate matrix ------------------------------------------------

def test_activation_gate_requires_all_nine_conditions():
    base = {
        "capability_enabled": True,
        "runtime_classification": "controlled_test",
        "policy_verified": True,
        "owner_authorized": True,
        "credential_valid": True,
        "durable_backend_available": True,
        "request_budget_available": True,
        "target_scope_permitted": True,
        "secure_transport": True,
    }
    decision = ip.evaluate_activation(**base)
    assert decision.allowed is True
    assert decision.reason_code == "ALLOWED"
    assert set(decision.conditions) == set(ip.ACTIVATION_CONDITIONS)
    keys = {
        "EXPLICIT_CAPABILITY_ENABLEMENT": "capability_enabled",
        "VALID_RUNTIME_CLASSIFICATION": "runtime_classification",
        "VERIFIED_PROVIDER_POLICY": "policy_verified",
        "EXPLICIT_OWNER_AUTHORIZATION": "owner_authorized",
        "VALID_CREDENTIAL": "credential_valid",
        "DURABLE_QUOTA_BACKEND_AVAILABLE": "durable_backend_available",
        "AVAILABLE_REQUEST_BUDGET": "request_budget_available",
        "PERMITTED_TARGET_SCOPE": "target_scope_permitted",
        "SECURE_TRANSPORT": "secure_transport",
    }
    assert set(keys) == set(ip.ACTIVATION_CONDITIONS)
    for name, key in keys.items():
        denied = ip.evaluate_activation(**dict(base, **{key: False}))
        assert denied.allowed is False
        assert denied.reason_code == f"ACTIVATION_{name}"
    assert ip.classify_runtime_for_gate("not-a-mode") is None
    assert ip.classify_runtime_for_gate(None, "production") == "commercial_production"


def test_enricher_gate_blocks_transport_when_owner_authorization_is_missing():
    accountant = FakeAccountant()
    transport = IpTransport(accountant, ip_result())
    enricher = orch.IpinfoProviderEnricher(
        enabled=True, owner_authorization=None, token=ip.Secret(KEY),
        transport=transport, runtime_mode="controlled_test", accountant=accountant,
        secure_transport=True,
    )
    assert enricher((IP,)) == {}
    assert transport.calls == []
    assert accountant.calls == []
    assert any(
        item["reason"] == "ACTIVATION_EXPLICIT_OWNER_AUTHORIZATION"
        for item in enricher.safe_report()["activation_denials"]
    )


def test_gate_allows_controlled_request_when_every_condition_is_present():
    accountant = FakeAccountant()
    transport = IpTransport(accountant, ip_result())
    enricher = orch.IpinfoProviderEnricher(
        enabled=True, owner_authorization=OWNER, token=ip.Secret(KEY),
        transport=transport, runtime_mode="controlled_test", accountant=accountant,
        secure_transport=True,
    )
    labels = enricher((IP,))
    assert IP in labels
    assert len(transport.calls) == 1
    assert enricher.safe_report()["adapter"]["durable_quota"] is True


# --- 7. secrets, scope and native precedence ----------------------------------

def test_no_secret_in_reports_or_errors_and_scope_is_validated():
    accountant = FakeAccountant()
    transport = IpTransport(accountant, ip_result())
    adapter = ip_adapter(accountant, transport)
    assert adapter.fetch(IP).collected
    blob = json.dumps([adapter.safe_report(), accountant.calls, accountant.finals])
    assert KEY not in blob
    with pytest.raises(ip.InvalidAddress):
        adapter.fetch("10.0.0.1")
    assert len(transport.calls) == 1
    source = (Path(__file__).parents[1] / "core" / "providers")
    for name in ("ipinfo.py", "whoisjson.py", "orchestration.py"):
        assert "import experiments" not in (source / name).read_text(encoding="utf-8")


def test_provider_values_never_overwrite_native_registration():
    evidence = wj.evidence_from_observation(
        wj.AdapterCapability.WHOIS_FALLBACK, "whois",
        wj.validate_response(
            "whois", dict(WHOIS, registrar={"id": "376", "name": "IANA"}),
            collection_time="2026-01-01T00:00:00Z",
        ),
    )
    native = type("Native", (), {"registrar": "Native Registrar"})()
    merged = wj.merge_registration(native, evidence)
    assert merged.native["registrar"] == "Native Registrar"
    assert merged.as_dict()["native_preserved"] is True
    assert any(item.field == "registrar" for item in merged.conflicts)
    assert all(item.resolution == "PRESERVED_BOTH" for item in merged.conflicts)
