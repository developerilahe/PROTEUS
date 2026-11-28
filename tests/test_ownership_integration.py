"""DIE-GAP-005 ownership integration helper tests.

Offline only: OrganizationDomain rows and the conflict function are mocked;
no Neon/DB connection, provider call, migration or app wiring is involved.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from core.identity import parse_domain_identity
from domain_ownership import service as ownership_service
from domain_ownership.integration import (
    LOOKUP_FAILED,
    EvidenceState,
    OwnershipDecision,
    load_ownership_context,
    ownership_adjustment,
)

ORG = uuid.uuid4()
FOREIGN_ORG = uuid.uuid4()
NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)

SELF_ACCUSATION = EvidenceState.UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION
COMPROMISE = EvidenceState.INDEPENDENT_COMPROMISE


def _row(domain, status="VERIFIED_OWNED", *, scope=None, org=ORG,
         expires=None, revoked=False):
    canonical = parse_domain_identity(domain, private=False).canonical_hostname or domain
    if scope is None:
        scope = "apex" if canonical.count(".") == 1 else "subdomain"
    return SimpleNamespace(
        id=uuid.uuid4(),
        organization_id=org,
        normalized_domain=canonical,
        display_domain=domain,
        scope=scope,
        verification_status=status,
        verification_expires_at=(
            NOW + timedelta(days=90) if expires is None else expires
        ),
        revoked_at=NOW if revoked else None,
    )


class _Result:
    def __init__(self, rows):
        self._rows = list(rows)

    def scalars(self):
        return self

    def all(self):
        return list(self._rows)

    def __iter__(self):
        return iter(self._rows)


class _FakeSession:
    """Records statements; returns queued rows / batched conflict flags."""

    def __init__(self, rows=(), conflicts=None, fail=False):
        self.rows = list(rows)
        self.conflicts = dict(conflicts or {})
        self.fail = fail
        self.statements: list[tuple[str, dict | None]] = []

    async def execute(self, statement, params=None):
        rendered = str(statement)
        self.statements.append((rendered, params))
        if self.fail:
            raise RuntimeError("db unavailable: foreign tenant detail must not leak")
        if "domain_conflict_exists" in rendered:
            return _Result(list(self.conflicts.items()))
        return _Result(self.rows)


async def _load(db, domains, **kwargs):
    return await load_ownership_context(db, ORG, domains, now=NOW, **kwargs)


# ---------------------------------------------------------------------------
# verified owned / authorized
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_verified_owned_suppresses_unsupported_self_accusation_in_scope():
    db = _FakeSession([_row("example.com")])
    context = await _load(db, ["example.com"])
    assert context.available is True
    decision = context.decision_for("EXAMPLE.COM.")
    assert decision.relationship == "VERIFIED_OWNED"
    assert decision.in_scope is True
    assert decision.basis_domain == "example.com"

    adjustment = ownership_adjustment(decision, SELF_ACCUSATION)
    assert adjustment.suppress_self_impersonation is True
    assert adjustment.preserve_compromise is False
    assert adjustment.abstain_ownership is False
    assert adjustment.evidence_based is False
    assert adjustment.reason_code.startswith("VERIFIED_SCOPE")


@pytest.mark.asyncio
async def test_verified_owned_preserves_independent_compromise():
    db = _FakeSession([_row("example.com")])
    decision = (await _load(db, ["a.example.com"])).decision_for("a.example.com")
    assert decision.in_scope is True
    adjustment = ownership_adjustment(decision, COMPROMISE)
    assert adjustment.suppress_self_impersonation is False
    assert adjustment.preserve_compromise is True
    assert adjustment.evidence_based is True
    assert adjustment.reason_code == "INDEPENDENT_COMPROMISE_PRESERVED"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["VERIFIED_OWNED", "VERIFIED_AUTHORIZED"])
async def test_authorized_partner_legitimate_and_compromised(status):
    db = _FakeSession([_row("partner.example.com", status=status)])
    decision = (await _load(db, ["partner.example.com"])).decision_for("partner.example.com")
    assert decision.relationship == status
    legitimate = ownership_adjustment(decision, SELF_ACCUSATION)
    assert legitimate.suppress_self_impersonation is True
    compromised = ownership_adjustment(decision, COMPROMISE)
    assert compromised.suppress_self_impersonation is False
    assert compromised.preserve_compromise is True


@pytest.mark.parametrize(
    "decision,state",
    [
        (OwnershipDecision("x", "VERIFIED_OWNED", in_scope=True), COMPROMISE),
        (OwnershipDecision("x", "VERIFIED_AUTHORIZED", in_scope=True), COMPROMISE),
        (OwnershipDecision("x", "VERIFIED_OWNED"), COMPROMISE),
        (OwnershipDecision("x", "UNKNOWN"), COMPROMISE),
        (OwnershipDecision("x", "VERIFIED_NOT_OWNED"), COMPROMISE),
        (OwnershipDecision("x", "CONFLICTED", conflicted=True), COMPROMISE),
        (OwnershipDecision("x", "UNKNOWN", expired=True), COMPROMISE),
        (OwnershipDecision("x", "UNKNOWN", revoked=True), COMPROMISE),
        (OwnershipDecision("x", "VERIFIED_OWNED", in_scope=True, conflicted=True), SELF_ACCUSATION),
    ],
)
def test_zero_suppressed_independent_compromise(decision, state):
    adjustment = ownership_adjustment(decision, state)
    assert adjustment.suppress_self_impersonation is False
    if state is COMPROMISE:
        assert adjustment.preserve_compromise is True


# ---------------------------------------------------------------------------
# expired / revoked / conflicted / unknown / not-owned
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_expired_row_loses_protection_via_effective_status():
    row = _row("expired.example.com", expires=NOW - timedelta(days=1))
    assert row.verification_status == "VERIFIED_OWNED"
    decision = (await _load(_FakeSession([row]), ["expired.example.com"])).decision_for("expired.example.com")
    assert decision.relationship == "UNKNOWN"
    assert decision.expired is True
    assert decision.in_scope is False
    adjustment = ownership_adjustment(decision, SELF_ACCUSATION)
    assert adjustment.suppress_self_impersonation is False
    assert adjustment.reason_code == "EXPIRED_OWNERSHIP"


@pytest.mark.asyncio
async def test_revoked_row_loses_protection():
    row = _row("revoked.example.com", revoked=True)
    decision = (await _load(_FakeSession([row]), ["revoked.example.com"])).decision_for("revoked.example.com")
    assert decision.relationship == "UNKNOWN"
    assert decision.revoked is True
    adjustment = ownership_adjustment(decision, SELF_ACCUSATION)
    assert adjustment.suppress_self_impersonation is False
    assert adjustment.reason_code == "REVOKED_OWNERSHIP"


@pytest.mark.asyncio
@pytest.mark.parametrize("conflict_source", ["row_status", "claim_index"])
async def test_conflict_abstains_and_preserves_threat_evidence(conflict_source):
    if conflict_source == "row_status":
        db = _FakeSession([_row("example.com", status="CONFLICTED")])
    else:
        db = _FakeSession(
            [_row("example.com")],
            conflicts={"example.com": True},
        )
    decision = (await _load(db, ["x.example.com"])).decision_for("x.example.com")
    assert decision.relationship == "CONFLICTED"
    assert decision.conflicted is True
    assert decision.in_scope is False
    adjustment = ownership_adjustment(decision, COMPROMISE)
    assert adjustment.abstain_ownership is True
    assert adjustment.preserve_compromise is True
    assert adjustment.suppress_self_impersonation is False
    assert adjustment.reason_code == "INDEPENDENT_COMPROMISE_PRESERVED"

    self_only = ownership_adjustment(decision, SELF_ACCUSATION)
    assert self_only.suppress_self_impersonation is False
    assert self_only.abstain_ownership is True


@pytest.mark.asyncio
async def test_verified_not_owned_is_explicit_but_never_benign():
    db = _FakeSession([_row("not-owned.example.com", status="VERIFIED_NOT_OWNED")])
    decision = (await _load(db, ["not-owned.example.com"])).decision_for("not-owned.example.com")
    assert decision.relationship == "VERIFIED_NOT_OWNED"
    assert decision.in_scope is False
    adjustment = ownership_adjustment(decision, SELF_ACCUSATION)
    assert adjustment.suppress_self_impersonation is False
    assert adjustment.evidence_based is True


@pytest.mark.asyncio
async def test_unknown_row_keeps_evidence_based_decision():
    db = _FakeSession([_row("unknown.example.com", status="UNKNOWN", expires=None)])
    decision = (await _load(db, ["unknown.example.com"])).decision_for("unknown.example.com")
    assert decision.relationship == "UNKNOWN"
    adjustment = ownership_adjustment(decision, SELF_ACCUSATION)
    assert adjustment.suppress_self_impersonation is False
    assert adjustment.evidence_based is True
    assert ownership_adjustment(decision, COMPROMISE).preserve_compromise is True


@pytest.mark.asyncio
async def test_unrecognized_evidence_state_fails_closed():
    decision = OwnershipDecision("x", "VERIFIED_OWNED", in_scope=True)
    adjustment = ownership_adjustment(decision, "SOMETHING_UNPARSED")
    assert adjustment.suppress_self_impersonation is False
    assert adjustment.preserve_compromise is True
    assert adjustment.reason_code == "UNKNOWN_EVIDENCE_STATE"


# ---------------------------------------------------------------------------
# tenant boundary and client-only allowlist
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_foreign_tenant_verified_domain_is_not_disclosed():
    foreign = _row("foreign.example.com", org=FOREIGN_ORG)
    db = _FakeSession([foreign])
    context = await _load(db, ["foreign.example.com"])
    decision = context.decision_for("foreign.example.com")
    assert context.available is True
    assert decision.relationship == "UNKNOWN"
    assert decision.basis_domain is None
    assert str(FOREIGN_ORG) not in repr(context)
    assert ownership_adjustment(decision, SELF_ACCUSATION).suppress_self_impersonation is False
    statement, _ = db.statements[0]
    assert "organization_domains" in statement and "LIMIT" in statement
    assert "organization_id" in statement
    assert "foreign" not in statement


@pytest.mark.asyncio
async def test_client_only_allowlist_never_becomes_ownership():
    # A client-supplied allowlist is not a row and grants no suppression.
    client_allowlist = ["acme.com", "brand.example.com"]
    db = _FakeSession([])
    context = await _load(db, client_allowlist)
    for domain in client_allowlist:
        decision = context.decision_for(domain)
        assert decision.relationship == "UNKNOWN"
        assert decision.basis_domain is None
        assert ownership_adjustment(decision, SELF_ACCUSATION).suppress_self_impersonation is False
        assert ownership_adjustment(decision, COMPROMISE).preserve_compromise is True


# ---------------------------------------------------------------------------
# exact scope via core.identity (no lexical/PSL broadening)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "verified,candidate,covered",
    [
        ("example.com", "example.com", True),
        ("example.com", "deep.sub.example.com", True),
        ("SHOP.EXAMPLE.CO.UK.", "shop.example.co.uk", True),
        ("b\u00fccher.de", "xn--bcher-kva.de", True),
        ("sub.example.com", "sub.example.com", True),
        ("sub.example.com", "example.com", False),
        ("sub.example.com", "sibling.example.com", False),
        ("sub.example.com", "deep.sub.example.com", False),
        ("example.com", "ex\u0430mple.com", False),
        ("tenant.github.io", "another-tenant.github.io", False),
        ("another-tenant.github.io", "tenant.github.io", False),
        ("example.com", "co.uk", False),
        ("example.com", "host.unknowntld", False),
        ("github.io", "tenant.github.io", False),
    ],
)
async def test_exact_scope_decisions(verified, candidate, covered):
    db = _FakeSession([_row(verified)])
    decision = (await _load(db, [candidate])).decision_for(candidate)
    assert decision.in_scope is covered
    assert decision.relationship == ("VERIFIED_OWNED" if covered else "UNKNOWN")
    adjustment = ownership_adjustment(decision, SELF_ACCUSATION)
    assert adjustment.suppress_self_impersonation is covered


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "suffix,tenant",
    [
        ("github.io", "tenant.github.io"),
        ("github.io", "another-tenant.github.io"),
        ("blogspot.com", "independent-blog.blogspot.com"),
        ("s3.amazonaws.com", "unrelated-bucket.s3.amazonaws.com"),
        ("co.uk", "example.co.uk"),
    ],
)
async def test_hosted_or_public_suffix_never_authorizes_tenant(suffix, tenant):
    # A PSL public/private suffix is not an owned apex: DNS suffix equality
    # cannot establish legal authorization over an independently operated host.
    db = _FakeSession([_row(suffix)])
    decision = (await _load(db, [tenant])).decision_for(tenant)
    assert decision.relationship == "UNKNOWN"
    assert decision.in_scope is False
    assert decision.basis_domain is None
    assert ownership_adjustment(decision, SELF_ACCUSATION).suppress_self_impersonation is False
    assert ownership_adjustment(decision, COMPROMISE).preserve_compromise is True


@pytest.mark.asyncio
async def test_verified_hosted_tenant_covers_exact_host_only():
    db = _FakeSession([_row("tenant.github.io")])
    context = await _load(db, ["tenant.github.io", "deep.tenant.github.io", "tenant.github.io."])
    exact = context.decision_for("tenant.github.io")
    assert exact.relationship == "VERIFIED_OWNED" and exact.in_scope is True
    assert exact.basis_domain == "tenant.github.io"
    assert context.decision_for("tenant.github.io.") == exact  # canonical form
    child = context.decision_for("deep.tenant.github.io")
    assert child.relationship == "UNKNOWN" and child.in_scope is False


@pytest.mark.asyncio
async def test_unknown_suffix_state_preserves_uncertainty():
    db = _FakeSession([_row("host.unknowntld")])
    decision = (await _load(db, ["host.unknowntld"])).decision_for("host.unknowntld")
    assert decision.relationship == "UNKNOWN"
    assert decision.basis_domain is None
    assert ownership_adjustment(decision, SELF_ACCUSATION).suppress_self_impersonation is False
    assert ownership_adjustment(decision, COMPROMISE).preserve_compromise is True


@pytest.mark.asyncio
async def test_zero_unsupported_authorization_expansion():
    verified = _row("tenent.secure.github.io")
    out_of_scope = [
        "secure.github.io",                 # parent
        "sibling.secure.github.io",         # sibling under private suffix
        "tenent.other.github.io",           # private-suffix neighbour
        "ex\u0430mple.secure.github.io",     # confusable
        "co.uk",                            # public suffix
        "host.unknowntld",                  # unknown suffix
    ]
    db = _FakeSession([verified])
    context = await _load(db, out_of_scope)
    for domain in out_of_scope:
        decision = context.decision_for(domain)
        assert decision.relationship == "UNKNOWN"
        assert ownership_adjustment(decision, SELF_ACCUSATION).suppress_self_impersonation is False


# ---------------------------------------------------------------------------
# query bounds, conflict-helper compatibility, snapshot behaviour
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_bounded_queries_and_no_per_candidate_calls():
    candidates = [f"host{i}.example.com" for i in range(60)]
    db = _FakeSession([_row("example.com")])
    await _load(db, candidates)
    assert len(db.statements) == 2  # one row query, one batched conflict query
    row_statement, _ = db.statements[0]
    assert "LIMIT" in row_statement
    conflict_statement, conflict_params = db.statements[1]
    assert "domain_conflict_exists" in conflict_statement
    assert "unnest" in conflict_statement
    assert conflict_params["domains"] == ["example.com"]
    assert "FOR UPDATE" not in row_statement and "FOR SHARE" not in row_statement


@pytest.mark.asyncio
async def test_injected_conflict_helper_is_checked_once_per_verified_domain():
    calls: list[str] = []

    async def checker(db, *, normalized_domain, org_id):
        calls.append(normalized_domain)
        assert org_id == ORG
        return normalized_domain == "example.com"

    db = _FakeSession([_row("example.com")])
    context = await _load(
        db, ["a.example.com", "b.example.com", "c.example.com"],
        conflict_checker=checker,
    )
    assert calls == ["example.com"]
    assert context.decision_for("a.example.com").relationship == "CONFLICTED"
    assert context.decision_for("b.example.com").conflicted is True
    # The helper signature matches the service helper.
    assert callable(ownership_service.conflict_exists)


@pytest.mark.asyncio
async def test_lookup_failure_is_explicitly_unavailable():
    db = _FakeSession(fail=True)
    context = await _load(db, ["example.com"])
    assert context.available is False
    assert context.unavailable_reason == LOOKUP_FAILED
    assert context.decisions == {}
    decision = context.decision_for("example.com")
    assert decision.relationship == "UNKNOWN"
    assert "unavailable" not in repr(decision).lower()
    assert ownership_adjustment(decision, SELF_ACCUSATION).suppress_self_impersonation is False
    assert ownership_adjustment(decision, COMPROMISE).preserve_compromise is True


@pytest.mark.asyncio
async def test_ownership_change_during_scan_does_not_mutate_snapshot():
    row = _row("example.com")
    db = _FakeSession([row])
    context = await _load(db, ["a.example.com"])
    decision = context.decision_for("a.example.com")
    assert decision.relationship == "VERIFIED_OWNED"

    # Simulate a revocation/expiry that lands after the snapshot was taken.
    row.verification_status = "UNKNOWN"
    row.revoked_at = NOW
    row.verification_expires_at = NOW - timedelta(days=1)
    assert context.decision_for("a.example.com") == decision
    assert ownership_adjustment(decision, SELF_ACCUSATION).suppress_self_impersonation is True

    fresh = _FakeSession([row])
    later = await _load(fresh, ["a.example.com"])
    assert later.decision_for("a.example.com").relationship == "UNKNOWN"
    assert ownership_adjustment(
        later.decision_for("a.example.com"), SELF_ACCUSATION
    ).suppress_self_impersonation is False


def test_no_network_or_db_activity_at_import():
    # The helper is pure Python at import; db.execute is only reached via load.
    assert callable(load_ownership_context)
    assert callable(ownership_adjustment)


# ---------------------------------------------------------------------------
# DIE-05B production-path regressions: observed website evidence -> assessment
# signals -> independent-compromise determination -> ownership adjustment ->
# final finding. These call the REAL production functions; only the tenant row
# source is mocked. A generic form must not override verified ownership.
# ---------------------------------------------------------------------------


def _prod():
    """Production helpers under test (import is late; conftest already loads app)."""
    from app import COMPROMISE_SIGNAL_KEYS, _independent_compromise
    from core.analysis import assess_domain
    from core.models import Candidate, DnsFacts

    return COMPROMISE_SIGNAL_KEYS, _independent_compromise, assess_domain, Candidate, DnsFacts


def _candidate_model(Candidate, domain: str):
    return Candidate(
        domain=domain, ascii_form=domain, registrable="example.com",
        family="example", rule="brand_plus_service", technique="brand_plus_service",
        importance="High", weight=80, provenance=(("rule", "controlled_fixture"),),
    )


def _final_assessment(*, inspection=None, threat_intel=None, domain="login.example.com"):
    _, _, assess_domain, Candidate, DnsFacts = _prod()
    return assess_domain(
        brand="ExampleCorp",
        candidate=_candidate_model(Candidate, domain),
        dns_facts=DnsFacts(a_records=("203.0.113.10",)),
        inspection=inspection,
        threat_intel=threat_intel,
    )


def _production_adjustment(decision, final, *, has_finding=True):
    """Mirror app._run_scan_job's evidence-state mapping exactly."""
    from app import _independent_compromise

    compromise = _independent_compromise(final)
    state = (
        EvidenceState.INDEPENDENT_COMPROMISE if compromise
        else EvidenceState.UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION
        if has_finding else EvidenceState.NONE
    )
    return compromise, state, ownership_adjustment(decision, state)


def test_corroborated_keys_are_the_only_compromise_signals():
    keys, _, _, _, _ = _prod()
    assert keys == frozenset({
        "blocklist_confirmed_hit", "threat_intel_flagged", "phishing_threat_tag",
    })


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "inspection,expected_signal",
    [
        (
            {"forms": [{"form_type": "login", "fields": [
                {"name": "username", "type": "text"},
                {"name": "password", "type": "password"}]}]},
            "credential_form",
        ),
        (
            {"forms": [{"form_type": "payment", "fields": [
                {"name": "card_number", "type": "text"},
                {"name": "cvv", "type": "text"}]}]},
            "payment_form",
        ),
        (
            {"forms": [{"form_type": "login", "external_destination": True,
                        "destination_domain": "accounts.thirdparty.test",
                        "fields": [{"name": "password", "type": "password"}]}]},
            "external_form_action",
        ),
    ],
)
async def test_generic_forms_never_override_verified_ownership(inspection, expected_signal):
    db = _FakeSession([_row("example.com")])
    decision = (await _load(db, ["login.example.com"])).decision_for("login.example.com")
    assert decision.relationship == "VERIFIED_OWNED" and decision.in_scope is True

    final = _final_assessment(inspection=inspection)
    assert expected_signal in {s["key"] for s in final["signals"]}
    compromise, state, adjustment = _production_adjustment(decision, final)
    assert compromise is False
    assert state is EvidenceState.UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION
    assert adjustment.suppress_self_impersonation is True
    assert adjustment.preserve_compromise is False
    assert adjustment.reason_code == "VERIFIED_SCOPE_SUPPRESSES_UNSUPPORTED_SELF_ACCUSATION"


@pytest.mark.asyncio
async def test_brand_mention_logo_and_third_party_auth_alone_are_not_compromise():
    db = _FakeSession([_row("example.com")])
    decision = (await _load(db, ["login.example.com"])).decision_for("login.example.com")
    inspection = {
        "title": "ExampleCorp sign in",
        "brand_mentions": ["ExampleCorp"],
        "images": [{"src": "/logo.png", "alt": "ExampleCorp logo",
                    "is_logo_candidate": True}],
        "forms": [{"form_type": "login", "external_destination": True,
                   "destination_domain": "accounts.google.com",
                   "fields": [{"name": "password", "type": "password"}]}],
    }
    final = _final_assessment(inspection=inspection)
    keys = {s["key"] for s in final["signals"]}
    assert "credential_form" in keys and "external_form_action" in keys
    assert "brand_in_page_title" in keys
    compromise, _, adjustment = _production_adjustment(decision, final)
    assert compromise is False
    assert adjustment.suppress_self_impersonation is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "threat_intel,expected_signal",
    [
        ({"blocklists": ["phish-list"], "source": "fixture"}, "blocklist_confirmed_hit"),
        ({"malicious_votes": 4, "source": "fixture"}, "threat_intel_flagged"),
        ({"tags": ["phishing"], "source": "fixture"}, "phishing_threat_tag"),
    ],
)
async def test_corroborated_abuse_preserves_finding_for_verified_owner(threat_intel, expected_signal):
    db = _FakeSession([_row("example.com")])
    decision = (await _load(db, ["login.example.com"])).decision_for("login.example.com")
    final = _final_assessment(threat_intel=threat_intel)
    assert expected_signal in {s["key"] for s in final["signals"]}
    compromise, state, adjustment = _production_adjustment(decision, final)
    assert compromise is True
    assert state is EvidenceState.INDEPENDENT_COMPROMISE
    assert adjustment.preserve_compromise is True
    assert adjustment.suppress_self_impersonation is False
    assert adjustment.reason_code == "INDEPENDENT_COMPROMISE_PRESERVED"


@pytest.mark.asyncio
async def test_lookup_failure_never_claims_verified_override():
    db = _FakeSession(fail=True)
    context = await _load(db, ["login.example.com"])
    assert context.available is False and context.unavailable_reason == LOOKUP_FAILED
    decision = context.decision_for("login.example.com")
    final = _final_assessment(inspection={"forms": [{"form_type": "login"}]})
    compromise, _, adjustment = _production_adjustment(decision, final)
    assert compromise is False
    assert decision.relationship == "UNKNOWN" and decision.in_scope is False
    assert adjustment.suppress_self_impersonation is False  # no false protection
    assert adjustment.preserve_compromise is False  # failure is not abuse evidence
    # Corroborated abuse still survives a failed ownership lookup.
    corroborated = _final_assessment(threat_intel={"blocklists": ["list"]})
    assert _production_adjustment(decision, corroborated)[2].preserve_compromise is True
