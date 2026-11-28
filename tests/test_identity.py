"""DIE-03 canonical entity identity tests.

Offline only: no Neon, no network, no app import. Run with ``--noconftest``
so the repository-wide database conftest is not loaded.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from core import identity as ident
from core.identity import (
    CertificateIdentity,
    CertificateObservationSource,
    EntityType,
    IpClassification,
    PslMatch,
    RejectionCode,
    ValidationStatus,
    confusable_skeleton,
    extract_domain_identity,
    parse_domain_identity,
    parse_ip_identity,
    parse_service_record_identity,
    parse_url_identity,
    registrable_domain_identity,
    script_of_char,
    scripts_in,
    security_policy_target,
    utc_time,
)

DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "identity"


# ---------------------------------------------------------------------------
# Data governance
# ---------------------------------------------------------------------------


def test_manifest_records_authoritative_data_versions_and_hashes():
    manifest = json.loads((DATA_DIR / "MANIFEST.json").read_text(encoding="utf-8"))
    psl = manifest["datasets"]["public_suffix_list"]
    conf = manifest["datasets"]["confusables"]
    assert manifest["policy_version"] == "die03-identity-v1"
    assert psl["source_url"] == "https://publicsuffix.org/list/public_suffix_list.dat"
    assert psl["retrieved_on"] == "2026-11-28"
    assert psl["version"] == "2026-11-27_12-48-40_UTC"
    assert psl["license"] == "Mozilla Public License 2.0"
    assert conf["source_url"].startswith("https://www.unicode.org/Public/security/")
    assert conf["unicode_version"] == "18.0.0"
    assert conf["license"] == "Unicode Terms of Use"
    for entry in (psl, conf):
        payload = (DATA_DIR / entry["file"]).read_bytes()
        assert hashlib.sha256(payload).hexdigest() == entry["sha256"]


def test_vendored_psl_contains_both_sections_and_wildcard_examples():
    text = (DATA_DIR / "public_suffix_list.dat").read_text(encoding="utf-8")
    assert "// ===BEGIN ICANN DOMAINS===" in text
    assert "// ===BEGIN PRIVATE DOMAINS===" in text
    for rule in ("co.uk", "co.jp", "github.io", "az", "*.ck", "!www.ck", "!city.kawasaki.jp"):
        assert f"\n{rule}\n" in text


# ---------------------------------------------------------------------------
# Domain identity / PSL
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "domain, registrable, suffix, scope",
    [
        ("shop.example.co.uk", "example.co.uk", "co.uk", PslMatch.ICANN),
        ("service.example.co.jp", "example.co.jp", "co.jp", PslMatch.ICANN),
        ("shop.az", "shop.az", "az", PslMatch.ICANN),
        ("www.ck", "www.ck", "ck", PslMatch.EXCEPTION),
        ("bar.foo.ck", "bar.foo.ck", "foo.ck", PslMatch.WILDCARD),
        ("city.kawasaki.jp", "city.kawasaki.jp", "kawasaki.jp", PslMatch.EXCEPTION),
    ],
)
def test_exact_icann_psl_results(domain, registrable, suffix, scope):
    result = parse_domain_identity(domain)
    assert result.validation is ValidationStatus.VALID
    assert result.canonical_hostname == domain
    assert result.icann_registrable_domain == registrable
    assert result.registrable_domain == registrable
    assert result.public_suffix == suffix
    assert result.suffix_match is scope


def test_wildcard_rule_does_not_create_owner_for_suffix_only_host():
    result = parse_domain_identity("foo.ck")
    assert result.suffix_match is PslMatch.WILDCARD
    assert result.public_suffix == "foo.ck"
    assert result.icann_registrable_domain is None
    assert result.subdomain == ""


def test_exception_rule_keeps_registrable_domain():
    result = parse_domain_identity("city.kawasaki.jp")
    assert result.suffix_rule == "!city.kawasaki.jp"
    assert result.public_suffix == "kawasaki.jp"
    assert result.icann_registrable_domain == "city.kawasaki.jp"


def test_public_suffix_is_never_owner_identity():
    for suffix in ("co.uk", "co.jp", "com.az"):
        result = parse_domain_identity(suffix)
        assert result.icann_registrable_domain is None
        assert result.private_registrable_domain is None
        assert result.subdomain == ""
    # github.io is an ICANN registrable name but a PSL PRIVATE suffix: in the
    # private scope it is itself a boundary and has no owner below it.
    github = parse_domain_identity("github.io", private=True)
    assert github.public_suffix == "github.io"
    assert github.private_registrable_domain is None
    assert github.icann_registrable_domain == "github.io"
    assert github.subdomain == ""


def test_private_suffix_isolation_for_github_pages():
    icann_tenant = parse_domain_identity("tenant.github.io")
    other_tenant = parse_domain_identity("another-tenant.github.io")
    private_tenant = registrable_domain_identity("tenant.github.io", private=True)
    private_other = registrable_domain_identity("another-tenant.github.io", private=True)
    assert icann_tenant.icann_registrable_domain == "github.io"
    assert icann_tenant.private_registrable_domain == "tenant.github.io"
    assert private_tenant.registrable_domain == "tenant.github.io"
    assert private_other.registrable_domain == "another-tenant.github.io"
    assert private_tenant.identity_key != private_other.identity_key
    assert private_tenant is not icann_tenant
    assert private_tenant.entity_type is EntityType.DOMAIN


def test_unknown_suffix_policy_withholds_registrable_domain():
    result = parse_domain_identity("host.unknowntld")
    assert result.validation is ValidationStatus.UNKNOWN_SUFFIX
    assert result.suffix_match is PslMatch.UNKNOWN
    assert result.public_suffix is None
    assert result.icann_registrable_domain is None
    assert result.private_registrable_domain is None


def test_canonicalization_cannot_broaden_auth_scope():
    raw = parse_domain_identity("SHOP.EXAMPLE.CO.UK.")
    canonical = parse_domain_identity("shop.example.co.uk")
    assert raw.root_dot is True
    assert raw.canonical_hostname == "shop.example.co.uk"
    assert raw.icann_registrable_domain == canonical.icann_registrable_domain == "example.co.uk"
    assert raw.subdomain == "shop"
    assert raw.identity_key == canonical.identity_key


def test_idna_ulabel_alabel_round_trip_and_non_transitional_policy():
    unicode_result = parse_domain_identity("b\u00fccher.de")
    assert unicode_result.canonical_hostname == "xn--bcher-kva.de"
    assert unicode_result.unicode_hostname == "b\u00fccher.de"
    assert unicode_result.ascii_labels == ("xn--bcher-kva", "de")
    assert unicode_result.unicode_labels == ("b\u00fccher", "de")
    assert parse_domain_identity("XN--BCHER-KVA.DE").canonical_hostname == "xn--bcher-kva.de"
    # Non-transitional UTS46 keeps sharp s; transitional mapping would give fass.de.
    assert parse_domain_identity("fa\u00df.de").canonical_hostname == "xn--fa-hia.de"
    assert parse_domain_identity("FA\u1E9E.DE").canonical_hostname == "xn--fa-hia.de"


def test_nfc_normalization_is_canonical():
    decomposed = parse_domain_identity("bu\u0308cher.de")
    composed = parse_domain_identity("b\u00fccher.de")
    assert decomposed.canonical_hostname == composed.canonical_hostname == "xn--bcher-kva.de"
    assert decomposed.identity_key == composed.identity_key


@pytest.mark.parametrize(
    "value, code",
    [
        ("", RejectionCode.EMPTY),
        (" ex ample.com", RejectionCode.WHITESPACE),
        ("exa_mple.com", RejectionCode.UNDERSCORE_LABEL),
        ("-bad.com", RejectionCode.HYPHEN_PLACEMENT),
        ("bad-.com", RejectionCode.HYPHEN_PLACEMENT),
        ("foo..com", RejectionCode.EMPTY_LABEL),
        ("127.0.0.1", RejectionCode.IP_LITERAL),
        ("xn--a.com", RejectionCode.INVALID_PUNYCODE),
        ("x" * 64 + ".com", RejectionCode.LABEL_TOO_LONG),
        (".".join(["a" * 50] * 5) + ".com", RejectionCode.DOMAIN_TOO_LONG),
        ("example.123", RejectionCode.NUMERIC_TLD),
        ("\U0001F600.com", RejectionCode.IDNA_ERROR),
    ],
)
def test_domain_rejection_reasons_are_structured(value, code):
    result = parse_domain_identity(value)
    assert result.validation is ValidationStatus.REJECTED
    assert result.rejection is not None
    assert result.rejection.code is code
    assert isinstance(result.rejection.detail, str) and result.rejection.detail
    assert result.canonical_hostname == ""


def test_mixed_script_flags_are_explicit():
    mixed = parse_domain_identity("ex\u0392.com")
    plain = parse_domain_identity("example.com")
    assert mixed.mixed_script is True
    assert "greek" in mixed.scripts and "latin" in mixed.scripts
    assert plain.mixed_script is False
    assert "latin" in plain.scripts
    assert script_of_char("\u0430") == "cyrillic"
    assert script_of_char("0") is None
    assert scripts_in("a\u0430") == frozenset({"latin", "cyrillic"})


def test_confusable_skeleton_collision_does_not_merge_identities():
    latin = "example.com"
    homograph = "ex\u0430mple.com"  # Cyrillic small letter a
    assert confusable_skeleton(latin) == confusable_skeleton(homograph) == "exarnple.corn"
    latin_identity = parse_domain_identity(latin)
    homograph_identity = parse_domain_identity(homograph)
    assert latin_identity.confusable_skeleton == homograph_identity.confusable_skeleton
    assert latin_identity != homograph_identity
    assert latin_identity.identity_key != homograph_identity.identity_key
    assert len({latin_identity, homograph_identity}) == 2


# ---------------------------------------------------------------------------
# Service record identities
# ---------------------------------------------------------------------------


def test_service_record_identity_is_distinct_and_exact():
    result = parse_service_record_identity("_sip._tcp.example.com.")
    assert result.entity_type is EntityType.SERVICE_RECORD
    assert result.validation is ValidationStatus.VALID
    assert result.canonical_name == "_sip._tcp.example.com"
    assert result.ascii_labels == ("_sip", "_tcp", "example", "com")
    assert result.service == "sip"
    assert result.protocol == "tcp"
    assert result.owner_name == "example.com"
    assert result.root_dot is True
    assert parse_domain_identity("_sip._tcp.example.com").rejection.code is RejectionCode.UNDERSCORE_LABEL
    assert result != parse_domain_identity("example.com")


def test_service_record_without_protocol_and_rejections():
    challenge = parse_service_record_identity("_ACME-challenge.example.com")
    assert challenge.service == "acme-challenge"
    assert challenge.protocol == ""
    assert challenge.owner_name == "example.com"
    assert parse_service_record_identity("example.com").rejection.code is RejectionCode.NOT_SERVICE_RECORD
    assert parse_service_record_identity("_bad!label.example.com").validation is ValidationStatus.REJECTED


# ---------------------------------------------------------------------------
# IP identities
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "address, classification, prohibited",
    [
        ("127.0.0.1", IpClassification.LOOPBACK, True),
        ("10.0.0.1", IpClassification.PRIVATE, True),
        ("172.16.0.1", IpClassification.PRIVATE, True),
        ("192.168.1.1", IpClassification.PRIVATE, True),
        ("169.254.169.254", IpClassification.METADATA_ENDPOINT, True),
        ("100.64.0.1", IpClassification.CGNAT, True),
        ("224.0.0.1", IpClassification.MULTICAST, True),
        ("::1", IpClassification.LOOPBACK, True),
        ("fe80::1", IpClassification.LINK_LOCAL, True),
        ("::ffff:127.0.0.1", IpClassification.LOOPBACK, True),
        ("::ffff:100.64.0.1", IpClassification.CGNAT, True),
        ("8.8.8.8", IpClassification.PUBLIC_UNICAST, False),
        ("2001:4860:4860::8888", IpClassification.PUBLIC_UNICAST, False),
        ("::ffff:8.8.8.8", IpClassification.PUBLIC_UNICAST, False),
    ],
)
def test_ip_classification_and_collection_policy(address, classification, prohibited):
    result = parse_ip_identity(address)
    assert result.entity_type is EntityType.IP
    assert result.validation is ValidationStatus.VALID
    assert result.classification is classification
    assert result.prohibited is prohibited
    assert result.collection_target_allowed is not prohibited


def test_ipv4_mapped_ipv6_is_classified_by_mapped_address():
    mapped = parse_ip_identity("::ffff:127.0.0.1")
    public = parse_ip_identity("::ffff:8.8.8.8")
    assert mapped.version == 6 and mapped.ipv4_mapped == "127.0.0.1"
    assert mapped.is_loopback is True
    assert public.version == 6 and public.ipv4_mapped == "8.8.8.8"
    assert public.canonical_address == "::ffff:8.8.8.8"
    assert public.collection_target_allowed is True


@pytest.mark.parametrize("value", ["999.1.1.1", "010.0.0.1", "1.2.3", "::gg", "192.168.1.1/24"])
def test_invalid_ip_representations_are_rejected(value):
    result = parse_ip_identity(value)
    assert result.validation is ValidationStatus.REJECTED
    assert result.rejection.code is RejectionCode.INVALID_IP
    assert result.collection_target_allowed is False


def test_prohibited_ip_is_preserved_as_observation_not_target():
    observation = parse_ip_identity("169.254.169.254")
    assert observation.validation is ValidationStatus.VALID
    assert observation.original == "169.254.169.254"
    assert observation.prohibited is True
    assert observation.collection_target_allowed is False


# ---------------------------------------------------------------------------
# URL identities
# ---------------------------------------------------------------------------


def test_url_identity_exact_components_and_redaction():
    url = (
        "https://user:pw@Example.COM.:443/a/../b?token=secret&api_key=xyz&page=2#f"
    )
    result = parse_url_identity(url)
    assert result.entity_type is EntityType.URL
    assert result.validation is ValidationStatus.VALID
    assert result.original == url
    assert result.scheme == "https"
    assert result.username_present is True and result.password_present is True
    assert result.host_original == "Example.COM."
    assert result.canonical_hostname == "example.com"
    assert result.port == 443 and result.port_explicit is True
    assert result.effective_port == 443
    assert result.path == "/a/../b"
    assert result.query == "token=secret&api_key=xyz&page=2"
    assert result.fragment == "f"
    assert result.display_url == (
        "https://example.com:443/a/../b?token=REDACTED&api_key=REDACTED&page=2#f"
    )
    assert "pw" not in result.display_url and "user" not in result.display_url
    assert result.original == url  # evidence is never rewritten


def test_default_vs_explicit_port_are_distinct_but_policy_equivalent():
    implicit = parse_url_identity("https://example.com/x")
    explicit = parse_url_identity("https://example.com:443/x")
    assert implicit.port is None and implicit.port_explicit is False
    assert explicit.port == 443 and explicit.port_explicit is True
    assert implicit.effective_port == explicit.effective_port == 443
    assert implicit.dedup_key != explicit.dedup_key
    assert security_policy_target(implicit) == security_policy_target(explicit) == "https://example.com:443"


def test_security_policy_normalization_is_separate_from_dedup():
    a = parse_url_identity("https://example.com/one?token=abc")
    b = parse_url_identity("https://example.com/two#frag")
    assert security_policy_target(a) == security_policy_target(b)
    assert a.dedup_key != b.dedup_key
    assert a.path == "/one" and b.path == "/two"
    assert security_policy_target(a) != a.display_url


def test_no_path_normalization_changes_evidence_identity():
    result = parse_url_identity("https://example.com/a/./b/../c%2Fd?q=a%20b")
    assert result.path == "/a/./b/../c%2Fd"
    assert result.query == "q=a%20b"
    assert result.dedup_key[5] == "/a/./b/../c%2Fd"


@pytest.mark.parametrize(
    "url, code",
    [
        ("https://exa mple.com/", RejectionCode.WHITESPACE),
        ("https://example.com:abc/", RejectionCode.INVALID_PORT),
        ("https://example.com:080/", RejectionCode.INVALID_PORT),
        ("https://::1/", RejectionCode.MALFORMED_AUTHORITY),
        ("https://user@@example.com/", RejectionCode.MALFORMED_AUTHORITY),
        ("https:///path", RejectionCode.MISSING_HOST),
        ("ftp://example.com/", RejectionCode.UNSUPPORTED_SCHEME),
        ("https://999.1.1.1/", RejectionCode.INVALID_IP),
        ("https://exa_mple.com/", RejectionCode.UNDERSCORE_LABEL),
    ],
)
def test_malformed_url_authorities_are_rejected(url, code):
    result = parse_url_identity(url)
    assert result.validation is ValidationStatus.REJECTED
    assert result.rejection is not None and result.rejection.code is code


def test_ipv6_literal_url_and_domain_extraction():
    result = parse_url_identity("https://[2606:4700:4700::1111]:8443/x")
    assert result.host_is_ip is True
    assert result.canonical_hostname == "2606:4700:4700::1111"
    assert result.port == 8443
    assert result.ip_identity is not None and result.ip_identity.version == 6
    assert result.display_url == "https://[2606:4700:4700::1111]:8443/x"
    assert extract_domain_identity(result) is None
    assert security_policy_target(result) == "https://[2606:4700:4700::1111]:8443"


def test_prohibited_url_destination_is_observation_not_collection_target():
    result = parse_url_identity("http://169.254.169.254/latest/meta-data/")
    assert result.validation is ValidationStatus.VALID
    assert result.ip_identity is not None
    assert result.ip_identity.classification is IpClassification.METADATA_ENDPOINT
    assert result.ip_identity.collection_target_allowed is False


def test_url_domain_extraction_preserves_psl_scope():
    result = parse_url_identity("https://tenant.github.io/path")
    domain = extract_domain_identity(result)
    assert domain is not None
    assert domain.icann_registrable_domain == "github.io"
    assert domain.private_registrable_domain == "tenant.github.io"
    assert domain.private_scope is False


def test_entity_type_collision_checks():
    domain = parse_domain_identity("example.com")
    url = parse_url_identity("https://example.com/")
    ip = parse_ip_identity("8.8.8.8")
    assert len({domain, url, ip}) == 3
    assert domain.identity_key[0] is EntityType.DOMAIN
    assert url.identity_key[0] is EntityType.URL
    assert ip.identity_key[0] is EntityType.IP
    assert domain != url != ip


# ---------------------------------------------------------------------------
# Certificate identities
# ---------------------------------------------------------------------------


def test_certificate_identity_explicit_fields_no_fabricated_fingerprint():
    cert = CertificateIdentity(
        original="ct-record-42",
        subject_common_name="*.example.com",
        san_entries=("*.example.com", "example.com"),
        wildcard_san=True,
        valid_from=utc_time("2026-01-01T00:00:00Z"),
        valid_until=utc_time("2027-01-01T00:00:00Z"),
        observed_at=utc_time("2026-02-01T00:00:00Z"),
        observation_source=CertificateObservationSource.CT_LOG,
        ct_record_id="ct-record-42",
    )
    assert cert.entity_type is EntityType.CERTIFICATE
    assert cert.fingerprint_sha256 is None
    assert cert.wildcard_san is True
    assert cert.wildcard_san_entries == ("*.example.com",)
    assert cert.validity_interval[0].year == 2026
    assert cert.validity_interval[1].year == 2027
    assert cert.observed_at.year == 2026
    assert cert.tls_handshake_observed is False
    assert cert.ct_record_id == "ct-record-42"


def test_ct_record_and_live_tls_handshake_are_separate_observations():
    ct = CertificateIdentity(
        subject_common_name="example.com", san_entries=("example.com",),
        observation_source=CertificateObservationSource.CT_LOG, ct_record_id="ct-1",
    )
    live = CertificateIdentity(
        subject_common_name="example.com", san_entries=("example.com",),
        observation_source=CertificateObservationSource.LIVE_TLS_HANDSHAKE,
        tls_handshake_observed=True,
    )
    assert ct.identity_key != live.identity_key
    assert live.ct_record_id is None
    assert live.tls_handshake_observed is True
    assert ct != live


def test_certificate_collision_checks():
    a = CertificateIdentity(
        subject_common_name="example.com", fingerprint_sha256="A" * 64,
        san_entries=("example.com",),
    )
    b = CertificateIdentity(
        subject_common_name="example.com", fingerprint_sha256="B" * 64,
        san_entries=("example.com",),
    )
    no_fp = CertificateIdentity(
        subject_common_name="example.com", san_entries=("example.com",),
    )
    assert a.fingerprint_sha256 == "a" * 64
    assert len({a, b, no_fp}) == 3


@pytest.mark.parametrize(
    "kwargs",
    [
        {"fingerprint_sha256": "not-a-sha256"},
        {"wildcard_san": True, "san_entries": ("example.com",)},
        {"wildcard_san": False, "san_entries": ("*.example.com",)},
        {
            "valid_from": utc_time("2027-01-01T00:00:00Z"),
            "valid_until": utc_time("2026-01-01T00:00:00Z"),
        },
        {"observation_source": CertificateObservationSource.CT_LOG},
        {
            "observation_source": CertificateObservationSource.LIVE_TLS_HANDSHAKE,
            "tls_handshake_observed": False,
        },
        {
            "observation_source": CertificateObservationSource.CT_LOG,
            "ct_record_id": "ct-1", "tls_handshake_observed": True,
        },
    ],
)
def test_certificate_rejects_fabricated_or_inconsistent_fields(kwargs):
    with pytest.raises(ValueError):
        CertificateIdentity(**kwargs)


def test_policy_version_is_recorded_on_every_identity():
    assert parse_domain_identity("example.com").policy_version == ident.POLICY_VERSION
    assert parse_url_identity("https://example.com/").policy_version == ident.POLICY_VERSION
    assert parse_ip_identity("8.8.8.8").policy_version == ident.POLICY_VERSION
    assert parse_service_record_identity("_tcp.example.com").policy_version == ident.POLICY_VERSION
    assert CertificateIdentity().policy_version == ident.POLICY_VERSION
