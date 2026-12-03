"""Brand-keyword and similarity filtering with shared-infrastructure safeguards.

The filter answers one question only: *does this observed hostname look related
to the requested brand?* It does not answer whether the hostname is malicious.
Flags make high-ambiguity associations explicit instead of silently promoting
them to findings.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Sequence
from urllib.parse import urlsplit

import idna

from core.confusables import skeleton
from core.identity import parse_domain_identity
from core.normalize import is_valid_domain, normalize, registrable_domain as legacy_registrable, to_ascii
from core.similarity import similarity_ratio

from .models import MatchResult, Query

# Multi-tenant / shared-hosting suffixes. A brand label on one of these hosts is
# often a legitimate tenant, so it is never enough for a malicious association.
SHARED_HOSTING_SUFFIXES: frozenset[str] = frozenset({
    # Developer / static hosting
    "pages.dev", "workers.dev", "github.io", "gitlab.io", "bitbucket.io",
    "netlify.app", "vercel.app", "web.app", "firebaseapp.com",
    "azurewebsites.net", "cloudfront.net", "herokuapp.com", "onrender.com",
    "fly.dev", "railway.app", "surge.sh", "repl.co", "glitch.me",
    "s3.amazonaws.com", "r2.dev", "translate.goog", "googleusercontent.com",
    "ipfs.io", "dweb.link", "notion.site", "carrd.co", "webflow.io",
    "readthedocs.io", "gitbook.io",
    # Blog / publishing / social
    "blogspot.com", "blogspot.co.uk", "blogspot.de", "blogspot.dk",
    "blogspot.fr", "blogspot.it", "blogspot.es", "blogspot.ru",
    "blogspot.com.au", "blogspot.ca", "blogspot.ch", "blogspot.jp",
    "blogspot.kr", "blogspot.tw", "blogspot.hk", "blogspot.sg",
    "blogspot.in", "blogspot.ae", "blogspot.com.tr", "blogspot.pt",
    "wordpress.com", "tumblr.com", "medium.com", "substack.com",
    # Dynamic DNS / no-IP style
    "duckdns.org", "ddns.net", "no-ip.org", "hopto.org", "zapto.org",
    "sytes.net", "myftp.org", "3utilities.com", "dynu.net",
    # SaaS tenant surfaces
    "sharepoint.com", "wixsite.com", "weebly.com", "myshopify.com",
    "zendesk.com", "freshdesk.com", "helpscoutdocs.com",
})

# RFC 2606 / RFC 6761 special-use names and the reserved ``example`` family
# that caused a false association during CP9.2E.
RESERVED_REGISTRABLES: frozenset[str] = frozenset({
    "example.com", "example.net", "example.org", "example.edu",
})
RESERVED_SUFFIXES: tuple[str, ...] = (".test", ".invalid", ".localhost", ".local", ".example")

_TOKEN_SEPARATORS = re.compile(r"[^a-z0-9]+")
_CONFUSABLE_CHARS = re.compile(r"[^\x00-\x7f]")


def url_host(value: str) -> str:
    """Extract a hostname from a URL or schemeless host value."""
    text = (value or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = "http://" + text
    try:
        host = urlsplit(text).hostname or ""
    except ValueError:
        return ""
    return host.rstrip(".").lower()


def normalize_host(value: str) -> str:
    """Return a validated lower-case IDNA hostname, or an empty string."""
    host = url_host(value).strip().removeprefix("*.").rstrip(".")
    if not host or "*" in host or "." not in host:
        return ""
    try:
        ascii_host = idna.encode(host, uts46=True, std3_rules=True).decode("ascii").lower()
    except (idna.IDNAError, UnicodeError):
        return ""
    if not is_valid_domain(ascii_host):
        return ""
    return ascii_host


def psl_registrable(host: str) -> str:
    """Registrable domain using the vendored authoritative PSL (ICANN scope).

    Falls back to PROTEUS's practical suffix list only if the PSL cannot parse
    the host. This avoids absurd eTLD+1 values such as ``com.by``.
    """
    identity = parse_domain_identity(host, private=True)
    return (
        identity.icann_registrable_domain
        or identity.private_registrable_domain
        or legacy_registrable(host)
    )


def psl_suffix(host: str) -> str:
    """Public suffix in private scope (e.g. ``pages.dev`` for a tenant host)."""
    return parse_domain_identity(host, private=True).public_suffix or ""


def _compact(value: str) -> str:
    return _TOKEN_SEPARATORS.sub("", value.casefold())


def _token_variants(token: str) -> tuple[str, ...]:
    raw = normalize(token).strip().strip(".")
    if not raw:
        return ()
    compact = _compact(raw)
    variants = {raw.casefold(), compact}
    if " " in raw or "-" in raw or "_" in raw:
        variants.add(raw.replace(" ", "-").casefold())
        variants.add(raw.replace(" ", "").casefold())
    return tuple(sorted(item for item in variants if item))


def derive_query(
    value: str,
    *,
    aliases: Iterable[str] = (),
    owned_domains: Iterable[str] = (),
) -> Query:
    """Build a query from a brand keyword or a legitimate domain."""
    raw = (value or "").strip()
    if not raw:
        raise ValueError("brand keyword or domain is required")

    domain_candidate = normalize_host(raw)
    official_domain: str | None = None
    official_registrable: str | None = None
    if domain_candidate:
        official_domain = domain_candidate
        official_registrable = psl_registrable(domain_candidate)
        brand_label = to_ascii(official_registrable).split(".")[0].casefold()
        input_value = official_domain
    else:
        # A bare keyword may contain spaces. Keep the compact form as the
        # primary brand label; the original variants remain searchable aliases.
        compact = _compact(raw)
        if not compact or len(compact) < 2:
            raise ValueError("brand keyword is too short or invalid")
        brand_label = compact
        input_value = raw

    owned: list[str] = []
    if official_registrable:
        owned.append(official_registrable)
    for item in owned_domains:
        candidate = normalize_host(item)
        if not candidate:
            raise ValueError(f"invalid owned domain: {item!r}")
        owned.append(psl_registrable(candidate))

    alias_tokens: list[str] = []
    for item in aliases:
        alias_tokens.extend(_token_variants(item))
    tokens = {brand_label, *_token_variants(brand_label), *alias_tokens}
    tokens.discard("")

    return Query(
        input_value=input_value,
        official_domain=official_domain,
        official_registrable=official_registrable,
        brand_label=brand_label,
        brand_tokens=tuple(sorted(tokens)),
        owned_domains=tuple(sorted(set(owned))),
        aliases=tuple(sorted(set(alias_tokens))),
    )


def _contains_token(label: str, token: str) -> tuple[bool, bool]:
    """Return (boundary match, substring match) for one label/token pair."""
    if not token:
        return False, False
    boundary = bool(re.search(r"(^|[-_.])" + re.escape(token) + r"($|[-_.])", label))
    return boundary, token in label


def _is_reserved(registrable: str) -> bool:
    return registrable in RESERVED_REGISTRABLES or registrable.endswith(RESERVED_SUFFIXES)


def _is_shared_hosting(registrable: str) -> bool:
    return registrable in SHARED_HOSTING_SUFFIXES


def candidate_match(
    domain: str,
    query: Query,
    *,
    similarity_threshold: float = 0.72,
    include_subdomain_brand: bool = True,
) -> MatchResult:
    """Evaluate one observed hostname against the requested brand.

    ``matched=False`` with flags ``owned``/``invalid`` lets the pipeline count
    exclusions without losing provider coverage statistics.
    """
    if not 0.0 <= similarity_threshold <= 1.0:
        raise ValueError("similarity_threshold must be between 0 and 1")

    host = normalize_host(domain)
    if not host:
        return MatchResult(False, "NONE", None, "invalid hostname", 0.0, ("invalid",))

    reg = psl_registrable(host)
    suffix = psl_suffix(host)
    if query.official_registrable and reg in query.owned_domains:
        return MatchResult(
            False, "STRONG", None, "owned/official registrable", 1.0, ("owned",),
            reserved_name=_is_reserved(reg),
        )

    labels = reg.split(".")
    label = labels[0].casefold()
    subdomain_labels = [
        item.casefold() for item in host.split(".")[:-len(labels)]
        if item
    ]

    reserved = _is_reserved(reg)
    shared = _is_shared_hosting(reg) or _is_shared_hosting(suffix)
    sibling = bool(
        query.official_registrable
        and label == query.brand_label
        and reg != query.official_registrable
    )

    flags: list[str] = []
    if reserved:
        flags.append("reserved_name")
    if shared:
        flags.append("shared_hosting")
    if sibling:
        flags.append("sibling_tld")

    best: tuple[int, str, float, str, str] | None = None  # rank, strength, sim, token, reason
    for token in query.brand_tokens:
        boundary, substring = _contains_token(label, token)
        token_skeleton = skeleton(token, aggressive=False)
        label_skeleton = skeleton(label, aggressive=False)
        sim = max(
            similarity_ratio(label, token),
            similarity_ratio(label_skeleton, token_skeleton),
        )
        skeleton_contains = bool(token_skeleton and token_skeleton in label_skeleton)

        if label == token:
            candidate = (3, "STRONG", 1.0, token, "registrable label equals brand token")
        elif boundary:
            candidate = (3, "STRONG", max(sim, 0.95), token, "brand token at label boundary")
        elif skeleton_contains and abs(len(label_skeleton) - len(token_skeleton)) <= 2:
            candidate = (2, "MODERATE", max(sim, 0.88), token, "confusable skeleton contains brand")
        elif sim >= 0.82:
            candidate = (2, "MODERATE", sim, token, "high lexical similarity")
        elif sim >= similarity_threshold:
            candidate = (1, "WEAK", sim, token, "lexical similarity above threshold")
        elif substring:
            candidate = (1, "WEAK", sim, token, "brand substring inside label")
        else:
            continue
        if best is None or candidate[0] > best[0] or (
            candidate[0] == best[0] and candidate[2] > best[2]
        ):
            best = candidate

    brand_in_subdomain = any(
        _contains_token(sub, token)[1]
        for sub in subdomain_labels
        for token in query.brand_tokens
    )
    if best is None:
        if not brand_in_subdomain:
            return MatchResult(
                False, "NONE", None, "no brand token or similarity match", 0.0,
                tuple(flags), reserved_name=reserved, shared_hosting=shared,
                sibling_of_official=sibling,
            )
        if not include_subdomain_brand:
            return MatchResult(
                False, "NONE", None, "brand only in subdomain (excluded by policy)",
                0.0, tuple(flags + ["brand_in_subdomain"]),
                brand_in_subdomain=True, reserved_name=reserved, shared_hosting=shared,
                sibling_of_official=sibling,
            )
        best = (1, "WEAK", 0.0, None, "brand token appears only in subdomain")
        flags.append("brand_in_subdomain")

    rank, strength, sim, token, reason = best
    if _CONFUSABLE_CHARS.search(label):
        flags.append("unicode_label")
    if strength == "WEAK":
        flags.append("weak_lexical_match")
    if token is not None and label != token:
        flags.append("brand_composite_label")
    requires_review = bool(
        brand_in_subdomain
        or shared
        or sibling
        or strength != "STRONG"
        or (token is not None and label != token)
    )

    return MatchResult(
        matched=True,
        strength=strength,
        matched_token=token,
        reason=reason,
        similarity=float(sim),
        flags=tuple(sorted(set(flags))),
        brand_in_subdomain=brand_in_subdomain,
        shared_hosting=shared,
        reserved_name=reserved,
        sibling_of_official=sibling,
        requires_content_review=requires_review,
    )


def get_brand_tokens(query: Query) -> Sequence[str]:
    """Expose tokens for report/debug output without exposing internals."""
    return query.brand_tokens
