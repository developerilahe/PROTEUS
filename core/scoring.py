"""Pure, deterministic 0-100 scoring with explainable Signal provenance,
accurate lexical/confusable similarity, and strict liveness gating."""
from __future__ import annotations

from .confusables import skeleton
from .lures import RISKY_TLDS, TYPO_TLDS, has_hyphenated_lure, lures_in, tld_of
from .models import Candidate, DnsFacts, Finding, Signal
from .normalize import brand_in_subdomain_only, has_mixed_script, normalize, to_ascii
from .similarity import damerau_levenshtein

SIMILARITY_CAP = 40
LURE_CAP = 20
INFRA_CAP = 40

_MUTATION_LABELS: dict[str, str] = {
    "homoglyph_sub": "Homoglyph substitution",
    "omission": "Character omission",
    "transposition": "Character transposition",
    "duplication": "Character duplication",
    "qwerty_sub": "Keyboard-adjacent substitution",
    "insertion": "Character insertion",
    "brand_lure": "Brand + lure concatenation",
    "lure_brand": "Lure + brand concatenation",
    "brandlure": "Brand/lure concatenation",
    "lurebrand": "Lure/brand concatenation",
    "risky_tld": "Risky TLD swap",
    "typo_tld": "Typo TLD swap",
    "dot_omission": "Dot omission",
    "subdomain_abuse": "Subdomain impersonation",
}


def _sig(key: str, label: str, points: int, evidence: str = "") -> Signal:
    return Signal(key=key, label=label, points=points, evidence=evidence)


def _cap(signals: list[Signal], cap: int) -> list[Signal]:
    out: list[Signal] = []
    total = 0
    for s in signals:
        if total + s.points <= cap:
            out.append(s)
            total += s.points
    return out


def _brand_label(brand: str) -> str:
    return normalize(brand).split(".")[0]


def compute_similarity_pct(brand_label: str, reg_label: str) -> int:
    if not reg_label:
        return 0
    if reg_label == brand_label:
        return 100
    brand_sk = skeleton(brand_label)
    reg_sk = skeleton(reg_label)
    if reg_sk == brand_sk and reg_label != brand_label:
        return 96
    if brand_sk and brand_sk in reg_sk:
        extra = max(0, len(reg_sk) - len(brand_sk))
        return max(70, 100 - 2 * extra)
    dist = damerau_levenshtein(brand_label, reg_label)
    ratio = 1.0 - dist / max(len(brand_label), len(reg_label))
    return max(0, min(100, round(ratio * 100)))


def _similarity_signals(brand: str, candidate: Candidate) -> list[Signal]:
    out: list[Signal] = []
    brand_label = _brand_label(brand)
    brand_sk = skeleton(brand_label)
    reg = candidate.registrable.lower()
    reg_label = reg.split(".")[0]
    reg_label_sk = skeleton(reg_label)

    if brand_in_subdomain_only(brand_label, candidate.domain):
        out.append(_sig("brand_in_subdomain_only", "Brand appears only in subdomain, not eTLD+1", 20,
                        evidence=f"eTLD+1={candidate.registrable}"))
    elif reg_label_sk == brand_sk and reg_label != brand_label:
        out.append(_sig("homoglyph_clone", "Skeleton-identical clone (different codepoints)", 25,
                        evidence=f"'{reg_label}' folds to '{reg_label_sk}'"))
    elif reg_label == brand_label and reg != normalize(brand):
        out.append(_sig("tld_swap_same_label", "Brand label reused on different TLD", 20,
                        evidence=f"eTLD+1={candidate.registrable}"))
    else:
        dist = damerau_levenshtein(brand_label, reg_label)
        if dist == 1:
            out.append(_sig("typosquat_distance_1", "Edit distance 1 from brand", 20, evidence="distance=1"))
        elif dist == 2:
            out.append(_sig("typosquat_distance_2", "Edit distance 2 from brand", 12, evidence="distance=2"))
        elif brand_label in reg:
            out.append(_sig("brand_in_registrable", "Brand embedded inside registrable domain", 20,
                            evidence=f"'{brand_label}' in '{reg}'"))

    if has_mixed_script(reg):
        out.append(_sig("mixed_script", "Mixed-script label (Latin + Cyrillic/Greek)", 5,
                        evidence=f"scripts in '{reg}'"))
    if any(lbl.startswith("xn--") for lbl in to_ascii(candidate.registrable).split(".")):
        out.append(_sig("punycode_label", "Punycode (xn--) label present", 3,
                        evidence=candidate.ascii_form or candidate.domain))
    return _cap(out, SIMILARITY_CAP)


def _lure_signals(candidate: Candidate) -> list[Signal]:
    out: list[Signal] = []
    lures = lures_in(candidate.registrable)
    if lures:
        out.append(_sig("lure_present", "Brand-lure token present", 15, evidence=", ".join(lures)))
        for extra in lures[1:2]:
            out.append(_sig(f"lure_extra_{extra}", f"Additional lure '{extra}'", 3))
    if has_hyphenated_lure(candidate.registrable):
        out.append(_sig("hyphenated_lure", "Hyphenated lure construction", 2))
    return _cap(out, LURE_CAP)


def _infra_signals(facts: DnsFacts | None, candidate: Candidate) -> list[Signal]:
    out: list[Signal] = []
    if facts is not None:
        if facts.a_records or facts.aaaa_records:
            out.append(_sig("a_record", "Live DNS (A/AAAA present)", 10,
                            evidence=", ".join((*facts.a_records, *facts.aaaa_records)[:2])))
        if facts.mx_records:
            out.append(_sig("mx_present", "Mail-enabled (MX present)", 10,
                            evidence=", ".join(facts.mx_records[:2])))
        if not facts.spf:
            out.append(_sig("spf_absent", "SPF record absent or weak", 4))
        if not facts.dmarc:
            out.append(_sig("dmarc_absent", "DMARC record absent", 4))
        if facts.created_days_ago is not None:
            if facts.created_days_ago < 30:
                out.append(_sig("fresh_domain", f"Registered {facts.created_days_ago} days ago", 8))
            elif facts.created_days_ago < 90:
                out.append(_sig("recent_domain", f"Registered {facts.created_days_ago} days ago", 5))
    tld = tld_of(candidate.registrable)
    if tld in RISKY_TLDS or tld in TYPO_TLDS:
        out.append(_sig("risky_tld", f"Risky/typo TLD .{tld}", 4))
    return _cap(out, INFRA_CAP)


def _tier(score: int, facts: DnsFacts | None, brand: str, candidate: Candidate) -> str:
    live = bool(facts and facts.is_live)
    if live and score >= 75:
        return "CRITICAL"
    if live and score >= 55:
        return "HIGH"
    if score >= 35:
        return "WATCH"
    if facts is None and skeleton(candidate.registrable) == skeleton(_brand_label(brand)):
        return "WATCH"
    return "LOW"


def _mutation_type(candidate: Candidate) -> str:
    return _MUTATION_LABELS.get(candidate.rule, candidate.family.replace("_", " ").title())


def analyze_candidate(
    brand: str,
    candidate: Candidate,
    facts: DnsFacts | None,
    allowlist: set[str] | frozenset[str] | None = None,
) -> Finding | None:
    brand_norm = normalize(brand)
    if candidate.registrable.lower() == brand_norm:
        return None
    if allowlist and candidate.registrable.lower() in {a.lower() for a in allowlist}:
        return None

    signals = tuple(
        _similarity_signals(brand, candidate)
        + _lure_signals(candidate)
        + _infra_signals(facts, candidate)
    )
    if not signals:
        return None

    brand_label = _brand_label(brand)
    reg_label = candidate.registrable.lower().split(".")[0]
    similarity_pct = compute_similarity_pct(brand_label, reg_label)

    total = sum(s.points for s in signals)
    tier = _tier(total, facts, brand, candidate)
    return Finding(
        brand=brand,
        candidate=candidate,
        facts=facts,
        signals=signals,
        tier=tier,
        similarity_pct=similarity_pct,
        mutation_type=_mutation_type(candidate),
    )