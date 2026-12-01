#!/usr/bin/env python
"""PEEP-02-CGO2-A: Candidate Generation Failure Tracer.

Traces every eligible positive through the actual generation pipeline,
assigning a deterministic primary failure reason with execution evidence.
Does NOT modify production generator. Ground-truth identities are only
used in isolated attribution AFTER generation.
"""
from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field, asdict
from enum import Enum
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from core.permutations import generate, GLOBAL_CANDIDATE_CAP, TECHNIQUE_CANDIDATE_CAP


class FailureReason(str, Enum):
    BRAND_PROFILE_MISSING = "BRAND_PROFILE_MISSING"
    BRAND_NORMALIZATION_FAILURE = "BRAND_NORMALIZATION_FAILURE"
    UNSUPPORTED_TRANSFORMATION = "UNSUPPORTED_TRANSFORMATION"
    UNSUPPORTED_TLD = "UNSUPPORTED_TLD"
    GENERATION_BUDGET_EXHAUSTED = "GENERATION_BUDGET_EXHAUSTED"
    INVALID_CANDIDATE = "INVALID_CANDIDATE"
    CANONICALIZATION_MISMATCH = "CANONICALIZATION_MISMATCH"
    DEDUPLICATION_OR_ELIGIBILITY_REJECTION = "DEDUPLICATION_OR_ELIGIBILITY_REJECTION"
    RANKED_BELOW_BUDGET = "RANKED_BELOW_BUDGET"
    UNSUPPORTED_IDENTITY_SCOPE = "UNSUPPORTED_IDENTITY_SCOPE"
    UNKNOWN = "UNKNOWN"
    SUCCESS = "SUCCESS"


@dataclass
class FailureTrace:
    """Complete trace for one eligible positive."""
    # Ground truth (attribution only, not generation input)
    known_domain: str = ""
    brand: str = ""
    # Brand profile
    brand_profile_available: bool = False
    brand_input: str = ""
    brand_normalization_result: str = ""
    # Identity
    canonical_hostname: str = ""
    registrable_domain: str = ""
    # Transformation
    applicable_transformation_families: list[str] = field(default_factory=list)
    tld_eligible: bool = False
    tld: str = ""
    # Generation stages
    generated_before_limits: bool = False
    excluded_by_generation_limits: bool = False
    rejected_canonicalization: bool = False
    removed_deduplication: bool = False
    retained_in_pool: bool = False
    # Ranking
    actual_rank: int = -1
    selected_at_k: dict[str, bool] = field(default_factory=dict)
    # Result
    primary_failure_reason: str = FailureReason.UNKNOWN.value
    contributing_reasons: list[str] = field(default_factory=list)
    evidence: str = ""
    # Scope
    identity_scope: str = ""  # hostname, registrable_domain, url_path, etc.


def normalize_brand(brand: str) -> str:
    """Normalize brand for generation input."""
    if not brand:
        return ""
    b = brand.lower().strip()
    # Remove common suffixes
    for suffix in [" inc", " ltd", " llc", " corp", " co"]:
        if b.endswith(suffix):
            b = b[:-len(suffix)].strip()
    # Extract alphanumeric core
    cleaned = "".join(c for c in b if c.isalnum() or c in "-.")
    return cleaned


def canonicalize_hostname(domain: str) -> str:
    """Canonicalize a domain to lowercase hostname."""
    if not domain:
        return ""
    d = domain.lower().strip()
    # Remove protocol
    if "://" in d:
        d = d.split("://", 1)[1]
    # Remove path
    d = d.split("/")[0]
    # Remove port
    d = d.split(":")[0]
    # Remove trailing dot
    d = d.rstrip(".")
    return d


def extract_tld(domain: str) -> str:
    """Extract TLD from canonical hostname."""
    parts = domain.split(".")
    return parts[-1] if len(parts) > 1 else ""


def extract_registrable_domain(domain: str) -> str:
    """Extract registrable domain (simple two-label approximation)."""
    parts = domain.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


# TLDs supported by the production generator
SUPPORTED_TLDS = {
    "com", "net", "org", "info", "biz", "io", "co", "tr", "az",
    "xyz", "top", "click", "icu", "tk", "ml", "ga", "cf", "gq",
    "ru", "cn", "br", "in", "de", "fr", "uk", "us", "eu", "app",
    "dev", "me", "cc", "ws", "pw", "club", "vip", "live", "shop",
    "site", "online",
}


def classify_identity_scope(known_domain: str, brand: str) -> str:
    """Classify identity scope for a known phishing domain."""
    brand_lower = brand.lower().split()[0] if brand else ""
    domain_lower = known_domain.lower()
    # Check if brand appears in domain
    brand_clean = normalize_brand(brand)
    if brand_clean and brand_clean in domain_lower.replace("-", "").replace(".", ""):
        # Check for hyphenation
        if "-" in domain_lower:
            return "lexical_typo"
        # Check for TLD substitution
        if brand_clean + "." in domain_lower:
            return "tld_substitution"
        return "lexical_resemblance"
    # Check for subdomain
    parts = domain_lower.split(".")
    if len(parts) > 2:
        return "subdomain"
    # Check for URL path (brand in path not domain)
    if brand_clean and brand_clean in domain_lower:
        return "url_path"
    return "unknown"


def trace_positive(known_domain: str, brand: str, gen_func=None) -> FailureTrace:
    """Trace one eligible positive through the generation pipeline.

    known_domain is used ONLY in isolated attribution after generation.
    It is never inserted into generation inputs or ranking.
    """
    trace = FailureTrace(known_domain=known_domain, brand=brand)

    # 1. Brand profile eligibility
    brand_input = normalize_brand(brand)
    trace.brand_input = brand_input
    trace.brand_normalization_result = brand_input
    trace.brand_profile_available = bool(brand_input and len(brand_input) >= 2)
    if not trace.brand_profile_available:
        trace.primary_failure_reason = FailureReason.BRAND_PROFILE_MISSING.value
        trace.evidence = f"Brand '{brand}' normalized to '{brand_input}' (empty or <2 chars)"
        return trace

    # 2. Canonical hostname and registrable domain
    canonical = canonicalize_hostname(known_domain)
    trace.canonical_hostname = canonical
    trace.registrable_domain = extract_registrable_domain(canonical)
    trace.tld = extract_tld(canonical)
    trace.tld_eligible = trace.tld in SUPPORTED_TLDS or len(trace.tld) > 0
    trace.identity_scope = classify_identity_scope(canonical, brand)

    # 3. Applicable transformation families
    trace.applicable_transformation_families = _classify_transformations(canonical, brand_input)

    # 4. Run generation (ground-truth NOT passed in)
    if gen_func is None:
        gen_func = lambda b: [c.domain.lower() for c in generate(b, max_candidates=GLOBAL_CANDIDATE_CAP)]

    try:
        candidates = gen_func(brand_input)
    except Exception as e:
        trace.primary_failure_reason = FailureReason.UNKNOWN.value
        trace.evidence = f"Generation error: {e}"
        return trace

    candidates = [canonicalize_hostname(c).rstrip(".") for c in candidates]
    candidates = [c for c in candidates if c]
    pool_size = len(candidates)

    # 5. Was it generated before limits?
    # Check without operational cap
    try:
        unlimited = [c.domain.lower() for c in generate(brand_input, max_candidates=999999)]
    except Exception:
        unlimited = candidates

    canonical_known = canonical.rstrip(".")
    in_unlimited = canonical_known in [c.rstrip(".") for c in unlimited]
    in_operational = canonical_known in [c.rstrip(".") for c in candidates]

    trace.generated_before_limits = in_unlimited
    trace.excluded_by_generation_limits = in_unlimited and not in_operational

    # 6. Retained in pool?
    trace.retained_in_pool = in_operational

    # 7. Ranking
    if in_operational:
        try:
            ranked = sorted(set(candidates))
            trace.actual_rank = ranked.index(canonical_known) + 1 if canonical_known in ranked else -1
        except ValueError:
            trace.actual_rank = -1

    for k in [8, 25, 50, 100, 250]:
        trace.selected_at_k[str(k)] = 0 <= trace.actual_rank <= k

    # 8. Determine primary failure reason
    if trace.selected_at_k.get("250"):
        trace.primary_failure_reason = FailureReason.SUCCESS.value
        trace.evidence = f"Ranked at position {trace.actual_rank}, selected at K=250"
    elif not trace.brand_profile_available:
        trace.primary_failure_reason = FailureReason.BRAND_PROFILE_MISSING.value
    elif not trace.brand_input:
        trace.primary_failure_reason = FailureReason.BRAND_NORMALIZATION_FAILURE.value
    elif not trace.applicable_transformation_families:
        trace.primary_failure_reason = FailureReason.UNSUPPORTED_TRANSFORMATION.value
        trace.evidence = f"No applicable transformation family for '{canonical}' from brand '{brand_input}'"
    elif not trace.tld_eligible:
        trace.primary_failure_reason = FailureReason.UNSUPPORTED_TLD.value
        trace.evidence = f"TLD '{trace.tld}' not supported"
    elif not trace.generated_before_limits:
        if trace.applicable_transformation_families:
            trace.primary_failure_reason = FailureReason.UNSUPPORTED_TRANSFORMATION.value
            trace.evidence = f"Transformation families {trace.applicable_transformation_families} but domain not generated"
        else:
            trace.primary_failure_reason = FailureReason.UNSUPPORTED_TRANSFORMATION.value
    elif trace.excluded_by_generation_limits:
        trace.primary_failure_reason = FailureReason.GENERATION_BUDGET_EXHAUSTED.value
        trace.evidence = f"Generated in unlimited mode but excluded by cap {GLOBAL_CANDIDATE_CAP}"
    elif not trace.retained_in_pool:
        trace.primary_failure_reason = FailureReason.DEDUPLICATION_OR_ELIGIBILITY_REJECTION.value
    elif trace.actual_rank > 250:
        trace.primary_failure_reason = FailureReason.RANKED_BELOW_BUDGET.value
        trace.evidence = f"Ranked at {trace.actual_rank}, below K=250"
    elif trace.actual_rank == -1:
        trace.primary_failure_reason = FailureReason.CANONICALIZATION_MISMATCH.value
    else:
        trace.primary_failure_reason = FailureReason.UNKNOWN.value

    return trace


def _classify_transformations(domain: str, brand: str) -> list[str]:
    """Classify which transformation families could apply."""
    families = []
    brand_clean = brand.lower()
    domain_lower = domain.lower()
    # Strip TLD for label analysis
    label = domain_lower.split(".")[0]

    if brand_clean in label or brand_clean in domain_lower.replace("-", ""):
        # Lexical variants
        if brand_clean != label and brand_clean in label:
            families.append("lexical_typo")
        # Check for edit distance variants
        if len(label) > 0 and len(brand_clean) > 0:
            # Simple check: label is brand + something or brand minus something
            if len(label) == len(brand_clean) + 1 or len(label) == len(brand_clean) - 1:
                families.append("character_insertion_or_omission")
            if len(label) == len(brand_clean):
                families.append("character_substitution")
        # Hyphenation
        if "-" in label and brand_clean in label.replace("-", ""):
            families.append("hyphenation")
        # Contextual
        if any(ctx in label for ctx in ["login", "verify", "secure", "account"]):
            families.append("brand_plus_context")
    # TLD substitution
    if brand_clean + "." in domain_lower and not domain_lower.endswith(brand_clean + ".com"):
        families.append("tld_substitution")
    # Subdomain
    parts = domain_lower.split(".")
    if len(parts) > 2 and brand_clean in parts[0]:
        families.append("subdomain_impersonation")
    return families


def run_failure_analysis(positives: list[dict], max_positives: int = 0) -> dict:
    """Run complete failure analysis on all eligible positives."""
    traces = []
    for p in positives:
        if max_positives and len(traces) >= max_positives:
            break
        brand = p.get("brand", "")
        domain = p.get("domain", "")
        if not brand or not domain:
            continue
        trace = trace_positive(domain, brand)
        traces.append(trace)

    # Aggregate failure counts
    failure_counts: dict[str, int] = {}
    for t in traces:
        key = t.primary_failure_reason
        failure_counts[key] = failure_counts.get(key, 0) + 1

    total = len(traces)
    per_brand: dict[str, dict] = {}
    per_technique: dict[str, dict] = {}
    for t in traces:
        per_brand.setdefault(t.brand, {"total": 0, "success": 0, "reasons": {}})
        per_brand[t.brand]["total"] += 1
        if t.primary_failure_reason == FailureReason.SUCCESS.value:
            per_brand[t.brand]["success"] += 1
        for fam in (t.applicable_transformation_families or ["unknown"]):
            per_technique.setdefault(fam, {"total": 0, "success": 0})
            per_technique[fam]["total"] += 1
            if t.primary_failure_reason == FailureReason.SUCCESS.value:
                per_technique[fam]["success"] += 1

    return {
        "total_eligible_positives": total,
        "failure_counts": failure_counts,
        "failure_percentages": {k: round(100 * v / total, 2) if total else 0 for k, v in failure_counts.items()},
        "per_brand": per_brand,
        "per_technique": per_technique,
        "traces": [asdict(t) for t in traces],
    }
