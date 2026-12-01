"""Benchmark-only experimental candidate generator.

Nothing here is imported by application runtime. The module reuses production
validation and deduplication but adds bounded transformations that do not exist
in `core.permutations`. Every technique has an explicit cap and provenance.

The fixed TLD and token lists are generic (commonly observed gTLD/ccTLD values
and credential/shipping vocabulary), not derived from malicious dataset labels.
Their overlap with the 44-case diagnostic cohort is expected and is reported as
cohort-specific tuning, not evidence of generalization.
"""
from __future__ import annotations

from core import permutations as production
from core.discovery.deduplication import deduplicate_candidates
from core.discovery.similarity import rank_candidates
from core.models import Candidate
from core.normalize import is_valid_domain

TECHNIQUES = {
    "exp_tld_swap": ("tld", 60, 60),
    "exp_letter_substitution": ("typo", 60, 200),
    "exp_adjacent_affix": ("keyword", 55, 250),
    "exp_token_composition": ("keyword", 58, 250),
    "exp_composed_tld": ("hybrid", 55, 250),
}

EXPERIMENTAL_TLDS: tuple[str, ...] = tuple(sorted({
    *production.RISKY_TLDS,
    *production.TYPO_TLDS,
    "com", "net", "org", "info", "biz", "io", "co", "ai", "app", "dev",
    "me", "tv", "us", "cc", "cn", "de", "es", "fr", "it", "jp", "uk",
    "au", "ca", "in", "br", "ru", "ua", "top", "xyz", "site", "online",
    "tech", "store", "vip", "plus", "fit", "bond", "services", "live",
    "icu", "buzz", "shop", "club", "space", "work", "website", "link",
    "click", "cam",
}))
COMPOSE_TLDS: tuple[str, ...] = ("com", "net", "org", "io", "co", "cc", "cn", "fr", "top", "xyz")

# Generic keyboard/OCR-style neighbours. Letter-only alternatives; digit
# substitutions remain the production technique and are not duplicated.
LETTER_NEIGHBORS: dict[str, tuple[str, ...]] = {
    "a": ("e", "o", "r", "s"), "b": ("d", "h", "n", "v"),
    "c": ("e", "o", "s", "x"), "d": ("a", "b", "f", "l"),
    "e": ("a", "c", "r", "t"), "f": ("d", "g", "p", "t"),
    "g": ("f", "h", "q", "y"), "h": ("b", "g", "k", "n"),
    "i": ("j", "l", "o", "t"), "j": ("i", "k", "m", "n"),
    "k": ("h", "i", "l", "m"), "l": ("a", "d", "i", "k", "o", "s", "t"),
    "m": ("j", "k", "n", "w"), "n": ("h", "j", "m", "u"),
    "o": ("a", "c", "e", "i", "l", "p", "s", "u"),
    "p": ("f", "l", "o", "r"), "q": ("c", "g", "o", "p"),
    "r": ("e", "f", "n", "p", "t"), "s": ("a", "c", "e", "l", "o", "t"),
    "t": ("e", "f", "i", "l", "r", "s"), "u": ("i", "m", "n", "o", "v"),
    "v": ("b", "c", "u", "w"), "w": ("m", "u", "v", "a"),
    "x": ("c", "s", "z"), "y": ("g", "u", "v"), "z": ("s", "x"),
}
AFFIX_CHARS: tuple[str, ...] = tuple("abcdefghijklmnopqrstuvwxyz0123456789")
EXPERIMENTAL_TOKENS: tuple[str, ...] = (
    "se", "ca", "uk", "de", "fr", "au", "nz", "en", "nft", "crypto",
    "pay", "track", "secure", "verify", "wallet",
)


def _emit(label: str, tld: str, technique: str, rule: str, **prov: str) -> Candidate:
    family, weight, _ = TECHNIQUES[technique]
    provenance = {
        "source": "experimental-permutation",
        "technique": technique,
        "rule": rule,
        **{key: str(value) for key, value in prov.items()},
    }
    return Candidate(
        domain=f"{label}.{tld}",
        ascii_form=f"{label}.{tld}",
        registrable=f"{label}.{tld}",
        family=family,
        rule=rule,
        technique=technique,
        importance="Medium",
        weight=weight,
        provenance=tuple(sorted(provenance.items())),
    )


def _tld_swaps(label: str, tld: str) -> list[Candidate]:
    return [
        _emit(label, alt, "exp_tld_swap", "swap_tld", from_tld=tld, to_tld=alt)
        for alt in EXPERIMENTAL_TLDS if alt != tld
    ]


def _letter_substitutions(label: str, tld: str) -> list[Candidate]:
    out: list[Candidate] = []
    for index, char in enumerate(label):
        for neighbour in LETTER_NEIGHBORS.get(char, ()):
            out.append(_emit(
                label[:index] + neighbour + label[index + 1:], tld,
                "exp_letter_substitution", "letter_to_neighbour",
                index=str(index), from_char=char, to_char=neighbour,
            ))
    return out


def _adjacent_affixes(label: str, tld: str) -> list[Candidate]:
    out: list[Candidate] = []
    for char in AFFIX_CHARS:
        out.append(_emit(label + char, tld, "exp_adjacent_affix",
                         "append_char", to_char=char))
        out.append(_emit(char + label, tld, "exp_adjacent_affix",
                         "prepend_char", to_char=char))
    return out


def _token_composition(label: str, tld: str) -> list[Candidate]:
    out: list[Candidate] = []
    for token in EXPERIMENTAL_TOKENS:
        for host in (f"{label}-{token}", f"{token}-{label}", f"{label}{token}"):
            out.append(_emit(host, tld, "exp_token_composition",
                             "brand_plus_token", token=token))
    return out


def _composed_tlds(label: str, tld: str) -> list[Candidate]:
    """Bounded composition of mutations with a fixed alternate-TLD set."""
    out: list[Candidate] = []
    for alternate in COMPOSE_TLDS:
        if alternate == tld:
            continue
        for emit in (_letter_substitutions, _adjacent_affixes, _token_composition):
            for candidate in emit(label, alternate):
                out.append(replace_technique(
                    candidate, "exp_composed_tld",
                    base_technique=emit.__name__, to_tld=alternate,
                ))
    return out


def replace_technique(candidate: Candidate, technique: str, **prov: str) -> Candidate:
    """Re-label an experimental candidate with a new technique and provenance."""
    family, weight, _ = TECHNIQUES[technique]
    provenance = dict(candidate.provenance_dict)
    provenance.update({"technique": technique, **{k: str(v) for k, v in prov.items()}})
    return Candidate(
        domain=candidate.domain, ascii_form=candidate.ascii_form,
        registrable=candidate.registrable, family=family,
        rule=candidate.rule, technique=technique, importance="Medium",
        weight=weight, provenance=tuple(sorted(provenance.items())),
    )


def generate_experimental(
    brand: str,
    max_candidates: int = production.GLOBAL_CANDIDATE_CAP,
    *,
    rank_by_similarity: bool = True,
) -> list[Candidate]:
    """Deterministic bounded experimental candidate generation."""
    label, tld = production._base_brand(brand)
    if not label or max_candidates <= 0:
        return []
    generators = (
        _tld_swaps, _letter_substitutions, _adjacent_affixes,
        _token_composition, _composed_tlds,
    )
    candidates: list[Candidate] = []
    used: dict[str, int] = {}
    for generator in generators:
        for candidate in generator(label, tld):
            if not is_valid_domain(candidate.domain):
                continue
            technique = candidate.technique
            cap = TECHNIQUES[technique][2]
            if used.get(technique, 0) >= cap:
                continue
            used[technique] = used.get(technique, 0) + 1
            candidates.append(candidate)
    candidates = deduplicate_candidates(candidates)
    if rank_by_similarity:
        candidates = rank_candidates(candidates, brand)
    else:
        candidates.sort(key=lambda item: (item.ascii_form, item.technique, -item.weight))
    return candidates[:max_candidates]
