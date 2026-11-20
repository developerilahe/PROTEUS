"""Deterministic permutation generators, each tagged with provenance."""
from __future__ import annotations

from .lures import LURE_WORDS, RISKY_TLDS, TYPO_TLDS
from .models import Candidate
from .normalize import normalize, registrable_domain, to_ascii

QWERTY_NEIGHBORS: dict[str, tuple[str, ...]] = {
    "q": ("w", "a"), "w": ("q", "e", "s"), "e": ("w", "r", "d"),
    "r": ("e", "t", "f"), "t": ("r", "y", "g"), "y": ("t", "u", "h"),
    "u": ("y", "i", "j"), "i": ("u", "o", "k"), "o": ("i", "p", "l"),
    "p": ("o",),
    "a": ("q", "s", "z"), "s": ("a", "d", "w", "x"), "d": ("s", "f", "e", "c"),
    "f": ("d", "g", "r", "v"), "g": ("f", "h", "t", "b"), "h": ("g", "j", "y", "n"),
    "j": ("h", "k", "u", "m"), "k": ("j", "l", "i"), "l": ("k", "o"),
    "z": ("a", "x"), "x": ("z", "c", "s"), "c": ("x", "v", "d"),
    "v": ("c", "b", "f"), "b": ("v", "n", "g"), "n": ("b", "m", "h"),
    "m": ("n", "j"),
}

HOMOGLYPHS: dict[str, tuple[str, ...]] = {
    "a": ("\u0430", "\u03b1", "\u00e0"),
    "b": ("\u044c", "6"),
    "c": ("\u0441", "\u03f2"),
    "d": ("\u0501",),
    "e": ("\u0435", "\u03b5", "\u00e9"),
    "g": ("\u0261",),
    "h": ("\u04bb",),
    "i": ("\u0456", "\u03b9", "1"),
    "j": ("\u0458",),
    "k": ("\u03ba",),
    "l": ("\u04cf", "1"),
    "m": ("\u043c", "rn"),
    "n": ("\u043f", "\u00f1"),
    "o": ("\u043e", "\u03bf", "0"),
    "p": ("\u0440", "\u03c1"),
    "q": ("\u051b",),
    "s": ("\u0455", "5"),
    "t": ("\u0442", "\u03c4"),
    "u": ("\u03c5", "\u00fc"),
    "v": ("\u03bd", "\u0475"),
    "w": ("\u051d", "vv"),
    "x": ("\u0445", "\u03c7"),
    "y": ("\u0443", "\u03b3"),
    "z": ("\u0396", "\u03b6"),
}

SUBDOMAIN_PARENTS: tuple[str, ...] = (
    "login-portal.xyz",
    "secure-auth.click",
    "verify-billing.top",
)


def _emit(domain: str, family: str, rule: str, **prov: str) -> Candidate:
    return Candidate(
        domain=domain,
        ascii_form=to_ascii(domain),
        registrable=registrable_domain(domain),
        family=family,
        rule=rule,
        provenance=tuple(sorted((k, str(v)) for k, v in prov.items())),
    )


def _base_brand(brand: str) -> tuple[str, str]:
    brand = normalize(brand)
    if "." in brand:
        head, _, tail = brand.partition(".")
        return head, tail
    return brand, "com"


def _join(label: str, tld: str) -> str:
    return f"{label}.{tld}"


def _typosquats(label: str, tld: str) -> list[Candidate]:
    out: list[Candidate] = []
    n = len(label)
    for i in range(n):
        out.append(_emit(_join(label[:i] + label[i + 1:], tld), "typosquat", "omission", index=str(i)))
    for i in range(n - 1):
        if label[i] == label[i + 1]:
            continue
        swapped = label[:i] + label[i + 1] + label[i] + label[i + 2:]
        out.append(_emit(_join(swapped, tld), "typosquat", "transposition", index=str(i)))
    for i in range(n):
        out.append(_emit(_join(label[:i + 1] + label[i] + label[i + 1:], tld), "typosquat", "duplication", index=str(i)))
    for i, ch in enumerate(label):
        for neighbor in QWERTY_NEIGHBORS.get(ch, ()):
            out.append(_emit(_join(label[:i] + neighbor + label[i + 1:], tld), "typosquat", "qwerty_sub", index=str(i), to=neighbor))
    for i in range(n + 1):
        for ch in "abcdefghijklmnopqrstuvwxyz":
            out.append(_emit(_join(label[:i] + ch + label[i:], tld), "typosquat", "insertion", index=str(i), to=ch))
    return out


def _homoglyphs(label: str, tld: str) -> list[Candidate]:
    out: list[Candidate] = []
    for i, ch in enumerate(label):
        for alt in HOMOGLYPHS.get(ch, ()):
            if alt == ch:
                continue
            out.append(_emit(
                _join(label[:i] + alt + label[i + 1:], tld),
                "homoglyph", "homoglyph_sub",
                index=str(i), from_char=ch, to=alt,
            ))
    return out


def _combosquats(label: str, tld: str) -> list[Candidate]:
    out: list[Candidate] = []
    for lure in LURE_WORDS:
        out.append(_emit(_join(f"{label}-{lure}", tld), "combosquat", "brand_lure", lure=lure))
        out.append(_emit(_join(f"{lure}-{label}", tld), "combosquat", "lure_brand", lure=lure))
        out.append(_emit(_join(f"{label}{lure}", tld), "combosquat", "brandlure", lure=lure))
        out.append(_emit(_join(f"{lure}{label}", tld), "combosquat", "lurebrand", lure=lure))
    return out


def _tld_variants(label: str, tld: str) -> list[Candidate]:
    out: list[Candidate] = []
    for alt in RISKY_TLDS:
        if alt == tld:
            continue
        out.append(_emit(_join(label, alt), "tld", "risky_tld", to=alt))
    for alt in TYPO_TLDS:
        if alt == tld:
            continue
        out.append(_emit(_join(label, alt), "tld", "typo_tld", to=alt))
    out.append(_emit(f"{label}{tld}.com", "tld", "dot_omission", omitted="."))
    for parent in SUBDOMAIN_PARENTS:
        out.append(_emit(f"{label}.{parent}", "tld", "subdomain_abuse", parent=parent))
    return out


def generate(brand: str, max_candidates: int = 2000) -> list[Candidate]:
    label, tld = _base_brand(brand)
    seen: dict[str, Candidate] = {}
    for gen in (_homoglyphs, _typosquats, _combosquats, _tld_variants):
        for c in gen(label, tld):
            if c.ascii_form and c.ascii_form not in seen:
                seen[c.ascii_form] = c
            if len(seen) >= max_candidates:
                return list(seen.values())
    return list(seen.values())
