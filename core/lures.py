
"""Lure lexicon, risky/typo TLD sets, and helpers."""

from __future__ import annotations

from .normalize import from_ascii, normalize, registrable_domain


# English phishing-related keywords
# Exact English collection from the authoritative main contract; discovery
# must not silently broaden detection behavior.
ENGLISH_LURE_WORDS: tuple[str, ...] = (
    "login", "signin", "verify", "secure", "account", "update",
    "support", "billing", "payment", "invoice", "auth", "portal",
    "confirm", "recovery", "wallet", "helpdesk", "unlock", "alert",
    "notice", "mail",
)


# Non-English lure lexicons were intentionally removed from the authoritative
# main contract (d668cf2, "clean up lexicon"). Domain discovery must not
# reintroduce them; only the maintained English collection is used here.
LURE_WORDS: tuple[str, ...] = ENGLISH_LURE_WORDS


# Higher-risk TLDs for heuristic prioritization.
# These are not inherently malicious.
RISKY_TLDS: tuple[str, ...] = (
    "zip",
    "mov",
    "xyz",
    "top",
    "buzz",
    "click",
    "live",
    "icu",
    "cyou",
    "rest",
    "shop",
    "cam",
    "sbs",
    "cfd",
    "monster",
    "lol",
)


# Common typo variations of popular TLDs.
TYPO_TLDS: tuple[str, ...] = (
    "cm",
    "co",
    "om",
    "con",
    "comm",
    "net",
    "org",
    "info",
)


def lures_in(domain: str) -> list[str]:
    """
    Find lure keywords in the registrable domain.

    Returns matching keywords without duplicates.
    """
    registrable = from_ascii(
        registrable_domain(domain)
    ).casefold()

    return [
        word
        for word in LURE_WORDS
        if word.casefold() in registrable
    ]


def has_hyphenated_lure(domain: str) -> bool:
    """Check whether a registrable domain contains a hyphenated lure."""
    registrable = from_ascii(
        registrable_domain(domain)
    ).casefold()

    if "-" not in registrable:
        return False

    return any(
        f"-{word.casefold()}" in registrable
        or f"{word.casefold()}-" in registrable
        for word in LURE_WORDS
    )


def tld_of(domain: str) -> str:
    """Return the final domain label."""
    parts = normalize(domain).split(".")

    return parts[-1] if parts else ""
