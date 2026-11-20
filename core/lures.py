
"""Lure lexicon, risky/typo TLD sets, and helpers."""

from __future__ import annotations

from .normalize import from_ascii, normalize, registrable_domain


# English phishing-related keywords
ENGLISH_LURE_WORDS: tuple[str, ...] = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "secure",
    "account",
    "update",
    "support",
    "billing",
    "payment",
    "invoice",
    "auth",
    "portal",
    "confirm",
    "recovery",
    "wallet",
    "helpdesk",
    "unlock",
    "alert",
    "notice",
    "mail",
    "password",
    "webmail",
    "customer",
    "service",
    "identity",
    "validation",
    "verification",
    "authentication",
    "security",
)


# Azerbaijani phishing-related keywords.
AZERBAIJANI_LURE_WORDS: tuple[str, ...] = (
    "giris",
    "daxil",
    "hesab",
    "tesdiq",
    "odenis",
    "destek",
    "yardim",
    "bərpa",
    "berpa",
    "təhlükəsiz",
    "tehlukesiz",
    "müştəri",
    "mustəri",
    "mustəri",
    "bank",
    "kart",
    "portal",
)


# Russian phishing-related keywords.
RUSSIAN_LURE_WORDS: tuple[str, ...] = (
    "вход",
    "войти",
    "логин",
    "аккаунт",
    "кабинет",
    "проверка",
    "подтвердить",
    "поддержка",
    "оплата",
    "платеж",
    "платёж",
    "безопасность",
    "восстановление",
    "пароль",
    "почта",
    "банк",
    "карта",
    "сервис",
    "помощь",
    "авторизация",
)


# Combined keyword collection.
LURE_WORDS: tuple[str, ...] = (
    ENGLISH_LURE_WORDS
    + AZERBAIJANI_LURE_WORDS
    + RUSSIAN_LURE_WORDS
)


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
