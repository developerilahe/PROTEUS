
"""Unicode confusables and visual skeleton generation."""

from __future__ import annotations

import unicodedata

from .normalize import from_ascii_label, normalize


# Single-character visual confusables.
# These mappings are heuristic and are not a complete UTS #39 table.
CONFUSABLES: dict[str, str] = {
    # Cyrillic lowercase
    "а": "a",
    "в": "b",
    "е": "e",
    "ё": "e",
    "к": "k",
    "м": "m",
    "н": "h",
    "о": "o",
    "р": "p",
    "с": "c",
    "т": "t",
    "у": "y",
    "х": "x",
    "і": "i",
    "ј": "j",
    "ѕ": "s",
    "ӏ": "l",
    "һ": "h",
    "Ӏ": "l",
    "ԁ": "d",
    "ԛ": "q",
    "ԝ": "w",
    "ѵ": "v",
    "ь": "b",

    # Cyrillic uppercase
    "А": "a",
    "В": "b",
    "Е": "e",
    "К": "k",
    "М": "m",
    "Н": "h",
    "О": "o",
    "Р": "p",
    "С": "c",
    "Т": "t",
    "У": "y",
    "Х": "x",
    "І": "i",
    "Ј": "j",
    "Ѕ": "s",

    # Greek lowercase
    "α": "a",
    "β": "b",
    "ε": "e",
    "η": "n",
    "ι": "i",
    "κ": "k",
    "ν": "v",
    "ο": "o",
    "ρ": "p",
    "τ": "t",
    "υ": "u",
    "χ": "x",
    "ζ": "z",
    "μ": "u",

    # Greek uppercase
    "Α": "a",
    "Β": "b",
    "Ε": "e",
    "Η": "h",
    "Ι": "i",
    "Κ": "k",
    "Ν": "n",
    "Ο": "o",
    "Ρ": "p",
    "Τ": "t",
    "Υ": "y",
    "Χ": "x",
    "Ζ": "z",

    # Common digit substitutions
    "0": "o",
    "1": "l",
    "3": "e",
    "5": "s",
    "8": "b",
}


# Multi-character visual substitutions.
# These are more aggressive and can create false positives.
# Keep them separate from strict single-character homoglyph mapping.
ASCII_MULTI: tuple[tuple[str, str], ...] = (
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
    ("ii", "u"),
    ("l1", "ll"),
)


def _fold_latin_accents(value: str) -> str:
    """Remove combining marks from decomposable accented characters."""
    decomposed = unicodedata.normalize("NFKD", value)

    return "".join(
        ch for ch in decomposed
        if not unicodedata.combining(ch)
    )


def _skeleton_label(label: str, aggressive: bool = False) -> str:
    """Generate a visual skeleton for one domain label."""
    folded = "".join(
        CONFUSABLES.get(ch, ch)
        for ch in label
    )

    folded = unicodedata.normalize("NFKC", folded)
    folded = _fold_latin_accents(folded)
    folded = folded.casefold()

    # Optional multi-character visual folding.
    # Use only when deliberately searching for broader lookalikes.
    if aggressive:
        for source, replacement in ASCII_MULTI:
            folded = folded.replace(source, replacement)

    return folded


def skeleton(domain: str, aggressive: bool = True) -> str:
    """
    Generate a visual skeleton for a domain.

    Unicode and Punycode versions of the same domain should
    produce equivalent skeletons.

    aggressive=False:
        Uses single-character confusable mappings.

    aggressive=True:
        Also applies multi-character substitutions such as rn -> m.
    """
    domain = normalize(domain)

    if not domain:
        return domain

    output_labels = []

    for label in domain.split("."):
        if not label:
            continue

        decoded_label = from_ascii_label(label)

        output_labels.append(
            _skeleton_label(
                decoded_label,
                aggressive=aggressive,
            )
        )

    return ".".join(output_labels)
