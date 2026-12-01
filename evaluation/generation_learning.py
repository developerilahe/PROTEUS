"""Cross-brand, whitelisted structural learning for CGO3 development only."""
from collections import defaultdict
import re

from core.identity import parse_domain_identity
from core.lures import LURE_WORDS
from core.permutations import GEOGRAPHY_TOKENS
from evaluation.generation_patterns import TLDS

TOKENS = tuple(sorted(set(LURE_WORDS + GEOGRAPHY_TOKENS), key=lambda s: (-len(s), s)))
ATOM = "(?:" + "|".join(re.escape(t) for t in TOKENS) + ")"
AFFIX = re.compile(rf"-?(?:{ATOM}-?){{1,3}}")


def fit_patterns(rows, profiles, minimum_brands=3):
    families, templates, tlds = defaultdict(set), defaultdict(set), defaultdict(set)
    for row in rows:
        if row.get("partition") != "development":
            raise ValueError("only explicit development membership can fit patterns")
        if row.get("label") != "phish":
            continue
        profile = profiles.get(row["brand"])
        if not profile:
            continue
        identity = parse_domain_identity(row["hostname"])
        if not identity.registrable_domain:
            continue
        label = identity.registrable_domain.split(".")[0]
        for alias in profile["dns_representations"]:
            if label.count(alias) != 1:
                continue
            left, right = label.split(alias)
            if not all(not part or AFFIX.fullmatch(part) for part in (left, right)):
                continue
            family = "context" if left or right else "tld"
            families[family].add(row["brand"])
            if left or right:
                templates[left + "{brand}" + right].add(row["brand"])
            if identity.public_suffix in TLDS:
                tlds[identity.public_suffix].add(row["brand"])
    supported = {k: len(v) for k, v in families.items() if len(v) >= minimum_brands}
    compositions = sorted((k for k, v in templates.items() if len(v) >= minimum_brands),
                          key=lambda k: (-len(templates[k]), k))[:32]
    return {
        "version": "cgo3-cross-brand-v1", "minimum_brands": minimum_brands,
        "support": supported, "compositions": compositions,
        "composition_support": {k: len(templates[k]) for k in compositions},
        "tlds": {k: len(v) for k, v in tlds.items() if len(v) >= minimum_brands},
        "sparse_policy": "unit-priority fallback; additive-one family smoothing; fixed independent token vocabulary",
        "fitting_partition": "development",
    }
