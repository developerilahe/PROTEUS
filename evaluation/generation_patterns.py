"""Development-only aggregate pattern model and bounded experimental expansion.

No learned tokens or full identities are retained. This module has no data-file
loader: callers must supply only the explicitly partitioned fitting cohort.
"""
from collections import defaultdict
from itertools import chain, islice
import re

from core.permutations import generate
from core.normalize import to_ascii, is_valid_domain, registrable_domain
from evaluation.generation_allocation import allocate

VERSION = "cgo2-patterns-v1"
CONTEXT = ("login", "verify", "secure", "account", "support")
TLDS = ("com", "net", "org", "info", "co", "xyz", "top", "site")
FAMILIES = ("baseline", "context", "tld", "mutation_context")


def normalize_alias(value):
    """Reject unestablished punctuation aliases instead of silently inventing one."""
    value = value.strip().casefold()
    if not re.fullmatch(r"[^\W_]+(?:[ -][^\W_]+)*", value, re.UNICODE):
        raise ValueError("explicit DNS alias required for punctuation brand")
    if len(value.replace(" ", "")) < 4 or value in {"other", "unknown", "wiki", "acme"}:
        raise ValueError("ambiguous alias needs independently configured profile")
    return to_ascii(value.replace(" ", "-"))


def scope(hostname, alias):
    domain = registrable_domain(hostname)
    label = domain.split(".")[0]
    if alias in label:
        return "context" if any(t in label for t in CONTEXT) else "lexical"
    if alias in hostname.split(".")[:-2]:
        return "subdomain"
    return "unknown"


def fit(rows, minimum_brands=3):
    support = defaultdict(set)
    tlds = defaultdict(set)
    compositions = defaultdict(set)
    for row in rows:
        if row.get("partition", "development") != "development":
            raise ValueError("pattern fitting accepts development records only")
        try:
            alias = normalize_alias(row["brand"])
        except ValueError:
            continue
        category = scope(row["hostname"], alias)
        support[category].add(row["brand"])
        label = registrable_domain(row["hostname"]).split(".")[0]
        for prefix in CONTEXT:
            for suffix in CONTEXT:
                template = prefix + "-{brand}-" + suffix
                if label == template.format(brand=alias):
                    compositions[template].add(row["brand"])
        suffix = row["hostname"].rsplit(".", 1)[-1]
        if category in {"context", "lexical"} and suffix in TLDS:
            tlds[suffix].add(row["brand"])
    return {"version": VERSION, "minimum_brands": minimum_brands,
            "compositions": sorted(k for k, v in compositions.items() if len(v) >= minimum_brands),
            "support": {k: len(v) for k, v in support.items() if len(v) >= minimum_brands},
            "tlds": {k: len(v) for k, v in tlds.items() if len(v) >= minimum_brands}}


def expand(alias, budget, model=None, *, adaptive=False, uniform=False, rerank=True,
           verified_alias=False, base_domain=None, allocator=None):
    if verified_alias:
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", alias):
            raise ValueError("invalid independently verified DNS alias")
    else:
        alias = normalize_alias(alias)
    model = model or {"support": {}, "tlds": {}}
    baseline = generate(base_domain or alias)
    if verified_alias:
        from core.identity import parse_domain_identity
        stems = [(identity.canonical_hostname.split(".")[0], c.family)
                 for c in baseline
                 if (identity := parse_domain_identity(c.ascii_form)).registrable_domain
                 == identity.canonical_hostname]
    else:
        stems = [(c.domain.rsplit(".", 1)[0], c.family)
                 for c in baseline if c.domain.count(".") == 1]
    suffixes = sorted(TLDS, key=lambda t: (-model["tlds"].get(t, 0), TLDS.index(t)))
    streams = {
        "baseline": (c.domain for c in baseline),
        "context": chain(
                    (f"{template.format(brand=alias)}.{tld}"
                     for tld in suffixes for template in model.get("compositions", [])),
                    (f"{left}{sep}{right}.{tld}" for tld in suffixes
                    for token in CONTEXT for left, right in ((alias, token), (token, alias))
                    for sep in ("-", ""))),
        "tld": (f"{stem}.{tld}" for tld in suffixes for stem, family in stems),
        "mutation_context": (f"{stem}-{token}.{tld}"
                             for tld in suffixes for token in CONTEXT
                             for stem, family in stems if family == "typo"),
    }
    provenance = {}
    invalid = 0
    def canonical(stream, family):
        nonlocal invalid
        for value in islice(stream, 10000):
            identity = to_ascii(value)
            if not is_valid_domain(identity):
                invalid += 1
                continue
            provenance.setdefault(identity, set()).add(family)
            yield identity
    weights = {f: 1 if uniform else 1 + model["support"].get(f, 0) for f in FAMILIES}
    streams = {k: canonical(v, k) for k, v in streams.items()}
    if allocator is None:
        identities, trace = allocate(streams, budget, weights=weights, adaptive=adaptive)
    else:
        identities, trace = allocator(streams, budget, weights=weights)
    candidates = []
    for identity in identities:
        score, explanations = rank_features(identity, alias, model)
        candidates.append({"identity": identity, "families": sorted(provenance[identity]),
                           "score": score, "explanation": explanations})
    if rerank:
        candidates.sort(key=lambda c: (-c["score"], c["identity"]))
    trace.update({"invalid": invalid, "version": VERSION})
    return candidates, trace


def rank_features(identity, alias, model):
    label, suffix = identity.rsplit(".", 1)
    explanations = {
        "brand_preserved": int(alias in label),
        "context": int(any(t in label for t in CONTEXT)),
        "tld_support": model["tlds"].get(suffix, 0),
        "complexity_penalty": abs(len(label) - len(alias)),
    }
    score = (10 * explanations["brand_preserved"] + 2 * explanations["context"]
             + explanations["tld_support"] - explanations["complexity_penalty"])
    return score, explanations
