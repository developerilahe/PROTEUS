"""Offline brand and domain matching against external observations."""
import re
import time
from contextlib import closing
from heapq import heappush, heapreplace

from core.identity import confusable_skeleton, registrable_domain_identity
from core.normalize import from_ascii
from core.similarity import similarity_ratio
from .snapshots import open_snapshot, read_meta


CUES = frozenset("login verify secure account support payment bank banking update".split())


def match(label, brand, threshold):
    compact = label.replace("-", "")
    if compact == brand:
        return ("exact_label", 100)
    pieces = label.split("-")
    if len(brand) <= 3:
        if brand in pieces and CUES.intersection(pieces):
            return ("short_brand_with_context", 91)
        return None
    if brand in compact:
        remainder = compact.replace(brand, "", 1)
        if any(cue in remainder for cue in CUES):
            return ("brand_and_account_keyword", 94)
        if brand in pieces:
            return ("hyphenated_brand", 91)
        if compact.startswith(brand) or compact.endswith(brand):
            return ("prefix_or_suffix", 87)
        return ("embedded_brand", 82)
    unicode_label = from_ascii(label).casefold()
    if (not unicode_label.isascii() and confusable_skeleton(unicode_label) == confusable_skeleton(brand)):
        return ("unicode_skeleton", 96)
    if abs(len(compact) - len(brand)) > 2 or not set(compact).intersection(brand):
        return None
    score = round(100 * similarity_ratio(compact, brand))
    return ("edit_similarity", score) if score >= threshold else None


def brand_label(brand):
    compact = brand.casefold().replace("-", "")
    if not re.fullmatch(r"[a-z0-9]{2,63}", compact):
        raise ValueError("Use a valid brand label or IDNA ASCII domain")
    return compact


def search(path, brand, domain, excluded, threshold=82, limit=50):
    started = time.monotonic()
    if domain:
        domain = registrable_domain_identity(domain).registrable_domain
        if not domain:
            raise ValueError("Invalid target domain")
        brand = domain.split(".", 1)[0]
    brand = brand_label(brand)
    if not 1 <= limit <= 1000 or not 0 <= threshold <= 100:
        raise ValueError("Invalid result limit or similarity threshold")
    exclude = {registrable_domain_identity(name).registrable_domain for name in excluded}
    if None in exclude:
        raise ValueError("Invalid exclusion domain")
    exclude.add(domain)
    count = hits = 0
    result = []
    with closing(open_snapshot(path)) as db:
        meta = read_meta(db)
        for host, base, original in db.execute("SELECT host,registered,original FROM domains"):
            count += 1
            if base in exclude:
                continue
            found = match(base.split(".", 1)[0], brand, threshold)
            if not found or found[1] < threshold:
                continue
            kind, score = found
            if domain and kind == "exact_label" and base != domain:
                kind = "tld_variation"
            hits += 1
            item = (score, host, base, original, kind)
            if len(result) < limit:
                heappush(result, item)
            elif item > result[0]:
                heapreplace(result, item)
    return {"searched": count, "matches": hits, "search_seconds": round(time.monotonic() - started, 3),
            "snapshot": meta, "results": [
        {"observed_domain": host, "original_hostname": original, "registrable_domain": base,
         "target": domain or brand, "match_type": kind, "similarity_score": score,
         "match_explanation": kind.replace("_", " "), "dataset_source": meta["source"],
         "snapshot_date": meta.get("snapshot_date"), "acquired_at": meta["acquired_at"],
         "observation_time": None, "verification_status": "unverified",
         "source_context": "provider_reported_warning_list" if meta["source"] == "cert-polska" else "popularity_observation",
         "provenance": {"kind": "externally_observed", "sha256": meta["sha256"], "url": meta["url"]}}
        for score, host, base, original, kind in sorted(result, reverse=True)]}
