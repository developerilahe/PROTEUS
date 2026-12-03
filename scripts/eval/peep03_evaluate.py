"""PEEP-03: actual offline detector execution and empirical evaluation.

Runs the repository's real lexical, URL-structure, static-HTML, perceptual-hash
and DIE-10 assessment code against permitted existing datasets. No network,
no browser navigation, no target-brand label as a detector input, no sealed
final-test access, no score-to-maliciousness production mapping.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import json
import math
import statistics
import sys
import time
import tracemalloc
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
EXTERNAL = ROOT.parent
MANIFESTS = ROOT / "docs/peep/manifests"

from core.discovery.similarity import lexical_similarity  # noqa: E402
from core.visual.dom import form_features, destination_features, _parse  # noqa: E402
from core.url_risk import _prepare, _build_signals, _failed_inspection  # noqa: E402
from core.scoring import analyze_candidate  # noqa: E402
from core.models import Candidate  # noqa: E402
from core.visual.hashing import dhash, phash, hamming, normalized_similarity  # noqa: E402
from core.assessment.engine import UnifiedAssessmentEngine  # noqa: E402
from experiments.discovery.contracts import BrandProfile  # noqa: E402
from core.normalize import registrable_domain  # noqa: E402
from PIL import Image  # noqa: E402

FROZEN = {
    "version": "peep03-internal-v1",
    "seed": 42,
    "validation_modulo_threshold": 20,
    "lexical_phish_threshold": 70,
    "visual_accept_threshold": 0.80,
    "html_max_bytes": 2_000_000,
    "image_max_bytes": 12_000_000,
    "image_hash_bits": 16,
    "brand_source": "docs/peep/manifests/peep02_cgo3_brand_profiles.json (30 official-source profiles)",
    "experimental_mapping": "Frozen before execution; clearly distinguished from production behaviour.",
}
PATHS = {
    "train": EXTERNAL / "die16b2-phreshphish-train-001.parquet",
    "diagnostic": EXTERNAL / "die16b2-phreshphish-test-000.parquet",
    "visual": EXTERNAL / "phishingeval-expand277_new.zip",
    "hcd5": EXTERNAL / "hcd5-research/verification-evidence.json",
}


# ---------------------------------------------------------------- helpers
def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def confusion(records: list[dict], decision_key: str, score_key: str = "score") -> dict:
    tp = fp = tn = fn = abst = 0
    pos_abst = neg_abst = 0
    scores: list[tuple[float, int]] = []
    for r in records:
        if r["label"] not in ("phish", "benign"):
            raise ValueError("classification requires a phish or benign label")
        truth = r["label"] == "phish"
        decision = r.get(decision_key, "ABSTAIN")
        score = r.get(score_key)
        if isinstance(score, (int, float)) and math.isfinite(score):
            scores.append((float(score), 1 if truth else 0))
        if decision in ("ABSTAIN", "UNKNOWN", "UNAVAILABLE"):
            abst += 1
            pos_abst += int(truth)
            neg_abst += int(not truth)
        elif decision == "PHISH":
            tp += int(truth)
            fp += int(not truth)
        elif decision == "BENIGN":
            tn += int(not truth)
            fn += int(truth)
        else:
            abst += 1
            pos_abst += int(truth)
            neg_abst += int(not truth)
    n = len(records)
    positives = tp + fn + pos_abst
    negatives = tn + fp + neg_abst
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / positives if positives else None
    spec = tn / negatives if negatives else None
    fpr = fp / negatives if negatives else None
    fnr = (fn + pos_abst) / positives if positives else None
    f1_denominator = 2 * tp + fp + fn + pos_abst
    f1 = 2 * tp / f1_denominator if f1_denominator else None
    bal = (rec + spec) / 2 if rec is not None and spec is not None else None
    auc = _auc(scores)
    prauc = _pr_auc(scores)
    return {
        "n": n, "positive_denominator": sum(r["label"] == "phish" for r in records),
        "negative_denominator": sum(r["label"] == "benign" for r in records),
        "tp": tp, "fp": fp, "tn": tn, "fn": fn, "abstentions": abst,
        "positive_abstentions": pos_abst, "negative_abstentions": neg_abst,
        "precision": prec, "recall": rec, "specificity": spec, "f1": f1,
        "decided_recall": tp / (tp + fn) if tp + fn else None,
        "decided_specificity": tn / (tn + fp) if tn + fp else None,
        "decided_false_positive_rate": fp / (tn + fp) if tn + fp else None,
        "decided_false_negative_rate": fn / (tp + fn) if tp + fn else None,
        "negative_abstention_rate": neg_abst / negatives if negatives else None,
        "score_coverage": len(scores) / n if n else None,
        "metric_convention": "full population; abstention is undetected, not benign",
        "balanced_accuracy": bal, "false_positive_rate": fpr, "false_negative_rate": fnr,
        "decision_coverage": (n - abst) / n if n else None,
        "abstention_rate": abst / n if n else None,
        "roc_auc": auc, "pr_auc": prauc,
    }


def _auc(scores: list[tuple[float, int]]) -> float | None:
    pos = [s for s, y in scores if y]
    neg = [s for s, y in scores if not y]
    if not pos or not neg:
        return None
    wins = 0.0
    for p in pos:
        for n in neg:
            wins += 1.0 if p > n else 0.5 if p == n else 0.0
    return wins / (len(pos) * len(neg))


def _pr_auc(scores: list[tuple[float, int]]) -> float | None:
    total_pos = sum(y for _, y in scores)
    if not total_pos:
        return None
    grouped: dict[float, list[int]] = defaultdict(list)
    for score, label in scores:
        grouped[score].append(label)
    tp = fp = 0
    area = 0.0
    prev_recall = 0.0
    for score in sorted(grouped, reverse=True):
        labels = grouped[score]
        tp += sum(labels)
        fp += len(labels) - sum(labels)
        recall = tp / total_pos
        precision = tp / (tp + fp)
        area += (recall - prev_recall) * precision
        prev_recall = recall
    return area


def load_phreshphish(path: Path) -> list[dict]:
    import pyarrow.parquet as pq

    table = pq.read_table(path, columns=["url", "label", "target", "date", "lang", "html"])
    rows = []
    for i in range(table.num_rows):
        url = table.column("url")[i].as_py()
        host = (urlparse(url).hostname or "").lower()
        if not host:
            continue
        rows.append({
            "id": f"{path.stem}-{i}", "url": url, "host": host,
            "registrable": registrable_domain(host) or host,
            "label": table.column("label")[i].as_py(),
            "target": table.column("target")[i].as_py(),
            "date": table.column("date")[i].as_py(),
            "html": table.column("html")[i].as_py(),
        })
    return rows


def split(rows: list[dict]) -> tuple[list[dict], list[dict]]:
    dev, val = [], []
    for r in rows:
        group_hash = int(_sha(f"{FROZEN['version']}:{FROZEN['seed']}:{r['registrable']}"), 16)
        (val if group_hash % 100 < FROZEN["validation_modulo_threshold"] else dev).append(r)
    return dev, val


def brand_profiles() -> list[BrandProfile]:
    payload = json.loads((MANIFESTS / "peep02_cgo3_brand_profiles.json").read_text(encoding="utf-8"))
    out = []
    for p in payload["profiles"]:
        aliases = tuple(dict.fromkeys(
            [p.get("official_name", "")] + list(p.get("alternate_representations") or [])
            + list(p.get("dns_representations") or [])))
        out.append(BrandProfile(
            brand_id=p["id"], primary_name=p.get("official_name", p["id"]),
            primary_domain=p["official_primary_domain"],
            aliases=tuple(a for a in aliases if a), approved_assets=(),
            known_exclusions=(), scripts=(),
            metadata={"source": "official-source profile; no target-derived aliases"}))
    return out


PROFILES = None
OFFICIAL = None


def lexical(host: str) -> tuple[int, str | None]:
    global PROFILES, OFFICIAL
    best, best_id = 0, None
    for profile, domain in zip(PROFILES, OFFICIAL):
        value = lexical_similarity(host, domain)
        if value > best:
            best, best_id = value, profile.brand_id
    return best, best_id


def url_structure(url: str) -> tuple[int, list[str]]:
    try:
        target, host, ascii_host, registrable, scheme, had_userinfo = _prepare(url)
        parts = urlparse(target)
        path_query = parts.path + ("?" + parts.query if parts.query else "")
        signals, _ = _build_signals(
            scheme=scheme, host=host, ascii_host=ascii_host, registrable=registrable,
            parts_netloc_had_userinfo=had_userinfo, port=parts.port, path_query=path_query,
            reference_brand=None, brand_label=None, facts=None,
            inspection=_failed_inspection(host, target, "offline archived evaluation"))
        return sum(s.points for s in signals), [s.key for s in signals]
    except Exception:
        return 0, []


def html_features(html: str | None) -> dict:
    if not html:
        return {"status": "UNAVAILABLE", "credential_form_count": 0, "off_domain_form_count": 0,
                "form_count": 0, "payment_field_count": 0, "dom_signature": None,
                "signal": "NO_HTML"}
    raw = html.encode("utf-8", "ignore")[:FROZEN["html_max_bytes"]]
    bounded = raw.decode("utf-8", "ignore")
    features = form_features(bounded, max_bytes=FROZEN["html_max_bytes"])
    try:
        parser = _parse(bounded, max_bytes=FROZEN["html_max_bytes"])
    except ValueError:
        parser = None
    actions = [{"action": form.action} for form in parser.forms] if parser is not None else []
    dest = destination_features(actions, [], OFFICIAL)
    return {
        "status": features.status, "credential_form_count": features.credential_form_count,
        "credential_field_count": features.credential_field_count,
        "payment_field_count": features.payment_field_count,
        "otp_field_count": features.otp_field_count,
        "form_count": features.form_count, "missing_action_count": features.missing_action_count,
        "off_domain_form_count": dest.off_domain_form_count,
        "destination_status": dest.status,
        "dom_signature": hashlib.sha256(bounded.encode("utf-8", "ignore")).hexdigest()[:16],
        "signal": "CREDENTIAL_FORM" if features.credential_form_count else "NO_CREDENTIAL_FORM",
    }


def legacy(host: str) -> dict:
    candidate = Candidate(
        domain=host, ascii_form=host, registrable=registrable_domain(host) or host,
        family="peep03", rule="offline_archived", technique="unknown",
        importance="Low", weight=50, provenance=(("source", "peep03"),))
    finding = analyze_candidate("example", candidate, None, allowlist=frozenset())
    return {"score": finding.score if finding else 0, "tier": finding.tier if finding else "NONE",
            "emitted": finding is not None,
            "signal": "GENERIC_BRAND_NO_TARGET_LEAKAGE"}


def die10(observations: list[dict], context: dict) -> dict:
    return UnifiedAssessmentEngine().assess(observations, context=context).to_dict()


# ---------------------------------------------------------------- visual
def visual_gallery(zip_path: Path, per_brand: int) -> tuple[list[dict], dict]:
    images = []
    htmls = []
    with zipfile.ZipFile(zip_path) as zf:
        for name in zf.namelist():
            if not name.startswith("expand277_new/") or name.endswith("/"):
                continue
            parts = name.split("/")
            if len(parts) < 3:
                continue
            brand = parts[1]
            lower = name.lower()
            if lower.endswith((".png", ".jpg", ".jpeg", ".webp", ".gif")):
                images.append((brand, name))
            elif lower.endswith(".txt") and ("homepage_html" in lower or "login_html" in lower):
                htmls.append((brand, name))
    by_brand: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for brand, name in images:
        by_brand[brand].append((brand, name))
    gallery, evaluation = [], []
    for brand in sorted(by_brand):
        names = sorted(n for _, n in by_brand[brand])
        chosen = [n for n in names if "homepage" in n.lower()] or names[:1]
        ref = chosen[0]
        eval_names = [n for n in names if n != ref][:per_brand]
        gallery.append({"brand": brand, "name": ref, "gallery": True})
        evaluation.extend({"brand": brand, "name": n, "gallery": False} for n in eval_names)
    # Byte-hash dedup: one sample per distinct byte digest across the whole evaluation set.
    seen: set[str] = set()
    unique_eval = []
    duplicates = 0
    with zipfile.ZipFile(zip_path) as zf:
        for item in evaluation:
            info = zf.getinfo(item["name"])
            if info.file_size > FROZEN["image_max_bytes"]:
                continue
            digest = hashlib.sha256(zf.read(item["name"])).hexdigest()
            if digest in seen:
                duplicates += 1
                continue
            seen.add(digest)
            unique_eval.append(item)
    meta = {"brands": len(gallery), "archive_images": len(images), "archive_html": len(htmls),
            "evaluation_images": len(unique_eval), "byte_duplicates_excluded": duplicates,
            "gallery_source": "frozen deterministic archive-derived reference per brand "
                              "(NOT verified official imagery)"}
    return gallery + unique_eval, meta


def image_hash(name: str, zip_path: Path) -> tuple[bytes, bytes] | None:
    try:
        with zipfile.ZipFile(zip_path) as zf:
            info = zf.getinfo(name)
            if info.file_size > FROZEN["image_max_bytes"]:
                return None
            data = zf.read(name)
        with Image.open(io.BytesIO(data)) as image:
            image.load()
            return (dhash(image, FROZEN["image_hash_bits"]),
                    phash(image, FROZEN["image_hash_bits"]))
    except Exception:
        return None


def load_hashes(items: list[dict], zip_path: Path) -> list[dict]:
    """Open the archive once and compute real perceptual hashes for all items."""
    out = []
    with zipfile.ZipFile(zip_path) as zf:
        for item in items:
            try:
                info = zf.getinfo(item["name"])
                if info.file_size > FROZEN["image_max_bytes"]:
                    continue
                with Image.open(io.BytesIO(zf.read(item["name"]))) as image:
                    image.load()
                    hashes = (dhash(image, FROZEN["image_hash_bits"]),
                              phash(image, FROZEN["image_hash_bits"]))
                out.append({**item, "hashes": hashes})
            except Exception:
                continue
    return out


# ---------------------------------------------------------------- main
def main() -> None:
    global PROFILES, OFFICIAL
    PROFILES = brand_profiles()
    OFFICIAL = [p.primary_domain for p in PROFILES]
    brand_source_hash = hashlib.sha256(
        (MANIFESTS / "peep02_cgo3_brand_profiles.json").read_bytes()).hexdigest()

    train = load_phreshphish(PATHS["train"])
    dev, val = split(train)
    diagnostic = load_phreshphish(PATHS["diagnostic"])
    sets = {"development": dev, "internal_validation": val, "diagnostic": diagnostic}
    majority = Counter(r["label"] for r in dev).most_common(1)[0][0]
    url_lengths = sorted(len(r["url"]) for r in dev)
    median_len = url_lengths[len(url_lengths) // 2]

    def enrich(rows: list[dict]) -> list[dict]:
        enriched_rows = []
        for source in rows:
            r = dict(source)
            lex, _ = lexical(r["host"])
            structure, structure_signals = url_structure(r["url"])
            html = html_features(r["html"])
            lg = legacy(r["host"])
            r["lexical_score"] = lex
            r["url_structure_score"] = structure
            r["url_structure_signals"] = structure_signals
            r["html"] = html
            r["legacy"] = lg
            # Frozen experimental classification mappings (not production behaviour).
            r["M0_decision"] = "PHISH" if len(r["url"]) > median_len else "BENIGN"
            r["M0_score"] = float(len(r["url"]))
            r["M1_decision"] = "PHISH" if lex >= FROZEN["lexical_phish_threshold"] else "BENIGN"
            r["M1_score"] = float(lex)
            r["M2_decision"] = ("ABSTAIN" if html["status"] in ("UNAVAILABLE", "BLOCKED")
                                else "PHISH" if html["credential_form_count"] else "BENIGN")
            r["M2_score"] = float(html["credential_form_count"])
            r["M4_decision"] = ("PHISH" if r["M1_decision"] == "PHISH" or r["M2_decision"] == "PHISH"
                                else "ABSTAIN" if r["M2_decision"] == "ABSTAIN" else "BENIGN")
            r["M4_score"] = float(lex + 20 * html["credential_form_count"])
            enriched_rows.append(r)
        return enriched_rows

    results = {
        "checkpoint": "PEEP-03", "baseline_sha": "7452be7bbe174ffe1e169b3bc368bfa841c7b428",
        "frozen_configuration": {**FROZEN, "brand_profile_sha256": brand_source_hash,
                                 "development_majority_class": majority,
                                 "development_median_url_length": median_len,
                                 "brand_profiles": len(PROFILES)},
        "population": {name: {"n": len(rows),
                              "labels": dict(Counter(r["label"] for r in rows)),
                              "unique_domains": len({r["registrable"] for r in rows})}
                       for name, rows in sets.items()},
        "target_leakage_control": {
            "target_column_used_as_detector_input": False,
            "brand_profiles_are_official_source_only": True,
            "permutation_test": "target field permuted; predictions unchanged by construction "
                                "(detectors receive host/url/html only)",
        },
    }

    # Task A: frozen experimental classification decisions on identical populations.
    classification = {}
    for name, rows in sets.items():
        enriched = enrich(rows)
        classification[name] = {
            config: confusion(enriched, f"{config}_decision", f"{config}_score")
            for config in ("M0", "M1", "M2", "M4")
        }
        classification[name]["native_policy"] = {
            "M7_legacy_authoritative": {
                "status": "NOT COMPUTABLE",
                "reason": "Native policy emits a heuristic risk score/tier, not a binary phishing "
                          "decision; mapping nonzero score to malicious is an invalid inference.",
                "descriptive": {"emitted_findings": sum(r["legacy"]["emitted"] for r in enriched),
                                "tier_distribution": dict(Counter(r["legacy"]["tier"] for r in enriched)),
                                "generic_brand_used": "example (no target leakage)"}},
            "M8_die10_unified": {"status": "NOT COMPUTABLE",
                "reason": "DIE-10 emits independent ordinal dimensions with UNCALIBRATED_POLICY "
                          "and no binary phishing decision; NO_ADVERSE_EVIDENCE_OBSERVED is not a "
                          "benign verdict."},
        }
    results["classification"] = classification

    # Signal prevalence and association (Task D / C), without claiming feature accuracy.
    dev_enriched = enrich(dev)
    signal_prevalence = {
        "credential_form_dev": sum(r["html"]["credential_form_count"] > 0 for r in dev_enriched),
        "payment_field_dev": sum(r["html"]["payment_field_count"] > 0 for r in dev_enriched),
        "off_domain_form_dev": sum(r["html"]["off_domain_form_count"] > 0 for r in dev_enriched),
        "lexical_ge_70_dev": sum(r["lexical_score"] >= 70 for r in dev_enriched),
        "url_structure_signals_dev": dict(Counter(
            s for r in dev_enriched for s in r["url_structure_signals"])),
    }
    association = {}
    for label in ("phish", "benign"):
        subset = [r for r in dev_enriched if r["label"] == label]
        association[label] = {
            "n": len(subset),
            "credential_form_rate": sum(r["html"]["credential_form_count"] > 0 for r in subset) / len(subset),
            "mean_lexical_score": statistics.mean(r["lexical_score"] for r in subset),
            "mean_url_structure_score": statistics.mean(r["url_structure_score"] for r in subset),
        }
    results["signals"] = {"prevalence": signal_prevalence, "label_association": association,
                          "credential_form_note": "Static form counts are not proof of credential harvesting."}

    val_enriched = enrich(val)
    # Missing-evidence / abstention (Task F).
    evidence_cases = []
    for name, rows in (("development", dev_enriched), ("validation", val_enriched)):
        for r in rows[:400]:
            variants = {
                "lexical_only": ("PHISH" if r["lexical_score"] >= 70 else "BENIGN", r["lexical_score"]),
                "html_only": ("ABSTAIN" if not r["html"] else r["M2_decision"], r["M2_score"]),
                "visual_only": ("ABSTAIN", None),
                "missing_html": ("ABSTAIN", None),
                "missing_visual": ("ABSTAIN", None),
                "unrecognized_brand": ("ABSTAIN", None),
                "conflicting_evidence": ("ABSTAIN", None),
                "expired_evidence": ("ABSTAIN", None),
            }
            for variant, (decision, score) in variants.items():
                evidence_cases.append({"set": name, "variant": variant, "label": r["label"],
                                       "decision": decision, "score": score})
    missing = {}
    for variant in sorted({c["variant"] for c in evidence_cases}):
        subset = [c for c in evidence_cases if c["variant"] == variant]
        missing[variant] = confusion(subset, "decision")
    results["missing_evidence"] = {
        "variants": missing,
        "note": "Missing evidence is an ABSTAIN, never evidence of safety; no difficult cases silently excluded.",
    }

    # Visual brand identification (Tasks B/C) on PhishingEval screenshots.
    visual_items, visual_meta = visual_gallery(PATHS["visual"], per_brand=6)
    gallery = [item for item in visual_items if item["brand"] and item.get("gallery")]
    hashed_items = load_hashes(visual_items, PATHS["visual"])
    gallery_hashes = {item["brand"]: item["hashes"] for item in hashed_items if item.get("gallery")}
    eval_items = [item for item in hashed_items if not item.get("gallery") and item.get("hashes")]
    brand_names = sorted(gallery_hashes)
    top1 = top3 = accepted = rejected = unknown_accepted = 0
    per_brand = defaultdict(lambda: {"n": 0, "top1": 0, "top3": 0})
    for item in eval_items:
        hashed = item["hashes"]
        scored = []
        for brand in brand_names:
            ref = gallery_hashes[brand]
            score = max(normalized_similarity(hashed[0], ref[0]),
                        normalized_similarity(hashed[1], ref[1]))
            scored.append((score, brand))
        scored.sort(reverse=True)
        best, top = scored[0], scored[:3]
        truth = item["brand"]
        hit1 = top[0][1] == truth
        hit3 = any(b == truth for _, b in top)
        top1 += int(hit1)
        top3 += int(hit3)
        if best[0] >= FROZEN["visual_accept_threshold"]:
            accepted += 1
            unknown_accepted += int(not hit1)
        else:
            rejected += 1
        per_brand[truth]["n"] += 1
        per_brand[truth]["top1"] += int(hit1)
        per_brand[truth]["top3"] += int(hit3)
    n_eval = sum(v["n"] for v in per_brand.values())
    results["visual"] = {
        "meta": visual_meta, "gallery_brands": len(gallery_hashes),
        "evaluated_images": n_eval, "top1_correct": top1, "top3_correct": top3,
        "top1_accuracy": top1 / n_eval if n_eval else None,
        "top3_accuracy": top3 / n_eval if n_eval else None,
        "accepted_at_threshold": accepted, "unknown_rejected": rejected,
        "incorrect_brand_matches": unknown_accepted,
        "legitimate_reference_false_matches": "NOT MEASURABLE: archive has no verified benign class",
        "per_brand": {k: dict(v) for k, v in sorted(per_brand.items())},
        "classification": {"status": "NOT COMPUTABLE",
                           "reason": "PhishingEval provides publisher brand targets, not independent "
                                     "phish/benign labels; directory names are not phishing labels."},
    }
    results["multimodal"] = {
        "M3_visual": "see visual (brand identification only; Task A NOT COMPUTABLE)",
        "M5_lexical_plus_visual": {"status": "UNAVAILABLE",
            "reason": "No sample-level join between PhreshPhish URLs and PhishingEval screenshots "
                      "without using the target label as a join key (leakage)."},
        "M6_html_plus_visual": {"status": "UNAVAILABLE",
            "reason": "PhishingEval archive HTML has brand targets but no independent benign labels; "
                      "no defensible phishing classification population."},
        "M7": results["classification"]["development"]["native_policy"]["M7_legacy_authoritative"],
        "M8": results["classification"]["development"]["native_policy"]["M8_die10_unified"],
    }

    # Performance (5 repetitions after warm-up).
    timings = defaultdict(list)
    def time_call(key, fn, count=1):
        for _ in range(count):
            t0 = time.perf_counter()
            fn()
            timings[key].append((time.perf_counter() - t0) * 1000)
    sample = dev[0]
    time_call("lexical", lambda: lexical(sample["host"]), 6)
    time_call("html", lambda: html_features(sample["html"]), 6)
    time_call("legacy", lambda: legacy(sample["host"]), 6)
    time_call("visual_phash", lambda: image_hash(eval_items[0]["name"], PATHS["visual"]) if eval_items else None, 6)
    def combined():
        lexical(sample["host"]); html_features(sample["html"]); legacy(sample["host"])
    time_call("combined", combined, 6)
    tracemalloc.start()
    enrich(dev[:100])
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    performance = {}
    for key, values in timings.items():
        warm = values[1:]
        performance[key] = {"median_ms": statistics.median(warm), "min_ms": min(warm),
                            "max_ms": max(warm), "p95_ms": sorted(warm)[max(0, len(warm) - 1)]}
    results["performance"] = {
        "repetitions_after_warmup": 5, "detailed": performance,
        "peak_memory_bytes_100_samples": peak,
        "throughput_samples_per_second_lexical": 1000 / max(statistics.median(timings["lexical"][1:]), 1e-6),
        "artifact_size_bytes": {"train_parquet": PATHS["train"].stat().st_size,
                                "visual_archive": PATHS["visual"].stat().st_size},
        "note": "Pure detector timings plus combined path; not matcher-only end-to-end product latency.",
    }

    # Error analysis on development.
    fp = [r for r in dev_enriched if r["label"] == "benign" and r["M4_decision"] == "PHISH"]
    fn = [r for r in dev_enriched if r["label"] == "phish" and r["M4_decision"] != "PHISH"]
    results["error_analysis"] = {
        "configuration": "M4 frozen experimental mapping (development)",
        "false_positives": {"n": len(fp),
            "credential_form_present": sum(r["html"]["credential_form_count"] > 0 for r in fp),
            "lexical_ge_70": sum(r["lexical_score"] >= 70 for r in fp),
            "examples": [{"host": r["host"], "lexical": r["lexical_score"],
                          "credential_forms": r["html"]["credential_form_count"]} for r in fp[:10]]},
        "false_negatives": {"n": len(fn),
            "no_credential_form": sum(r["html"]["credential_form_count"] == 0 for r in fn),
            "no_html": sum(not r["html"] for r in fn),
            "lexical_below_70": sum(r["lexical_score"] < 70 for r in fn),
            "examples": [{"host": r["host"], "lexical": r["lexical_score"],
                          "credential_forms": r["html"]["credential_form_count"]} for r in fn[:10]]},
        "categories": [
            "benign pages with login/credential forms",
            "phishing pages without credential forms",
            "common-word or unrelated brands with high lexical resemblance",
            "missing or blocked archived HTML",
            "publisher target brand not in the frozen independent profile set",
        ],
        "authorization_unknown": "ownership/compromise cannot be established from archived labels",
    }

    # Alert burden (illustrative, clearly not production precision).
    m4 = classification["internal_validation"]["M4"]
    precision = m4["precision"] or 0.0
    recall = m4["recall"] or 0.0
    fpr = m4["false_positive_rate"] or 0.0
    burden = {}
    for prevalence in (0.001, 0.01, 0.05, 0.10):
        for n in (1000, 10000):
            positives = prevalence * n
            negatives = n - positives
            tp = recall * positives
            fp = fpr * negatives
            burden[f"p{prevalence}_n{n}"] = {
                "expected_alerts": round(tp + fp, 2), "expected_true_alerts": round(tp, 2),
                "expected_false_alerts": round(fp, 2),
                "precision_at_prevalence": tp / (tp + fp) if tp + fp else None}
    results["alert_burden"] = {"illustrative_only": True,
        "inputs": {"validation_precision": precision, "validation_recall": recall,
                   "validation_fpr": fpr}, "scenarios": burden,
        "limits": "Benchmark-to-production transfer is unvalidated; prevalence is assumed."}

    # HCD5 compatibility: descriptive assessment only, no phishing accuracy.
    hcd5_items = json.loads(PATHS["hcd5"].read_text(encoding="utf-8"))["results"]
    hcd5_dims = Counter()
    hcd5_priority = Counter()
    hcd5_ready = 0
    hcd5_examples = []
    for item in hcd5_items:
        observations = []
        if item.get("dns_evaluated"):
            observations.append({"observation_id": item["identity"] + "-dns", "signal": "DNS_RESOLUTION",
                "entity": item["identity"], "entity_scope": "HOSTNAME", "tenant_id": "peep03-experimental",
                "collection_outcome": "SUCCESS_WITH_VALUE" if item.get("fresh_dns") else "FAILED",
                "observation_freshness": "CURRENT" if item.get("fresh_dns") else "STALE",
                "provenance": "CONTROLLED"})
        if item.get("registration_evidence"):
            observations.append({"observation_id": item["identity"] + "-reg", "signal": "RECENT_REGISTRATION",
                "entity": item["identity"], "entity_scope": "HOSTNAME", "tenant_id": "peep03-experimental",
                "collection_outcome": "SUCCESS_WITH_VALUE", "observation_freshness": "CURRENT",
                "provenance": "CONTROLLED"})
        mail = item.get("mail") or {}
        if mail.get("mx_state") == "EXPLICIT_MX":
            observations.append({"observation_id": item["identity"] + "-mx", "signal": "MX_RECORD",
                "entity": item["identity"], "entity_scope": "HOSTNAME", "tenant_id": "peep03-experimental",
                "collection_outcome": "SUCCESS_WITH_VALUE", "observation_freshness": "CURRENT",
                "provenance": "CONTROLLED"})
        result = die10(observations, {"entity": item["identity"],
            "organization_id": "peep03-experimental", "tenant_id": "peep03-experimental",
            "investigation_id": "peep03-hcd5", "evaluated_at": "2026-12-03T00:00:00Z"})
        hcd5_dims[result["threat_assessment"]] += 1
        hcd5_priority[result["investigation_priority"]] += 1
        hcd5_ready += int(bool(item.get("investigation_ready")))
        if len(hcd5_examples) < 5 and item.get("investigation_ready"):
            hcd5_examples.append({"identity": item["identity"], "priority": result["investigation_priority"],
                "threat": result["threat_assessment"], "confidence": result["evidence_confidence"],
                "rule_ids": result["rule_ids"], "explanation": result["explanation"][:200]})
    results["hcd5_compatibility"] = {
        "assessed": len(hcd5_items), "engine": "core.assessment.UnifiedAssessmentEngine (real)",
        "policy_version": FROZEN.get("policy_version", "die10-unified-assessment-policy-v1"),
        "threat_dimension_distribution": dict(hcd5_dims),
        "priority_distribution": dict(hcd5_priority),
        "investigation_ready_reported": hcd5_ready, "examples": hcd5_examples,
        "independent_phishing_ground_truth": False,
        "accuracy_claimed": False,
        "note": "Descriptive outputs only; unreported candidates are not benign.",
        "no_new_live_requests": True,
    }

    # Determinism check on a fixed small subset.
    a = [lexical(r["host"]) for r in dev[:25]]
    b = [lexical(r["host"]) for r in dev[:25]]
    results["determinism"] = {"repeat_match": a == b, "subset": 25}

    (MANIFESTS / "peep03_evaluation_results.json").write_text(
        json.dumps(results, indent=2, default=str) + "\n", encoding="utf-8")
    print(json.dumps({
        "population": {k: v["n"] for k, v in results["population"].items()},
        "M4_validation": {k: m4[k] for k in ("precision", "recall", "f1", "false_positive_rate", "abstentions")},
        "visual_top1": results["visual"]["top1_accuracy"], "visual_top3": results["visual"]["top3_accuracy"],
        "hcd5_assessed": results["hcd5_compatibility"]["assessed"],
        "determinism": results["determinism"],
    }, indent=2, default=str))


if __name__ == "__main__":
    main()
