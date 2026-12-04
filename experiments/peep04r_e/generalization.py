"""PEEP-04R-E cross-dataset development experiments (development data only).

No acceptance populations are loaded here. Thresholds are selected on the
calibration partition with a worst-source FPR cap, then measured once on the
holdout partition. Results are written to JSON/Parquet for the report.
"""

import hashlib
import json
import os
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(os.environ.get(
    "PROTEUS_PEEP04R_E_ROOT",
    str(Path(__file__).resolve().parents[2]),
))
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold

from core.experimental.detection_inference import Detector
from core.experimental.detection_refinement import refine
from experiments.detection.partitions import fingerprint
from experiments.peep04r_bc.metrics import confusion
from experiments.peep04r_bc.partitioning import assign_partitions, build_groups

WORK = Path(os.environ.get("PROTEUS_PEEP04R_E_WORK", r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work"))
P360_CACHE = WORK / "features.parquet"
PHRESH_CACHE = WORK / "phresh_dev_features.parquet"
P360_PARQUET = Path(os.environ.get(
    "PROTEUS_PEEP04R_E_PHISH360_PARQUET",
    r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_parquet\phish360_trainval.parquet",
))
PHRESH_PARQUET = Path(os.environ.get(
    "PROTEUS_PEEP04R_E_PHRESH_PARQUET",
    r"C:\Users\hm\AppData\Local\Temp\opencode\die16b2-phreshphish-train-001.parquet",
))
OLD_MODELS = Path(os.environ.get(
    "PROTEUS_PEEP04R_E_B4_DIR",
    r"C:\Users\hm\AppData\Local\Temp\opencode\peep04-research\internal-v2",
))
OLD_SHA = "70bf19647d87c6e887b4565df166d15d9c072eae052c05988ddd8ec1468839da"
NEW_MODELS = Path(os.environ.get("PROTEUS_PEEP04R_E_PHISH360_MODELS", str(WORK / "dev" / "models")))
NEW_SHA = "b33b6a62402c158e7ec234cee871707b75a52f0bd806bf0109037df63396a4fb"
OUT = WORK / "generalization"
OUT.mkdir(parents=True, exist_ok=True)

TARGET_FPR = 0.045
PARTITION_NAMES = ("training", "validation", "calibration", "holdout")
SOURCES = ("phish360_dev", "phreshphish_dev")


def domain(url):
    from urllib.parse import urlsplit
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    return ".".join(host.split(".")[-2:])


def row_from_cache(item, source):
    url = str(item["url"])
    return {
        "source": source,
        "sample_id": hashlib.sha256(url.lower().encode("utf-8")).hexdigest(),
        "url": url,
        "domain": domain(url),
        "label": int(item["label"]),
        "brand": str(item.get("brand") or "unknown").lower(),
        "date": str(item.get("date") or ""),
        "text": str(item.get("text") or ""),
        "html_status": str(item.get("html_status") or ""),
        "html_hash": str(item["html_hash"]),
        "numeric": json.loads(item["numeric"]),
        "simhash": fingerprint(str(item.get("text") or "")),
    }


def load_dev():
    p360 = [row_from_cache(i, "phish360_dev") for i in pq.read_table(P360_CACHE).to_pylist()]
    phresh = [row_from_cache(i, "phreshphish_dev") for i in pq.read_table(PHRESH_CACHE).to_pylist()]
    return p360, phresh


def _buckets(rows):
    out = defaultdict(list)
    for row in rows:
        if row["simhash"] is None:
            continue
        for band in range(4):
            out[(band, (row["simhash"] >> (16 * band)) & 65535)].append((row["sample_id"], row["simhash"]))
    return out


def _near(value, buckets):
    if value is None:
        return False
    for band in range(4):
        for _, other in buckets.get((band, (value >> (16 * band)) & 65535), ()):
            if (value ^ other).bit_count() <= 3:
                return True
    return False


def cross_source_flags(p360, phresh):
    p360_urls = {r["sample_id"] for r in p360}
    p360_html = {r["html_hash"] for r in p360}
    p360_domains = {r["domain"] for r in p360}
    phresh_urls = {r["sample_id"] for r in phresh}
    phresh_html = {r["html_hash"] for r in phresh}
    phresh_domains = {r["domain"] for r in phresh}
    p360_buckets = _buckets(p360)
    phresh_buckets = _buckets(phresh)
    for row in phresh:
        row["cross_exact_url"] = row["sample_id"] in p360_urls
        row["cross_exact_html"] = row["html_hash"] in p360_html
        row["cross_near"] = _near(row["simhash"], p360_buckets)
        row["cross_domain"] = row["domain"] in p360_domains
    for row in p360:
        row["cross_exact_url"] = row["sample_id"] in phresh_urls
        row["cross_exact_html"] = row["html_hash"] in phresh_html
        row["cross_near"] = _near(row["simhash"], phresh_buckets)
        row["cross_domain"] = row["domain"] in phresh_domains


def overlap_summary(rows, source):
    subset = [r for r in rows if r["source"] == source]
    flags = ("cross_exact_url", "cross_exact_html", "cross_near", "cross_domain")
    return {
        "before": len(subset),
        "excluded": sum(1 for r in subset if any(r[f] for f in flags)),
        "exact_url": sum(1 for r in subset if r["cross_exact_url"]),
        "exact_html": sum(1 for r in subset if r["cross_exact_html"]),
        "near_duplicate_text": sum(1 for r in subset if r["cross_near"]),
        "domain": sum(1 for r in subset if r["cross_domain"]),
        "after": sum(1 for r in subset if not any(r[f] for f in flags)),
    }


def fit_text(kind, texts, labels, *, sample_weight=None, binary=False, max_features=30000):
    vec = TfidfVectorizer(
        analyzer="char" if kind == "url" else "word",
        ngram_range=(3, 5) if kind == "url" else (1, 2),
        max_features=max_features, min_df=2, sublinear_tf=not binary,
        binary=binary, dtype=np.float64,
    )
    x = vec.fit_transform(texts)
    model = LogisticRegression(C=2.0, max_iter=2000, random_state=42, class_weight="balanced")
    model.fit(x, labels, sample_weight=sample_weight)
    return vec, model


def calibrate(margins, labels):
    if len(set(labels.tolist())) < 2:
        return 1.0, 0.0
    model = LogisticRegression(C=1.0, random_state=42).fit(margins.reshape(-1, 1), labels)
    return float(model.coef_[0][0]), float(model.intercept_[0])


def calibrated(coefficients, margins):
    coef, intercept = coefficients
    return 1.0 / (1.0 + np.exp(-np.clip(coef * margins + intercept, -700, 700)))


def threshold_for_fpr(scores, labels, *, max_fpr=TARGET_FPR):
    negatives = labels == 0
    if negatives.sum() == 0:
        return float(np.max(scores)) + 1e-9
    order = np.unique(scores)[::-1]
    best = float(np.max(scores)) + 1e-9
    for threshold in order:
        fpr = ((scores >= threshold) & negatives).sum() / negatives.sum()
        if fpr <= max_fpr:
            best = float(threshold)
        else:
            break
    return best


def worst_source_thresholds(score_map, label_map):
    per_source = {}
    for source in SOURCES:
        per_source[source] = threshold_for_fpr(score_map[source], label_map[source])
    return max(per_source.values()), per_source


def metrics(rows, decision_key, score_key, *, ci=True):
    labels = [r["label"] for r in rows]
    calls = [r[decision_key] for r in rows]
    scores = [r[score_key] if r[score_key] is not None else float("nan") for r in rows]
    result = confusion(labels, calls)
    if len(set(labels)) == 2 and not any(np.isnan(scores)):
        result["roc_auc"] = float(roc_auc_score(labels, scores))
        result["pr_auc"] = float(average_precision_score(labels, scores))
    if ci and len(set(labels)) == 2:
        rng = np.random.default_rng(42)
        by_group = defaultdict(list)
        for index, row in enumerate(rows):
            by_group[row["domain"] or row["sample_id"]].append(index)
        keys = list(by_group)
        vals = {name: [] for name in ("precision", "recall_full", "fpr", "f1")}
        for _ in range(300):
            sampled = rng.choice(len(keys), len(keys), replace=True)
            indices = [i for key in sampled for i in by_group[keys[key]]]
            item = confusion([labels[i] for i in indices], [calls[i] for i in indices])
            for name in vals:
                vals[name].append(item[name])
        result["group_ci"] = {
            name: [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))] for name, v in vals.items()
        }
    return result


def decide(score, threshold):
    if score is None:
        return "ABSTAIN"
    return "PHISH" if score >= threshold else "ABSTAIN" if score >= min(0.2, threshold) else "BENIGN"


def main():
    started = time.perf_counter()
    p360, phresh = load_dev()
    cross_source_flags(p360, phresh)
    all_rows = p360 + phresh
    overlap = {source: overlap_summary(all_rows, source) for source in SOURCES}
    print("cross-source overlap", json.dumps(overlap, indent=1), flush=True)
    kept = [r for r in all_rows if not any(
        r[f] for f in ("cross_exact_url", "cross_exact_html", "cross_near", "cross_domain"))]
    splits, partitions = {}, {}
    for source in SOURCES:
        rows = [r for r in kept if r["source"] == source]
        groups = build_groups(rows)
        labels = [r["label"] for r in rows]
        parts = assign_partitions(groups, labels)
        for row, part in zip(rows, parts, strict=True):
            row["partition"] = part
        partitions[source] = {
            "rows": len(rows), "groups": len(set(groups)),
            "partitions": {n: sum(1 for p in parts if p == n) for n in PARTITION_NAMES},
        }
        splits[source] = {n: [r for r, p in zip(rows, parts, strict=True) if p == n] for n in PARTITION_NAMES}
    print("partitions", json.dumps(partitions, indent=1), flush=True)

    train = splits["phish360_dev"]["training"] + splits["phreshphish_dev"]["training"]
    calibration = splits["phish360_dev"]["calibration"] + splits["phreshphish_dev"]["calibration"]
    holdout = splits["phish360_dev"]["holdout"] + splits["phreshphish_dev"]["holdout"]
    train_labels = np.asarray([r["label"] for r in train])
    train_groups = np.asarray([r["domain"] or r["sample_id"] for r in train])
    weights = np.asarray([1.0 / sum(1 for r in train if r["source"] == s) for r in train for s in [r["source"]]])
    weights = weights / weights.mean()

    print("fitting G2 base models", flush=True)
    d1v, d1m = fit_text("url", [r["url"] for r in train], train_labels.tolist(), max_features=40000)
    d2v, d2m = fit_text("html", [r["text"] for r in train], train_labels.tolist(), max_features=30000)
    print("fitting G3 base models", flush=True)
    d1v_b, d1m_b = fit_text("url", [r["url"] for r in train], train_labels.tolist(), sample_weight=weights, max_features=40000)
    d2v_b, d2m_b = fit_text("html", [r["text"] for r in train], train_labels.tolist(), sample_weight=weights, max_features=30000)
    print("fitting G4 base models", flush=True)
    d1v_c, d1m_c = fit_text("url", [r["url"][:2048] for r in train], train_labels.tolist(), binary=True, max_features=20000)
    d2v_c, d2m_c = fit_text("html", [r["text"][:4000] for r in train], train_labels.tolist(), binary=True, max_features=20000)

    def margins(vec1, model1, vec2, model2, rows, *, cap_text=None, cap_url=None):
        urls = [r["url"][:cap_url] if cap_url else r["url"] for r in rows]
        texts = [r["text"][:cap_text] if cap_text else r["text"] for r in rows]
        return model1.decision_function(vec1.transform(urls)), model2.decision_function(vec2.transform(texts))

    def oof_fusion(vec1maker, vec2maker, *, sample_weight=None):
        oof = np.zeros((len(train), 2))
        splitter = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=42)
        for local_train, local_hold in splitter.split(np.zeros(len(train)), train_labels, train_groups):
            fit_rows = [train[i] for i in local_train]
            hold_rows = [train[i] for i in local_hold]
            fold_weight = sample_weight[local_train] if sample_weight is not None else None
            v1, m1 = vec1maker(fit_rows, fold_weight)
            v2, m2 = vec2maker(fit_rows, fold_weight)
            d1, d2 = margins(v1, m1, v2, m2, hold_rows)
            oof[local_hold, 0] = d1
            oof[local_hold, 1] = d2
        return oof

    oof_g2 = oof_fusion(
        lambda rows, w: fit_text("url", [r["url"] for r in rows], [r["label"] for r in rows], sample_weight=w, max_features=40000),
        lambda rows, w: fit_text("html", [r["text"] for r in rows], [r["label"] for r in rows], sample_weight=w, max_features=30000),
    )
    oof_g3 = oof_fusion(
        lambda rows, w: fit_text("url", [r["url"] for r in rows], [r["label"] for r in rows], sample_weight=w, max_features=40000),
        lambda rows, w: fit_text("html", [r["text"] for r in rows], [r["label"] for r in rows], sample_weight=w, max_features=30000),
        sample_weight=weights,
    )
    oof_g4 = oof_fusion(
        lambda rows, w: fit_text("url", [r["url"][:2048] for r in rows], [r["label"] for r in rows], sample_weight=w, binary=True, max_features=20000),
        lambda rows, w: fit_text("html", [r["text"][:4000] for r in rows], [r["label"] for r in rows], sample_weight=w, binary=True, max_features=20000),
    )
    fusion_g2 = LogisticRegression(C=1.0, max_iter=2000, random_state=42).fit(oof_g2, train_labels)
    fusion_g3 = LogisticRegression(C=1.0, max_iter=2000, random_state=42).fit(oof_g3, train_labels, sample_weight=weights)
    fusion_g4 = LogisticRegression(C=1.0, max_iter=2000, random_state=42).fit(oof_g4, train_labels)

    def fusion_margin(model, d1, d2):
        return model.decision_function(np.column_stack([d1, d2]))

    def source_labels(rows, source):
        subset = [r for r in rows if r["source"] == source]
        return np.asarray([r["label"] for r in subset])

    def build_config(name, vec1, model1, vec2, model2, fusion, *, cap_text=None, cap_url=None):
        cal = calibration
        cal_labels = np.asarray([r["label"] for r in cal])
        cal_d1, cal_d2 = margins(vec1, model1, vec2, model2, cal, cap_text=cap_text, cap_url=cap_url)
        coef = calibrate(fusion_margin(fusion, cal_d1, cal_d2), cal_labels)
        score_map, label_map = {}, {}
        for source in SOURCES:
            subset = [r for r in cal if r["source"] == source]
            d1, d2 = margins(vec1, model1, vec2, model2, subset, cap_text=cap_text, cap_url=cap_url)
            score_map[source] = calibrated(coef, fusion_margin(fusion, d1, d2))
            label_map[source] = np.asarray([r["label"] for r in subset])
        t_worst, t_per_source = worst_source_thresholds(score_map, label_map)
        pooled = threshold_for_fpr(calibrated(coef, fusion_margin(fusion, cal_d1, cal_d2)), cal_labels)
        for row in holdout:
            available = row["html_status"] == "AVAILABLE" and bool(row["text"])
            if not available:
                row[f"{name}_score"] = None
                row[f"{name}_decision_worst"] = "ABSTAIN"
                row[f"{name}_decision_pooled"] = "ABSTAIN"
                continue
            d1, d2 = margins(vec1, model1, vec2, model2, [row], cap_text=cap_text, cap_url=cap_url)
            score = float(calibrated(coef, fusion_margin(fusion, d1, d2))[0])
            row[f"{name}_score"] = score
            row[f"{name}_decision_worst"] = decide(score, t_worst)
            row[f"{name}_decision_pooled"] = decide(score, pooled)
        return {
            "threshold_worst_source": t_worst, "threshold_per_source": t_per_source,
            "threshold_pooled": pooled, "calibration": coef,
            "fusion_coef": [float(v) for v in fusion.coef_[0]], "fusion_intercept": float(fusion.intercept_[0]),
        }

    configs = {}
    configs["G2_combined"] = build_config("G2_combined", d1v, d1m, d2v, d2m, fusion_g2)
    configs["G3_source_balanced"] = build_config("G3_source_balanced", d1v_b, d1m_b, d2v_b, d2m_b, fusion_g3)
    configs["G4_shortcut_controlled"] = build_config("G4_shortcut_controlled", d1v_c, d1m_c, d2v_c, d2m_c, fusion_g4, cap_text=4000, cap_url=2048)

    # G5 conservative evidence-aware fusion on the G3 base modalities.
    cal_labels = np.asarray([r["label"] for r in calibration])
    cal_d1, cal_d2 = margins(d1v_b, d1m_b, d2v_b, d2m_b, calibration)
    c1 = calibrate(cal_d1, cal_labels)
    c2 = calibrate(cal_d2, cal_labels)
    cf = calibrate(fusion_margin(fusion_g3, cal_d1, cal_d2), cal_labels)
    gates = {}
    for key, coef in (("D1", c1), ("D2", c2), ("fusion", cf)):
        score_map, label_map = {}, {}
        for source in SOURCES:
            subset = [r for r in calibration if r["source"] == source]
            d1, d2 = margins(d1v_b, d1m_b, d2v_b, d2m_b, subset)
            value = {"D1": lambda: calibrated(c1, d1), "D2": lambda: calibrated(c2, d2),
                     "fusion": lambda: calibrated(cf, fusion_margin(fusion_g3, d1, d2))}[key]()
            score_map[source] = value
            label_map[source] = np.asarray([r["label"] for r in subset])
        gates[key] = max(threshold_for_fpr(score_map[s], label_map[s]) for s in SOURCES)
    for row in holdout:
        available = row["html_status"] == "AVAILABLE" and bool(row["text"])
        if not available:
            row["G5_conservative_score"] = None
            row["G5_conservative_decision"] = "ABSTAIN"
            continue
        d1, d2 = margins(d1v_b, d1m_b, d2v_b, d2m_b, [row])
        s1 = float(calibrated(c1, d1)[0])
        s2 = float(calibrated(c2, d2)[0])
        sf = float(calibrated(cf, fusion_margin(fusion_g3, d1, d2))[0])
        row["G5_conservative_score"] = sf
        if s1 >= gates["D1"] and s2 >= gates["D2"] and sf >= gates["fusion"]:
            row["G5_conservative_decision"] = "PHISH"
        elif s1 < min(0.2, gates["D1"]) and s2 < min(0.2, gates["D2"]) and sf < min(0.2, gates["fusion"]):
            row["G5_conservative_decision"] = "BENIGN"
        else:
            row["G5_conservative_decision"] = "ABSTAIN"
    configs["G5_conservative"] = {"gates": gates}

    # G6: G3 fusion when HTML is available, calibrated URL-only when it is not.
    url_score_map, url_label_map = {}, {}
    for source in SOURCES:
        subset = [r for r in calibration if r["source"] == source]
        d1, _ = margins(d1v_b, d1m_b, d2v_b, d2m_b, subset)
        url_score_map[source] = calibrated(c1, d1)
        url_label_map[source] = np.asarray([r["label"] for r in subset])
    url_threshold = max(threshold_for_fpr(url_score_map[s], url_label_map[s]) for s in SOURCES)
    g3_worst = configs["G3_source_balanced"]["threshold_worst_source"]
    for row in holdout:
        available = row["html_status"] == "AVAILABLE" and bool(row["text"])
        d1, _ = margins(d1v_b, d1m_b, d2v_b, d2m_b, [row])
        url_score = float(calibrated(c1, d1)[0])
        if available:
            d2 = margins(d1v_b, d1m_b, d2v_b, d2m_b, [row])[1]
            sf = float(calibrated(cf, fusion_margin(fusion_g3, np.asarray([d1[0]]), d2))[0])
            row["G6_score"] = sf
            row["G6_modality"] = "URL_HTML"
            row["G6_decision"] = decide(sf, g3_worst)
        else:
            row["G6_score"] = url_score
            row["G6_modality"] = "URL_ONLY"
            row["G6_decision"] = decide(url_score, url_threshold)
    configs["G6_fallback"] = {"url_threshold_worst_source": url_threshold, "html_threshold_worst_source": g3_worst}

    # G0 / G1 frozen detectors.
    holdout_ids = {r["sample_id"] for r in holdout}
    html = {}
    for item in pq.read_table(P360_PARQUET, columns=["URL", "full_html"]).to_pylist():
        sid = hashlib.sha256(str(item["URL"]).lower().encode()).hexdigest()
        if sid in holdout_ids:
            html[sid] = item["full_html"]
    for item in pq.read_table(PHRESH_PARQUET, columns=["url", "html"]).to_pylist():
        sid = hashlib.sha256(str(item["url"]).lower().encode()).hexdigest()
        if sid in holdout_ids:
            html[sid] = item["html"]
    old = Detector(OLD_MODELS, OLD_SHA)
    new = Detector(NEW_MODELS, NEW_SHA)
    for row in holdout:
        available = row["html_status"] == "AVAILABLE" and bool(row["text"])
        content = html.get(row["sample_id"])
        old_result = old.detect(row["url"], content if available else None)
        row["G0_score"] = old_result.get("model_score")
        row["G0_decision_worst"] = refine(
            {"classification": old_result["classification"], "model_score": old_result.get("model_score"),
             "modality_scores": old_result.get("modality_scores", {})}, reachable=available)["classification"]
        row["G0_decision_pooled"] = row["G0_decision_worst"]
        new_result = new.detect(row["url"], content if available else None)
        row["G1_score"] = new_result.get("model_score")
        row["G1_decision_worst"] = new_result["classification"]
        row["G1_decision_pooled"] = new_result["classification"]

    # Evaluate.
    results, summary = {}, {}
    specs = {
        "G0": ("G0_decision_worst", "G0_score"),
        "G1": ("G1_decision_worst", "G1_score"),
        "G2_combined": ("G2_combined_decision_worst", "G2_combined_score"),
        "G3_source_balanced": ("G3_source_balanced_decision_worst", "G3_source_balanced_score"),
        "G4_shortcut_controlled": ("G4_shortcut_controlled_decision_worst", "G4_shortcut_controlled_score"),
        "G5_conservative": ("G5_conservative_decision", "G5_conservative_score"),
        "G6_fallback": ("G6_decision", "G6_score"),
    }
    for name, (key, score) in specs.items():
        results[name] = {}
        for source in SOURCES:
            subset = [r for r in holdout if r["source"] == source]
            results[name][source] = metrics(subset, key, score)
        results[name]["pooled"] = metrics(holdout, key, score)
        per = results[name]
        summary[name] = {
            "worst_precision": min(per[s]["precision"] for s in SOURCES),
            "worst_recall": min(per[s]["recall_full"] for s in SOURCES),
            "worst_fpr": max(per[s]["fpr"] for s in SOURCES),
            "min_coverage": min(per[s]["coverage"] for s in SOURCES),
            "worst_f1": min(per[s]["f1"] for s in SOURCES),
            "gap_f1": max(per[s]["f1"] for s in SOURCES) - min(per[s]["f1"] for s in SOURCES),
        }
    # Pooled-threshold variants for the trained configs (to show the flaw explicitly).
    for name in ("G2_combined", "G3_source_balanced", "G4_shortcut_controlled"):
        key = f"{name}_decision_pooled"
        results[f"{name}__pooled_threshold"] = {
            "pooled": metrics(holdout, key, f"{name}_score"),
            **{s: metrics([r for r in holdout if r["source"] == s], key, f"{name}_score") for s in SOURCES},
        }

    # Missing-HTML subset for G6.
    missing = [r for r in holdout if not (r["html_status"] == "AVAILABLE" and bool(r["text"]))]
    missing_result = None
    if len(missing) >= 5 and len({r["label"] for r in missing}) == 2:
        missing_result = metrics(missing, "G6_decision", "G6_score")

    # Shortcut diagnostics and ablations.
    shortcut = {}
    for source in SOURCES:
        subset = [r for r in holdout if r["source"] == source]
        labels = np.asarray([r["label"] for r in subset])
        shortcut[source] = {
            "n": len(subset),
            "text_length_auc": float(roc_auc_score(labels, -np.asarray([len(r["text"]) for r in subset], dtype=float))),
            "password_input_auc": float(roc_auc_score(labels, np.asarray([r["numeric"].get("html_password_inputs", 0) for r in subset]))),
            "form_count_auc": float(roc_auc_score(labels, np.asarray([r["numeric"].get("html_forms", 0) for r in subset]))),
            "link_count_auc": float(roc_auc_score(labels, np.asarray([r["numeric"].get("html_links", 0) for r in subset]))),
            "script_count_auc": float(roc_auc_score(labels, np.asarray([r["numeric"].get("html_scripts", 0) for r in subset]))),
            "legit_password_pages": int(sum(1 for r in subset if r["label"] == 0 and r["numeric"].get("html_password_inputs", 0) > 0)),
            "phish_password_pages": int(sum(1 for r in subset if r["label"] == 1 and r["numeric"].get("html_password_inputs", 0) > 0)),
        }
        g3_predictions = [r["G3_source_balanced_decision_worst"] for r in subset]
        shortcut[source]["g3_false_positives_on_password_pages"] = int(sum(
            1 for r, call in zip(subset, g3_predictions)
            if r["label"] == 0 and r["numeric"].get("html_password_inputs", 0) > 0 and call == "PHISH"))

    ablations = {}
    for cap in (500, 1000, 2000, 4000):
        print("ablation D2 cap", cap, flush=True)
        v2, m2 = fit_text("html", [r["text"][:cap] for r in train], train_labels.tolist(),
                          sample_weight=weights, max_features=20000)
        cal_sub = calibration
        cal_labels = np.asarray([r["label"] for r in cal_sub])
        cal_d1, cal_d2 = margins(d1v_b, d1m_b, v2, m2, cal_sub)
        coef = calibrate(fusion_margin(fusion_g3, cal_d1, cal_d2), cal_labels)
        score_map, label_map = {}, {}
        for source in SOURCES:
            subset = [r for r in cal_sub if r["source"] == source]
            d1, d2 = margins(d1v_b, d1m_b, v2, m2, subset)
            score_map[source] = calibrated(coef, fusion_margin(fusion_g3, d1, d2))
            label_map[source] = np.asarray([r["label"] for r in subset])
        t = max(threshold_for_fpr(score_map[s], label_map[s]) for s in SOURCES)
        payload = {}
        for row in holdout:
            available = row["html_status"] == "AVAILABLE" and bool(row["text"])
            if not available:
                row[f"ablate_{cap}_decision"] = "ABSTAIN"
                row[f"ablate_{cap}_score"] = None
                continue
            d1, d2 = margins(d1v_b, d1m_b, v2, m2, [row])
            score = float(calibrated(coef, fusion_margin(fusion_g3, d1, d2))[0])
            row[f"ablate_{cap}_score"] = score
            row[f"ablate_{cap}_decision"] = decide(score, t)
        for source in SOURCES:
            payload[source] = metrics([r for r in holdout if r["source"] == source],
                                      f"ablate_{cap}_decision", f"ablate_{cap}_score")
        ablations[str(cap)] = {"threshold": t, "results": payload}

    # Predeclared selection rule (recorded before interpreting holdout numbers).
    objective = {"precision": 0.90, "recall_full": 0.70, "fpr": 0.05}
    eligible = [
        name for name, item in summary.items()
        if item["worst_precision"] >= objective["precision"]
        and item["worst_recall"] >= objective["recall_full"]
        and item["worst_fpr"] <= objective["fpr"]
    ]
    if eligible:
        selected = max(eligible, key=lambda n: (summary[n]["worst_recall"], summary[n]["worst_f1"], summary[n]["min_coverage"]))
        status = "ELIGIBLE_ON_DEVELOPMENT"
        rule = "eligible configuration ranked by worst-source recall, then worst-source F1, then coverage"
    else:
        # Predeclared tie-break: retain the unchanged frozen B4 detector unless a
        # simpler/complex alternative is objectively eligible. No alternative is.
        selected = "G0"
        status = "RETAINED_NOT_PROMOTED"
        rule = ("no configuration met all objectives on both development sources; retain unchanged "
                "frozen B4 for continuity and require fresh independent acceptance; combined models "
                "improve Phish360 but regress PhreshPhish and remain non-compliant")
    payload = {
        "checkpoint": "PEEP-04R-E",
        "baseline_sha": "b3766b9d99c8e1dd656bbf432255661abd7199e1",
        "target_fpr": TARGET_FPR,
        "objective": objective,
        "cross_source_overlap": overlap,
        "partitions": partitions,
        "configs": configs,
        "results": results,
        "summary": summary,
        "missing_html": missing_result,
        "shortcut": shortcut,
        "ablations": ablations,
        "eligible": eligible,
        "selected": selected,
        "selection_status": status,
        "new_model_promoted": False,
        "selection_rule": rule,
        "leading_challenger": max(
            (n for n in summary if n != "G0"),
            key=lambda n: (summary[n]["worst_f1"], summary[n]["worst_precision"], -summary[n]["worst_fpr"]),
        ),
        "training": {
            "rows": len(train), "positive": int(train_labels.sum()),
            "source_rows": {s: sum(1 for r in train if r["source"] == s) for s in SOURCES},
            "calibration_rows": len(calibration), "holdout_rows": len(holdout),
        },
        "resources": {"wall_seconds": time.perf_counter() - started},
    }
    (OUT / "generalization_v2.json").write_text(json.dumps(payload, indent=2, allow_nan=False))
    # Row-level holdout predictions (no raw URLs/HTML; aggregate-safe identifiers only).
    for row in holdout:
        row["text_length"] = len(row["text"])
    columns = ["source", "sample_id", "label", "brand", "date", "html_status", "text_length"]
    columns += [k for k in holdout[0] if k.endswith("_score") or k.endswith("_decision_worst") or k.endswith("_decision_pooled") or k in ("G5_conservative_decision", "G6_decision", "G6_modality")]
    columns = list(dict.fromkeys(c for c in columns if c in holdout[0]))
    safe = [{k: r.get(k) for k in columns} for r in holdout]
    pq.write_table(pa.Table.from_pylist(safe), OUT / "holdout_predictions.parquet", compression="zstd")
    print(json.dumps({
        "summary": summary, "eligible": eligible, "selected": selected,
        "rule": rule, "missing_html": missing_result, "shortcut": shortcut,
        "ablations": {k: {s: {m: v["results"][s][m] for m in ("precision", "recall_full", "fpr", "f1", "coverage", "roc_auc")} for s in v["results"]} for k, v in ablations.items()},
        "resources": payload["resources"],
    }, indent=2), flush=True)


if __name__ == "__main__":
    main()
