"""Measured archived-image diagnostic with separately sourced reference icons."""
import argparse
import hashlib
import json
from pathlib import Path
import time
import os
import subprocess

from PIL import Image
from core.visual.hashing import phash, normalized_similarity
from experiments.detection.embeddings import VisionEncoder, nearest_reference
from experiments.detection.visual import ocr_image, identify_text, combine_brand_evidence

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    protocol = ROOT/"docs/peep/manifests/peep04_final_visual_protocol.json"
    spec = json.loads(protocol.read_text())
    encoder = VisionEncoder(args.model)
    references = {brand: args.data/(brand.lower()+"-reference.png") for brand in spec["reference_brands"]}
    gallery = {brand: encoder.embed(path, logo_asset=True) for brand, path in references.items()}
    hashes = {}
    for brand, path in references.items():
        with Image.open(path) as image:
            hashes[brand] = phash(image)
    records = []
    probes = {}
    for label in spec["labels"]:
        path = args.data/(label["id"]+".png")
        start = time.perf_counter()
        ocr = ocr_image(path)
        ocr_result = identify_text(ocr.get("text", ""), spec["ocr_aliases"])
        ocr_ms = (time.perf_counter()-start)*1000
        start = time.perf_counter()
        clip = nearest_reference(encoder.embed(path), gallery,
                                 spec["threshold"], spec["minimum_margin"])
        clip_ms = (time.perf_counter()-start)*1000
        with Image.open(path) as image:
            probe_hash = phash(image)
        probes[label["id"]] = probe_hash
        rankings = sorted([{"brand": brand, "similarity": normalized_similarity(probe_hash, h)}
                           for brand, h in hashes.items()], key=lambda r: -r["similarity"])
        accepted = rankings[0]["similarity"] >= .85 and rankings[0]["similarity"]-rankings[1]["similarity"] >= .05
        records.append({"id": label["id"], "expected_brand": label["brand"],
            "known_brand": label["brand"] in gallery, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "phash": {"brand": rankings[0]["brand"] if accepted else None, "top3": rankings},
            "ocr": ocr_result, "clip": clip, "combined": combine_brand_evidence(ocr_result, clip),
            "ocr_ms": ocr_ms, "clip_ms": clip_ms})
    stats = {}
    for method in ("phash", "ocr", "clip", "combined"):
        known = [r for r in records if r["known_brand"]]
        unknown = [r for r in records if not r["known_brand"]]
        top1 = sum(r[method].get("brand") == r["expected_brand"] for r in known)
        top3 = None if method == "combined" else sum(any(
            item["brand"] == r["expected_brand"] for item in r[method].get("top3", [])) for r in known)
        stats[method] = {"known_n": len(known), "accepted_correct": top1,
            "top1_accuracy_with_rejections": top1/len(known),
            "top3_correct": top3, "top3_accuracy": top3/len(known) if top3 is not None else None,
            "unknown_n": len(unknown), "unknown_rejected": sum(r[method].get("brand") is None for r in unknown),
            "incorrect_assignments": sum(r[method].get("brand") not in (None, r["expected_brand"]) for r in records),
            "per_brand": {brand: {"n": sum(r["expected_brand"] == brand for r in known),
                "correct": sum(r["expected_brand"] == brand and r[method].get("brand") == brand for r in known)}
                for brand in gallery}}
    duplicates = [{"left": a, "right": b, "similarity": normalized_similarity(probes[a], probes[b])}
                  for i, a in enumerate(probes) for b in list(probes)[i+1:]
                  if normalized_similarity(probes[a], probes[b]) >= .9]
    reference_checks = {}
    for brand, path in references.items():
        reference_checks[brand] = nearest_reference(encoder.embed(path, logo_asset=True), gallery)
    result = {"status": spec["status"], "protocol_sha256": hashlib.sha256(protocol.read_bytes()).hexdigest(),
        "reference_hashes": {b: hashlib.sha256(p.read_bytes()).hexdigest() for b,p in references.items()},
        "metrics": stats, "records": records, "near_duplicate_probe_pairs_phash_ge_0_9": duplicates,
        "exact_duplicate_probes": len(records)-len({r["sha256"] for r in records}),
        "reference_self_checks": reference_checks, "self_check_caveat": "Engineering check, not independent false-match accuracy",
        "legitimate_website_false_matches": "NOT_COMPUTABLE", "R6_classification": "NOT_COMPUTABLE",
        "available_images": len(records), "limitations": spec["limitations"]}
    result["peak_python_working_set_bytes"] = int(subprocess.check_output(
        ["powershell.exe", "-NoProfile", "-Command", f"(Get-Process -Id {os.getpid()}).PeakWorkingSet64"], text=True).strip())
    args.output.write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
