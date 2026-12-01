#!/usr/bin/env python
"""PEEP-02-FINAL: Prospective discovery evaluation runner.

Offline-capable runner for sealed prediction manifests and outcome evaluation.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

STUDY_DIR = Path(os.environ.get("PEEP_STUDY_DIR", "C:/Users/hm/AppData/Local/Temp/opencode/peep_study"))
STUDY_DIR.mkdir(parents=True, exist_ok=True)


def init_study(study_id: str, brands: list[str]) -> dict:
    """Initialize a prospective evaluation study."""
    study = {
        "study_id": study_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "status": "initialized",
        "brands": brands,
        "brand_count": len(brands),
        "predictions": [],
        "outcomes": [],
        "lifecycle": ["initialized"],
    }
    path = STUDY_DIR / f"{study_id}.json"
    with open(path, "w") as f:
        json.dump(study, f, indent=2)
    return study


def freeze_brands(study_id: str, brands: list[str]) -> dict:
    """Freeze brand profiles (immutable after this point)."""
    path = STUDY_DIR / f"{study_id}.json"
    with open(path) as f:
        study = json.load(f)
    if "brands_frozen" in study.get("lifecycle", []):
        raise ValueError("Brands already frozen")
    study["brands"] = brands
    study["brands_frozen_at"] = datetime.now(timezone.utc).isoformat()
    study["brands_hash"] = hashlib.sha256(json.dumps(sorted(brands)).encode()).hexdigest()
    study["lifecycle"].append("brands_frozen")
    study["status"] = "brands_frozen"
    with open(path, "w") as f:
        json.dump(study, f, indent=2)
    return study


def freeze_config(study_id: str, config: dict) -> dict:
    """Freeze discovery strategy configuration (immutable after this point)."""
    path = STUDY_DIR / f"{study_id}.json"
    with open(path) as f:
        study = json.load(f)
    if "config_frozen" in study.get("lifecycle", []):
        raise ValueError("Config already frozen")
    study["config"] = config
    study["config_hash"] = hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()
    study["config_frozen_at"] = datetime.now(timezone.utc).isoformat()
    study["lifecycle"].append("config_frozen")
    study["status"] = "config_frozen"
    with open(path, "w") as f:
        json.dump(study, f, indent=2)
    return study


def import_observations(study_id: str, obs_date: str, domains: list[str]) -> dict:
    """Import a dated observation snapshot."""
    path = STUDY_DIR / f"{study_id}.json"
    with open(path) as f:
        study = json.load(f)
    if "predictions_sealed" in study.get("lifecycle", []):
        raise ValueError("Cannot import observations after predictions sealed")
    obs = {"date": obs_date, "count": len(domains), "imported_at": datetime.now(timezone.utc).isoformat()}
    study.setdefault("observations", []).append(obs)
    # Store domains in separate file
    obs_path = STUDY_DIR / f"{study_id}_obs_{obs_date}.json"
    with open(obs_path, "w") as f:
        json.dump({"date": obs_date, "domains": domains}, f)
    study["lifecycle"].append(f"obs_imported_{obs_date}")
    with open(path, "w") as f:
        json.dump(study, f, indent=2)
    return study


def generate_predictions(study_id: str, brand: str, candidates: list[dict]) -> dict:
    """Generate and persist immutable prediction manifest for a brand."""
    path = STUDY_DIR / f"{study_id}.json"
    with open(path) as f:
        study = json.load(f)
    if "predictions_sealed" in study.get("lifecycle", []):
        raise ValueError("Predictions already sealed")
    pred = {
        "brand": brand,
        "prediction_timestamp": datetime.now(timezone.utc).isoformat(),
        "candidate_count": len(candidates),
        "candidates": candidates,
        "sealed": False,
    }
    study.setdefault("predictions", []).append(pred)
    with open(path, "w") as f:
        json.dump(study, f, indent=2)
    return study


def seal_predictions(study_id: str) -> dict:
    """Seal all predictions (immutable after this point)."""
    path = STUDY_DIR / f"{study_id}.json"
    with open(path) as f:
        study = json.load(f)
    if "predictions_sealed" in study.get("lifecycle", []):
        raise ValueError("Already sealed")
    for pred in study.get("predictions", []):
        pred["sealed"] = True
        pred["sealed_at"] = datetime.now(timezone.utc).isoformat()
        pred["prediction_hash"] = hashlib.sha256(json.dumps(pred["candidates"]).encode()).hexdigest()
    study["lifecycle"].append("predictions_sealed")
    study["status"] = "predictions_sealed"
    study["sealed_at"] = datetime.now(timezone.utc).isoformat()
    with open(path, "w") as f:
        json.dump(study, f, indent=2)
    return study


def import_outcomes(study_id: str, outcome_date: str, labels) -> dict:
    """Import independently obtained outcome labels (cannot modify predictions)."""
    if isinstance(labels, str):
        with open(labels) as f:
            labels = json.load(f)
    path = STUDY_DIR / f"{study_id}.json"
    with open(path) as f:
        study = json.load(f)
    if "predictions_sealed" not in study.get("lifecycle", []):
        raise ValueError("Predictions must be sealed before outcome import")
    outcome = {"date": outcome_date, "count": len(labels), "imported_at": datetime.now(timezone.utc).isoformat()}
    study.setdefault("outcomes", []).append(outcome)
    outcome_path = STUDY_DIR / f"{study_id}_outcomes_{outcome_date}.json"
    with open(outcome_path, "w") as f:
        json.dump({"date": outcome_date, "labels": labels}, f)
    study["lifecycle"].append(f"outcomes_imported_{outcome_date}")
    with open(path, "w") as f:
        json.dump(study, f, indent=2)
    return study


def evaluate_study(study_id: str) -> dict:
    """Evaluate matured observation cohort against sealed predictions."""
    path = STUDY_DIR / f"{study_id}.json"
    with open(path) as f:
        study = json.load(f)
    if "predictions_sealed" not in study.get("lifecycle", []):
        raise ValueError("Predictions not sealed")
    if not study.get("outcomes"):
        return {"status": "no_outcomes", "message": "No outcome labels imported yet"}

    # Load all outcomes
    all_labels = {}
    for outcome in study.get("outcomes", []):
        op = STUDY_DIR / f"{study_id}_outcomes_{outcome['date']}.json"
        if op.exists():
            with open(op) as f:
                data = json.load(f)
                all_labels.update(data.get("labels", {}))

    results = {"study_id": study_id, "evaluated_at": datetime.now(timezone.utc).isoformat(),
               "brands": {}, "summary": {}}
    total_known = 0
    total_hits = 0
    for pred in study.get("predictions", []):
        brand = pred["brand"]
        cands = [c["domain"] if isinstance(c, dict) else c for c in pred["candidates"]]
        known = {d for d, l in all_labels.items() if l.get("brand") == brand and l.get("label") == "phish"}
        hits = known & set(cands)
        total_known += len(known)
        total_hits += len(hits)
        results["brands"][brand] = {
            "candidates": len(cands),
            "known_phish": len(known),
            "hits": len(hits),
            "recall": round(len(hits) / len(known), 4) if known else None,
        }

    results["summary"] = {
        "total_brands": len(study.get("predictions", [])),
        "total_known_phish": total_known,
        "total_hits": total_hits,
        "overall_recall": round(total_hits / total_known, 4) if total_known else None,
    }
    return results


def main():
    import argparse
    parser = argparse.ArgumentParser(description="PEEP prospective discovery runner")
    sub = parser.add_subparsers(dest="command")

    init = sub.add_parser("init")
    init.add_argument("--study-id", required=True)
    init.add_argument("--brands", nargs="+", required=True)

    fb = sub.add_parser("freeze-brands")
    fb.add_argument("--study-id", required=True)
    fb.add_argument("--brands", nargs="+", required=True)

    fc = sub.add_parser("freeze-config")
    fc.add_argument("--study-id", required=True)
    fc.add_argument("--config", required=True)

    io = sub.add_parser("import-obs")
    io.add_argument("--study-id", required=True)
    io.add_argument("--date", required=True)
    io.add_argument("--file", required=True)

    gp = sub.add_parser("gen-preds")
    gp.add_argument("--study-id", required=True)
    gp.add_argument("--brand", required=True)
    gp.add_argument("--candidates", required=True)

    sp = sub.add_parser("seal")
    sp.add_argument("--study-id", required=True)

    iout = sub.add_parser("import-outcomes")
    iout.add_argument("--study-id", required=True)
    iout.add_argument("--date", required=True)
    iout.add_argument("--file", required=True)

    ev = sub.add_parser("evaluate")
    ev.add_argument("--study-id", required=True)

    args = parser.parse_args()

    if args.command == "init":
        s = init_study(args.study_id, args.brands)
        print(f"Study initialized: {s['study_id']}, {s['brand_count']} brands")
    elif args.command == "freeze-brands":
        s = freeze_brands(args.study_id, args.brands)
        print(f"Brands frozen: {s['brands_hash']}")
    elif args.command == "freeze-config":
        with open(args.config) as f:
            cfg = json.load(f)
        s = freeze_config(args.study_id, cfg)
        print(f"Config frozen: {s['config_hash']}")
    elif args.command == "import-obs":
        with open(args.file) as f:
            data = json.load(f)
        domains = data.get("domains", data) if isinstance(data, dict) else data
        s = import_observations(args.study_id, args.date, domains)
        print(f"Imported {len(domains)} observations for {args.date}")
    elif args.command == "gen-preds":
        with open(args.candidates) as f:
            cands = json.load(f)
        s = generate_predictions(args.study_id, args.brand, cands)
        print(f"Generated predictions for {args.brand}: {len(cands)} candidates")
    elif args.command == "seal":
        s = seal_predictions(args.study_id)
        print(f"Predictions sealed at {s['sealed_at']}")
    elif args.command == "import-outcomes":
        with open(args.file) as f:
            labels = json.load(f)
        s = import_outcomes(args.study_id, args.date, labels)
        print(f"Imported outcomes for {args.date}: {len(labels)} labels")
    elif args.command == "evaluate":
        r = evaluate_study(args.study_id)
        print(json.dumps(r, indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
