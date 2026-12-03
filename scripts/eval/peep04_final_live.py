"""Bounded ordinary retrieval of at most four existing HCD5-ready identities."""
import argparse
import hashlib
import json
from pathlib import Path
from uuid import uuid4

from scripts.eval.peep04_final_preflight import preflight
from scripts.eval.peep04_final_pipeline import pipeline
from core.experimental.inspection_controller import Controller


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--research", type=Path, required=True)
    parser.add_argument("--hcd5", type=Path, required=True)
    parser.add_argument("--models", type=Path, required=True)
    parser.add_argument("--vision-model", type=Path, required=True)
    args = parser.parse_args()
    preflight()
    source = args.hcd5/"verification-evidence.json"
    rows = json.loads(source.read_text())["results"]
    ready = sorted([r for r in rows if r.get("investigation_ready") and r.get("observed_identity")],
                   key=lambda r: r["identity"])
    selected = ready[:4]
    scope_path = args.research/"approved-hcd5-inspection-scope.json"
    if scope_path.exists():
        raise ValueError("scope_already_exists_no_implicit_expansion")
    scope = {"cohort": "existing-HCD5", "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
             "selection": "first four lexically sorted existing observed investigation-ready identities",
             "targets": [{"hostname": r["identity"], "permission": "ordinary-public-viewing",
                          "permission_basis": "Owner PEEP-04-FINAL explicitly authorizes ordinary noninteractive retrieval of existing eligible HCD5 cohort; access restrictions cause skip",
                          "permitted_sources": ["HCD5-retained-verification"]} for r in selected]}
    scope_path.write_text(json.dumps(scope, indent=2)+"\n")
    tenant = str(uuid4())
    controller = Controller(args.research)
    controller.configure(tenant, True)
    run = {"checkpoint": "HCD5", "candidates": [{
        "canonical_hostname": r["identity"], "observed": r["observed_identity"],
        "source_ids": ["HCD5-retained-verification"], "verification": r} for r in selected]}
    try:
        result = controller.run(tenant, run, lambda acquired: pipeline(
            args.research, args.models, args.vision_model, tenant, acquired=acquired))
    finally:
        controller.configure(tenant, False)
    result.update(historical_cohort=len(rows), historical_ready=len(ready), selected=len(selected),
                  source_sha256=scope["source_sha256"], tenant=tenant,
                  population="UNLABELLED_LIVE_OBSERVATIONS", phishing_accuracy="NOT_COMPUTABLE",
                  browser_network="none; snapshots rendered offline", source_permission=scope["targets"][0]["permission_basis"] if selected else None)
    (args.research/"live-results.json").write_text(json.dumps(result, indent=2)+"\n")
    print(json.dumps({"historical_ready": len(ready), "selected": len(selected),
                      "stored_records": len(result["records"]),
                      "skip_reasons": [r["reason"] for r in result["skipped"]]}))


if __name__ == "__main__":
    main()
