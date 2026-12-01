"""DIE-16A: validate actual report artifacts and MISP structure offline.

No database, no network, no AI. Renders deterministic reports from a frozen
controlled record and parses the real bytes back with pypdf/stix2/json/csv.
"""
from __future__ import annotations

import csv
import io
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from core.exporters import generate_misp_event
from core.models import Candidate, DnsFacts, Finding, Signal
from core.reporting.formats import build_report, render
from core.providers.enforcement import RuntimeMode

ORG = str(uuid.uuid4())
SRC = str(uuid.uuid4())


def controlled_record():
    return {
        "organization_id": ORG, "investigation_id": SRC,
        "canonical_entity": "lookalike.example", "identity_digest": "c" * 64,
        "source_observed_at": "2026-12-01T10:00:00+00:00",
        "collected_at": "2026-12-01T10:01:00+00:00",
        "source": "controlled_local_inspection",
        "provenance": {"permission": "ALLOWED", "source": "local-inspection"},
        "restrictions": [], "uncertainty": {"calibration": "NOT_DEMONSTRATED"},
        "lifecycle_status": "ACTIVE", "retention_until": None,
        "payload": {"a_record": "192.0.2.10", "label": "SYNTHETIC_CONTROLLED"},
    }


def build_finding():
    candidate = Candidate(domain="lookalike.example", ascii_form="lookalike.example",
                          registrable="example", family="example", rule="controlled",
                          technique="TYPO", importance="Low", weight=1, provenance=())
    facts = DnsFacts(a_records=("192.0.2.10",), source="controlled_local_inspection",
                     dns_status="resolved", observed_at="2026-12-01T10:00:00Z")
    return Finding(brand="Example", candidate=candidate, facts=facts,
                   signals=(Signal(key="controlled", label="Controlled", points=1,
                                   evidence="fixture", provenance="local-inspection"),),
                   tier="LOW", similarity_pct=10, mutation_type="TYPO")


def main():
    out = {"artifact": "die16a_format_validation", "label": "SYNTHETIC_CONTROLLED",
           "live_ai_requests": 0, "external_requests": 0, "formats": {}, "misp": {}}
    report = build_report(ORG, "investigation", SRC, [controlled_record()])
    for kind in ("json", "csv", "pdf", "stix"):
        body, media = render(report, kind)
        entry = {"bytes": len(body), "media_type": media}
        if kind == "json":
            parsed = json.loads(body)
            entry["parse"] = "json.loads"
            entry["keys_valid"] = {"schema", "organization_id", "facts", "input_digest"} <= set(parsed)
        elif kind == "csv":
            rows = list(csv.reader(io.StringIO(body.decode())))
            entry["parse"] = "csv.reader"
            entry["rows"] = len(rows)
        elif kind == "pdf":
            import pypdf
            reader = pypdf.PdfReader(io.BytesIO(body))
            text = "".join(page.extract_text() for page in reader.pages)
            entry["parse"] = "pypdf.PdfReader"
            entry["pages"] = len(reader.pages)
            entry["contains_entity"] = "lookalike.example" in text
            entry["no_open_action"] = "/OpenAction" not in reader.trailer["/Root"]
        else:
            import stix2
            bundle = stix2.parse(body.decode(), allow_custom=False)
            entry["parse"] = "stix2.parse"
            entry["type"] = bundle.type
            entry["object_types"] = sorted({obj.type for obj in bundle.objects})
            entry["no_indicators"] = all(obj.type != "indicator" for obj in bundle.objects)
        out["formats"][kind] = entry
    event = generate_misp_event(build_finding(), runtime_mode=RuntimeMode.CONTROLLED_TEST)
    e = event["Event"]
    out["misp"] = {
        "parser": "local structural schema (no MISP instance)",
        "event_keys": sorted(e.keys()),
        "attribute_types": sorted({a["type"] for a in e["Attribute"]}),
        "tag_count": len(e["Tag"]),
        "schema_valid": all(k in e for k in ("info", "distribution", "threat_level_id",
                                            "analysis", "date", "published", "Attribute", "Tag"))
                        and all(set(a) >= {"type", "category", "to_ids", "value"} for a in e["Attribute"]),
        "limitation": "Structure validated locally only; no MISP instance or full MISP object schema used.",
    }
    path = ROOT / "docs/intelligence/benchmarks/artifacts/die16a_format_validation.json"
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(out, indent=2))
    ok = all(v.get("keys_valid", v.get("rows", v.get("contains_entity", v.get("no_indicators", True))))
             for v in out["formats"].values()) and out["misp"]["schema_valid"]
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
