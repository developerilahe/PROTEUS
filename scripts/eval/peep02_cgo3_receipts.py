"""Finalize bounded acquisition accounting and project benign range metadata."""
import argparse
import hashlib
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--external", required=True)
    parser.add_argument("--ledger", required=True)
    parser.add_argument("--profiles", required=True)
    args = parser.parse_args()
    external = Path(args.external)
    ledger_path = Path(args.ledger)
    ledger = json.loads(ledger_path.read_text())
    path = external / "cesnet-benign-prefix.jsonpart"
    receipt = next(r for r in ledger["requests"] if r.get("local_file") == path.name)
    raw = path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == receipt["sha256"]
    text = raw.decode("utf-8", errors="strict")
    decoder = json.JSONDecoder()
    cursor, records = 0, []
    while cursor < len(text):
        while cursor < len(text) and text[cursor] in " \t\r\n[,":
            cursor += 1
        if cursor >= len(text) or text[cursor] == "]":
            break
        try:
            row, cursor = decoder.raw_decode(text, cursor)
        except json.JSONDecodeError:
            break
        records.append({
            "id": hashlib.sha256(f"{receipt['sha256']}:{len(records)}".encode()).hexdigest(),
            "hostname": row.get("domain_name"),
            "label": "publisher_benign", "date": row.get("evaluated_on"),
            "source": row.get("source"),
        })
    (external / "cesnet-benign-projection.json").write_text(json.dumps(records, indent=2) + "\n")
    profiles = json.loads(Path(args.profiles).read_text())
    sources = json.loads(Path("docs/peep/manifests/peep02_cgo3_profile_sources.json").read_text())
    ledger.update({
        "qualifying_datasets_acquired": 2,
        "empirical_records_acquired": 10395 + len(records),
        "brand_metadata_records_acquired": 86,
        "independent_impersonation_positive_url_rows": 5151,
        "independent_impersonation_positives": {
            "publisher_labelled_phishing_url_rows_with_targets": 5151,
            "independently_re_adjudicated_rows": 0,
            "malicious_registration_ownership_verified": 0
        },
        "positive_label_qualification": "independent publisher-curated target labels, not independently adjudicated; detailed annotation protocol unspecified",
        "independently_verified_profiles": len(profiles["profiles"]),
        "brands_researched": len({b for b, name, url in sources["sources"]}),
        "measured_response_body_bytes": sum(r.get("bytes", 0) for r in ledger["requests"]),
        "request_count": len(ledger["requests"]),
        "stored_external_bytes": sum(p.stat().st_size for p in external.rglob("*") if p.is_file()),
        "financial_usd": 0,
        "live_intelligence_requests": 0, "active_website_inspections": 0,
        "datasets": [
            {
                "doi": "10.5281/zenodo.8041387", "version": "1", "license": "CC-BY-4.0",
                "attribution": "I Kadek Agus Ariesta Putra, Phishing Website Dataset, 2023",
                "files": ["brands.csv", "phishing.csv", "not-phishing.csv"],
                "url_records": 10395, "phishing_url_rows": 5151, "benign_url_rows": 5244,
                "source_brand_count": 86, "bytes": 168974548,
                "integrity": "all three publisher MD5 checks passed; local SHA-256 receipts retained",
                "rights": "research acquisition, storage, analysis and derivatives with attribution/change disclosure",
                "retention": "source has no stated shorter period; local raw research policy 30 days",
                "limitations": "URL labels, unknown inter-annotator agreement and upstream feed/campaign provenance; no assertion all positives are independently attacker-registered domains",
            },
            {
                "doi": "10.5281/zenodo.13330074", "license": "CC-BY-4.0",
                "attribution": "Radek Hranicky, Adam Horak and Ondrej Ondryas, domain information dataset, 2024",
                "file": "benign_umbrella.json", "acquired_range": receipt["content_range"],
                "bytes": receipt["bytes"], "complete_records": len(records),
                "incomplete_trailing_record": cursor < len(text),
                "method": "Cisco Umbrella benign candidates, publisher VirusTotal risk filtering; March 2023-July 2024, assessed August 2024",
                "rights": "CC-BY research use; raw third-party RDAP/GeoIP content not republished or used",
                "retention": "30-day local raw research policy",
                "integrity": "downloaded range SHA-256 only; full 6 GB source checksum not independently verified",
                "selection": "first fixed byte range, convenience sample, not representative random negatives",
            },
        ],
        "non_acquired_sources": [
            {"source": "Phishpedia", "url": "https://drive.google.com/file/d/12ypEMPRQ43zGRqHGut0Esq2z5en0DH4g/view",
             "blocker": "repository CC0 does not establish separately hosted archive-specific rights; inspected author page supplies no explicit dataset license"},
            {"source": "Phishpedia HF mirror", "url": "https://huggingface.co/datasets/Kelsey98/Phishpedia_benchmark",
             "blocker": "API reports only .gitattributes, zero stored dataset bytes"},
            {"source": "Multimodal-Phishing-Benchmarks",
             "url": "https://github.com/almakhamreh/Multimodal-Phishing-Benchmarks",
             "blocker": "external Drive downloads lack dataset-specific license in inspected README; most complete archives exceed transfer ceiling"},
            {"source": "CISPA brand_impersonation",
             "url": "https://github.com/CISPA-SysSec/brand_impersonation",
             "blocker": "social-profile impersonation, not a domain-name benchmark"},
        ],
    })
    ledger["budget_charged_bytes"] = ledger["measured_response_body_bytes"] + ledger["reserved_tool_bytes"]
    assert ledger["request_count"] <= 400
    assert ledger["budget_charged_bytes"] <= 750000000
    assert ledger["stored_external_bytes"] <= 2000000000
    assert ledger["empirical_records_acquired"] + 86 <= 100000
    assert ledger["brands_researched"] <= 50
    ledger_path.write_text(json.dumps(ledger, indent=2) + "\n")
    print(json.dumps({k: ledger[k] for k in (
        "qualifying_datasets_acquired", "empirical_records_acquired",
        "independently_verified_profiles", "brands_researched", "request_count",
        "measured_response_body_bytes", "budget_charged_bytes", "stored_external_bytes")}, indent=2))


if __name__ == "__main__":
    main()
