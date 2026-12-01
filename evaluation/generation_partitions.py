"""Reconstruct an internal research split from previously eligible train pairs.

No final-test path is accepted. Absence from the trace means exclusion, not
validation membership. Raw membership is written only to an external directory.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from core.normalize import to_ascii, is_valid_domain, registrable_domain

VERSION = "cgo2-internal-v1"
TRAIN_NAME = "die16b2-phreshphish-train-001.parquet"
TRAIN_HASH = "260cb9c93299f6b244d48321fe115523159770f4e73446b382473628c6e81d74"
TRACE_HASH = "15ba5a5b86e384e5dccc25a2744268ecf2b378b4d53ade6272996224de490f65"


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                     separators=(",", ":")).encode()).hexdigest()


def file_hash(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def host(value):
    parsed = urlsplit(value if "://" in value else "//" + value)
    result = to_ascii((parsed.hostname or "").lower().rstrip("."))
    if not result or not is_valid_domain(result):
        raise ValueError("invalid hostname")
    return result


def brand(value):
    return str(value or "").strip().casefold()


def reconstruct(rows, traces, source_hash=TRAIN_HASH, seed=42):
    eligible = set()
    for trace in traces:
        try:
            eligible.add((brand(trace["brand"]), host(trace["known_domain"])))
        except (ValueError, KeyError):
            continue
    included, excluded = [], Counter()
    for index, row in enumerate(rows):
        if row.get("label") != "phish":
            excluded["not_published_phishing"] += 1
            continue
        try:
            hostname = host(row["url"])
        except (ValueError, KeyError):
            excluded["invalid_identity"] += 1
            continue
        target = brand(row.get("target"))
        if (target, hostname) not in eligible:
            excluded["no_prior_eligibility_evidence"] += 1
            continue
        group = registrable_domain(hostname)
        bucket = int(digest([VERSION, seed, group]), 16) % 100
        included.append({
            "id": digest([source_hash, index]),
            "source_row": index, "brand": target, "hostname": hostname,
            "domain": group, "date": str(row.get("date") or ""),
            "url": row["url"], "partition": "validation" if bucket < 20 else "development",
        })
    membership = [{"id": r["id"], "partition": r["partition"],
                   "group_hash": digest(r["domain"])} for r in included]
    summary = {
        "version": VERSION, "seed": seed, "source_sha256": source_hash,
        "historical_validation": "NON_REPRODUCIBLE",
        "eligibility": "exact canonical brand-host pair present in prior development trace",
        "final_isolation": "inherited trace exclusions; no final files read; not independently reverified",
        "domain_contract": "core.normalize.registrable_domain; partial suffix list",
        "input_rows": len(rows), "included_rows": len(included),
        "excluded": dict(excluded), "partitions": dict(Counter(r["partition"] for r in included)),
        "membership_sha256": digest(membership),
        "records_sha256": digest(included),
        "membership": membership,
        "unique_hosts": len({r["hostname"] for r in included}),
        "unique_domains": len({r["domain"] for r in included}),
        "brand_host_pairs": len({(r["brand"], r["hostname"]) for r in included}),
        "brands": len({r["brand"] for r in included}),
    }
    assert len(rows) == len(included) + sum(excluded.values())
    groups = [{r["domain"] for r in included if r["partition"] == p}
              for p in ("development", "validation")]
    assert not groups[0] & groups[1]
    return included, membership, summary


def run(train, trace, external, aggregate):
    train = Path(train)
    if train.name != TRAIN_NAME or file_hash(train) != TRAIN_HASH:
        raise ValueError("only the pinned training shard is permitted")
    trace = Path(trace)
    if trace.name != "peep02_cgo2a_traces.json" or file_hash(trace) != TRACE_HASH:
        raise ValueError("only the pinned prior development trace is permitted")
    import pyarrow.parquet as pq
    rows = pq.read_table(train, columns=["url", "label", "target", "date"]).to_pylist()
    traces = json.loads(Path(trace).read_text(encoding="utf-8"))
    records, membership, summary = reconstruct(rows, traces)
    assert summary == reconstruct(rows, traces)[2]
    summary["trace_sha256"] = file_hash(trace)
    external = Path(external).resolve()
    repo = Path(__file__).resolve().parents[1]
    if external.is_relative_to(repo):
        raise ValueError("record-level output must remain outside repository")
    external.mkdir(parents=True, exist_ok=True)
    for name, data in (("records.json", records), ("membership.json", membership)):
        (external / name).write_text(json.dumps(data, indent=2), encoding="utf-8")
    Path(aggregate).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--train", required=True)
    parser.add_argument("--trace", required=True)
    parser.add_argument("--external", required=True)
    parser.add_argument("--aggregate", required=True)
    args = parser.parse_args()
    run(args.train, args.trace, args.external, args.aggregate)
