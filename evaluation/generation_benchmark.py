"""Offline full-PSL grouped research partitions with sealed-output protection."""
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path

from core.identity import parse_domain_identity

VERSION = "cgo3-brand-domain-components-v1"


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def partition_records(rows, exposed_domains=(), seed=42):
    excluded, valid = Counter(), []
    labels = defaultdict(set)
    exposed = set(exposed_domains)
    for row in rows:
        identity = parse_domain_identity(row["hostname"])
        if not identity.registrable_domain:
            excluded["invalid_or_unknown_suffix"] += 1
            continue
        record = {**row, "hostname": identity.canonical_hostname,
                  "domain": identity.icann_registrable_domain}
        labels[record["hostname"]].add(record["label"])
        valid.append(record)
    clean = []
    for row in valid:
        if len(labels[row["hostname"]]) > 1:
            excluded["conflicting_host_labels"] += 1
        elif row["domain"] in exposed:
            excluded["previous_broad_benchmark_exposure"] += 1
        else:
            clean.append(row)
    parent = {}
    def find(key):
        parent.setdefault(key, key)
        while parent[key] != key:
            parent[key] = parent[parent[key]]
            key = parent[key]
        return key
    for row in clean:
        domain = "domain:" + row["domain"]
        group = "brand:" + row["brand"] if row["brand"] else domain
        left, right = find(domain), find(group)
        parent[max(left, right)] = min(left, right)
    result = []
    for row in sorted(clean, key=lambda r: r["id"]):
        group_hash = digest([VERSION, seed, find("domain:" + row["domain"])])
        bucket = int(group_hash, 16) % 100
        partition = "development" if bucket < 60 else "validation" if bucket < 80 else "acceptance"
        result.append({**row, "partition": partition, "group_hash": group_hash})
    partitions = ("development", "validation", "acceptance")
    domain_groups = {p: {r["domain"] for r in result if r["partition"] == p} for p in partitions}
    brand_groups = {p: {r["brand"] for r in result if r["partition"] == p and r["brand"]}
                    for p in partitions}
    overlap = lambda groups: sum(len(groups[a] & groups[b]) for i, a in enumerate(partitions)
                                for b in partitions[i+1:])
    summary = {
        "schema": VERSION, "seed": seed, "input_rows": len(rows),
        "included_rows": len(result), "excluded": dict(excluded),
        "partitions": dict(Counter(r["partition"] for r in result)),
        "partition_labels": {p: dict(Counter(r["label"] for r in result if r["partition"] == p))
                             for p in partitions},
        "domain_overlap": overlap(domain_groups), "brand_overlap": overlap(brand_groups),
        "campaign_isolation": "UNKNOWN: no independently established campaign IDs",
        "membership": [{"id": r["id"], "partition": r["partition"], "group_hash": r["group_hash"]}
                       for r in result],
    }
    assert summary["input_rows"] == summary["included_rows"] + sum(excluded.values())
    assert summary["domain_overlap"] == summary["brand_overlap"] == 0
    return result, summary


def load_partition(path, hashes):
    path = Path(path)
    if path.name not in {"development.json", "validation.json"}:
        raise ValueError("sealed or unapproved partition cannot be loaded")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != hashes[path.name]:
        raise ValueError("partition integrity mismatch")
    rows = json.loads(raw)
    if any(r["partition"] != path.stem for r in rows):
        raise ValueError("partition membership mismatch")
    return rows


def load_broad_records(path, expected_digest):
    path = Path(path)
    if path.name != "records.json":
        raise ValueError("sealed or unapproved broad source cannot be loaded")
    rows = json.loads(path.read_text())
    if digest(rows) != expected_digest:
        raise ValueError("broad source integrity mismatch")
    return rows
