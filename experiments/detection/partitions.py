"""Label-independent connected-component partitioning for internal research."""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from urllib.parse import urlsplit

from core.normalize import to_ascii


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def fingerprint(text: str) -> int | None:
    tokens = re.findall(r"\w+", text.lower())
    if len(tokens) < 20:
        return None
    shingles = sorted({digest(" ".join(tokens[i:i + 3]))[:16]
                       for i in range(min(len(tokens) - 2, 2048))})[:512]
    votes = [0] * 64
    for value in shingles:
        number = int(value, 16)
        for bit in range(64):
            votes[bit] += 1 if number & (1 << bit) else -1
    return sum(1 << bit for bit, count in enumerate(votes) if count > 0)


def partition(rows: list[dict]) -> list[dict]:
    parents = list(range(len(rows)))

    def root(i):
        while parents[i] != i:
            parents[i] = parents[parents[i]]
            i = parents[i]
        return i

    def join(a, b):
        a, b = root(a), root(b)
        parents[max(a, b)] = min(a, b)

    seen = {}
    buckets = defaultdict(list)
    identities = []
    for i, row in enumerate(rows):
        host = to_ascii(urlsplit(row["url"]).hostname or "")
        # Conservative grouping deliberately merges public/private suffix
        # tenants rather than relying on an incomplete suffix list to split them.
        domain = ".".join(host.split(".")[-2:])
        identities.append(digest(row["url"]))
        normalized = re.sub(r"\s+", " ", row.get("text", "")).strip()
        keys = ["domain:" + domain]
        if normalized:
            keys.append("text:" + digest(normalized))
        for key in keys:
            if key in seen:
                join(i, seen[key])
            else:
                seen[key] = i
        value = fingerprint(normalized)
        if value is not None:
            candidates = set()
            for band in range(4):
                key = (band, (value >> (16 * band)) & 65535)
                candidates.update(buckets[key])
            for other, other_value in candidates:
                if (value ^ other_value).bit_count() <= 3:
                    join(i, other)
            for band in range(4):
                buckets[(band, (value >> (16 * band)) & 65535)].append((i, value))
    members = defaultdict(list)
    for i, identity in enumerate(identities):
        members[root(i)].append(identity)
    groups = {key: digest("\n".join(sorted(values))) for key, values in members.items()}
    output = []
    for i in range(len(rows)):
        group = groups[root(i)]
        bucket = int(digest("peep04-v1:" + group)[:8], 16) % 100
        split = "training" if bucket < 60 else "validation" if bucket < 80 else "calibration"
        output.append({"sample_id": identities[i], "group": group, "partition": split})
    return output
