"""Normalize and store externally observed hostnames in local SQLite snapshots."""
import csv
import gzip
import json
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

from core.identity import registrable_domain_identity
from .acquisition import digest
from .sources import SOURCES, SOURCE_POLICY

MAX_EXPANDED = 128_000_000
MAX_LINE = 16384
SOURCE_FIELDS = ("source", "url", "sha256", "acquired_at", "snapshot_date",
                 "download_seconds", "bytes")


def records(path, source, counters):
    with path.open("rb") as probe:
        compressed = probe.read(2) == b"\x1f\x8b"
    header_required = source == "majestic"
    with (gzip.open(path, "rb") if compressed else path.open("rb")) as stream:
        while True:
            raw = stream.readline(MAX_LINE + 1)
            if not raw:
                break
            counters["expanded_bytes"] += len(raw)
            if len(raw) > MAX_LINE or counters["expanded_bytes"] > MAX_EXPANDED:
                raise ValueError("Input exceeds line or expanded-byte budget")
            try:
                line = raw.decode("utf-8-sig" if counters["expanded_bytes"] == len(raw) else "utf-8").strip()
                if not line or line.startswith("#"):
                    continue
                if source == "majestic":
                    cols = next(csv.reader([line], strict=True))
                    if header_required:
                        if len(cols) != 12 or cols[:3] != ["GlobalRank", "TldRank", "Domain"]:
                            raise ValueError("Invalid Majestic header")
                        header_required = False
                        continue
                    if len(cols) != 12 or not cols[0].isdigit():
                        raise csv.Error("Invalid Majestic row")
                    line = cols[2]
                yield line
            except (UnicodeError, csv.Error):
                yield None


def build(source, raw, output, meta):
    if not isinstance(meta, dict) or not isinstance(meta.get("acquired_at"), str) or not meta["acquired_at"]:
        raise ValueError("Snapshot metadata requires an acquisition timestamp")
    if raw.stat().st_size > MAX_EXPANDED:
        raise ValueError("Raw input exceeds size budget")
    if meta.get("source") != source or meta.get("url") != SOURCES[source][0] or digest(raw) != meta.get("sha256"):
        raise ValueError("Raw file does not match its source metadata or SHA-256")
    if raw.resolve() == output.resolve():
        raise ValueError("Raw input and output snapshot must be separate")
    policy = SOURCE_POLICY[source]
    if meta.get("scope", policy["scope"]) != policy["scope"]:
        raise ValueError("Input snapshot scope does not match the source")
    meta = {key: meta[key] for key in SOURCE_FIELDS if key in meta} | policy
    started = time.monotonic()
    counters = dict(expanded_bytes=0, rows=0, unique=0, duplicates=0, invalid=0)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as stage:
        temp = Path(stage.name)
    try:
        with closing(sqlite3.connect(temp)) as db:
            db.executescript("CREATE TABLE domains(host TEXT PRIMARY KEY, registered TEXT, original TEXT) WITHOUT ROWID;"
                             "CREATE TABLE metadata(document TEXT);")
            for original in records(raw, source, counters):
                counters["rows"] += 1
                try:
                    hostname = urlsplit(original).hostname if original and original.startswith(("https://", "http://")) else original
                except ValueError:
                    hostname = None
                identity = registrable_domain_identity(hostname) if hostname else None
                domain = identity.registrable_domain if identity else None
                if not domain:
                    counters["invalid"] += 1
                    continue
                host = identity.canonical_hostname
                # Retain the source hostname, never URL paths, queries or userinfo.
                original = hostname
                result = db.execute("INSERT OR IGNORE INTO domains VALUES(?,?,?)", (host, domain, original))
                counters["unique" if result.rowcount else "duplicates"] += 1
            if not counters["unique"]:
                raise ValueError("No valid observations in snapshot")
            meta = {**meta, **counters, "index_seconds": round(time.monotonic() - started, 3)}
            db.execute("INSERT INTO metadata VALUES (?)", (json.dumps(meta),))
            db.commit()
        temp.replace(output)
    finally:
        temp.unlink(missing_ok=True)
    return meta


def read_meta(db, *, prior=False):
    row = db.execute("SELECT document FROM prior.metadata" if prior else "SELECT document FROM metadata").fetchone()
    if row is None:
        raise ValueError("Snapshot metadata is missing")
    meta = json.loads(row[0])
    if (not isinstance(meta, dict) or not isinstance(meta.get("source"), str)
            or meta["source"] not in SOURCES
            or any(not isinstance(meta.get(key), str) or not meta[key]
                   for key in ("url", "scope", "acquired_at", "sha256"))):
        raise ValueError("Snapshot metadata is invalid")
    return meta


def open_snapshot(path):
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)


def compare(previous, current, limit, brand):
    t = time.monotonic()
    if not 1 <= limit <= 1000:
        raise ValueError("Limit must be between 1 and 1000")
    if not previous.is_file():
        raise FileNotFoundError(previous)
    with closing(open_snapshot(current)) as db:
        db.execute("ATTACH DATABASE ? AS prior", (previous.resolve().as_uri() + "?mode=ro",))
        old = read_meta(db, prior=True)
        new = read_meta(db)
        if any(old.get(field) != new.get(field) for field in ("source", "url", "scope")):
            raise ValueError("Snapshots represent different sources")
        results = {}
        for key, a, op, b in (("added", "main", "EXCEPT", "prior"), ("removed", "prior", "EXCEPT", "main"),
                              ("unchanged", "main", "INTERSECT", "prior")):
            sql = f"SELECT host FROM {a}.domains {op} SELECT host FROM {b}.domains"
            results[key] = {"count": db.execute("SELECT count(*) FROM (" + sql + ")").fetchone()[0],
                            "examples": [row[0] for row in db.execute(sql + " LIMIT ?", (limit,))]}
        if brand:
            from .search import brand_label, match

            brand = brand_label(brand)
            sql = "SELECT n.host, n.registered FROM main.domains n WHERE NOT EXISTS (SELECT 1 FROM prior.domains p WHERE p.host=n.host)"
            candidates = 0
            examples = []
            for host, domain in db.execute(sql):
                if (found := match(domain.split(".", 1)[0], brand, 82)) and found[1] >= 82:
                    candidates += 1
                    if len(examples) < limit:
                        examples.append(host)
            results["new_brand_candidates"] = {"count": candidates, "examples": examples}
    return {"previous": old, "current": new, "elapsed_seconds": round(time.monotonic() - t, 3),
            "meaning": "Dataset membership changes only", **results}
