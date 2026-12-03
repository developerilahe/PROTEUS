"""Public domain acquisition, offline search and snapshot comparison CLI."""
import argparse
import http.client
import json
import sqlite3
from pathlib import Path

from core.inspection.network import NavigationBlocked
from .acquisition import acquire
from .search import search
from .snapshots import build, compare
from .sources import SOURCES


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("acquire", "import"):
        p = sub.add_parser(command)
        p.add_argument("--source", choices=SOURCES, required=True)
        p.add_argument("--raw", type=Path, required=True)
        p.add_argument("--snapshot", type=Path, required=True)
        if command == "import":
            p.add_argument("--metadata", type=Path, required=True)
    p = sub.add_parser("search")
    p.add_argument("--snapshot", type=Path, required=True)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--brand")
    group.add_argument("--domain")
    p.add_argument("--exclude", action="append", default=[])
    p.add_argument("--threshold", type=int, default=82)
    p.add_argument("--limit", type=int, default=50)
    p = sub.add_parser("compare")
    p.add_argument("--previous", type=Path, required=True)
    p.add_argument("--current", type=Path, required=True)
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--brand")
    args = parser.parse_args()
    try:
        if args.command in ("acquire", "import"):
            sidecar = args.raw.with_suffix(args.raw.suffix + ".json")
            protected = {args.raw.resolve(), sidecar.resolve()}
            if args.command == "import":
                protected.add(args.metadata.resolve())
            if args.snapshot.resolve() in protected:
                raise ValueError("Use separate paths for the raw input, metadata and snapshot")
            meta = acquire(args.source, args.raw) if args.command == "acquire" else json.loads(args.metadata.read_text(encoding="utf-8"))
            result = build(args.source, args.raw, args.snapshot, meta)
        else:
            if not 1 <= args.limit <= 1000:
                raise ValueError("Limit must be between 1 and 1000")
            if args.command == "search":
                if not 0 <= args.threshold <= 100:
                    raise ValueError("Threshold must be between 0 and 100")
                result = search(args.snapshot, args.brand, args.domain, args.exclude, args.threshold, args.limit)
            else:
                result = compare(args.previous, args.current, args.limit, args.brand)
        print(json.dumps({"status": "ok", **result}, ensure_ascii=True, indent=2))
    except (OSError, ValueError, RuntimeError, sqlite3.Error, http.client.HTTPException, NavigationBlocked) as exc:
        parser.exit(1, f"Public domain dataset operation failed: {exc}\n")


if __name__ == "__main__":
    main()
