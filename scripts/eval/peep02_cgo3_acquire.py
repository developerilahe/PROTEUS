"""Bounded static research downloads; never follows links from dataset records."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

MAX_BYTES = 750_000_000
MAX_REQUESTS = 400


def check_budget(ledger, reservation):
    if len(ledger["requests"]) >= MAX_REQUESTS:
        raise ValueError("request ceiling")
    used = ledger.get("reserved_tool_bytes", 0) + sum(r.get("bytes", 0) for r in ledger["requests"])
    if used + reservation > MAX_BYTES:
        raise ValueError("transfer ceiling")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def download(url, output, ledger, save, limit=2_000_000, byte_range=None):
    opener = build_opener(NoRedirect)
    for _ in range(6):
        if urlsplit(url).scheme != "https":
            raise ValueError("research downloads require HTTPS")
        check_budget(ledger, limit)
        entry = {"url": url, "date": datetime.now(timezone.utc).isoformat(),
                 "bytes": 0, "status": "pending", "purpose": "static_research"}
        ledger["requests"].append(entry)
        save()
        try:
            headers = {"User-Agent": "PROTEUS-Research/CGO3", "Accept-Encoding": "identity"}
            if byte_range is not None:
                start, end = byte_range
                if not 0 <= start <= end or end-start+1 >= limit:
                    raise ValueError("invalid byte range")
                headers["Range"] = f"bytes={start}-{end}"
                entry["range"] = headers["Range"]
            response = opener.open(Request(url, headers=headers), timeout=25)
        except HTTPError as error:
            entry["status"] = error.code
            entry["bytes"] = len(error.read(limit))
            location = error.headers.get("Location")
            save()
            if error.code in (301, 302, 303, 307, 308) and location:
                url = urljoin(url, location)
                continue
            return entry
        except (URLError, TimeoutError) as error:
            entry["status"] = type(error).__name__
            save()
            return entry
        with response:
            if byte_range is not None and response.status != 206:
                entry["status"] = "range_not_honored"
                save()
                return entry
            entry["content_range"] = response.headers.get("Content-Range")
            size = response.headers.get("Content-Length")
            if size and int(size) > limit:
                entry["status"] = "rejected_content_length"
                save()
                return entry
            raw = response.read(limit)
            entry["bytes"] = len(raw)
            if len(raw) == limit:
                entry["status"] = "rejected_at_byte_ceiling"
                save()
                return entry
            entry.update(status=response.status, sha256=hashlib.sha256(raw).hexdigest(),
                         content_type=response.headers.get("Content-Type", ""),
                         local_file=Path(output).name)
            Path(output).write_bytes(raw)
            save()
            return entry
    raise ValueError("redirect ceiling")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ledger", required=True)
    parser.add_argument("--external", required=True)
    parser.add_argument("--url", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--limit", type=int, default=2_000_000)
    args = parser.parse_args()
    ledger_path = Path(args.ledger)
    ledger = json.loads(ledger_path.read_text())
    output = Path(args.external).resolve()
    if output.is_relative_to(Path(__file__).resolve().parents[2]):
        raise ValueError("raw downloads must stay outside Git")
    output.mkdir(parents=True, exist_ok=True)
    if Path(args.name).name != args.name:
        raise ValueError("output name must be a basename")
    def save():
        ledger_path.write_text(json.dumps(ledger, indent=2) + "\n", encoding="utf-8")
    entry = download(args.url, output / args.name, ledger, save, args.limit)
    print(json.dumps(entry))


if __name__ == "__main__":
    main()
