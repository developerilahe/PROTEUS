"""Operator tools: sample JSON and replay of authorized persisted scan exports."""
import argparse
import json
from pathlib import Path
from uuid import UUID, uuid4

from core.schemas import ScanResults
from .config import WazuhConfig
from .events import SecurityEvent, failure_event, scan_events
from .exporter import JsonlExporter


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("sample", help="Print a synthetic operational event; no scan is run")
    commands.add_parser("schema", help="Print the JSON Schema for security events")
    replay = commands.add_parser("replay", help="Export an authorized ScanResults JSON file")
    replay.add_argument("results", type=Path)
    replay.add_argument("--organization-id", required=True, type=UUID)
    replay.add_argument("--log-directory", required=True, type=Path)
    args = parser.parse_args()
    if args.command == "sample":
        print(failure_event(uuid4(), UUID("00000000-0000-0000-0000-000000000001")).model_dump_json())
        return 0
    if args.command == "schema":
        print(json.dumps(SecurityEvent.model_json_schema(), indent=2))
        return 0
    try:
        results = ScanResults.model_validate_json(args.results.read_bytes())
        events = scan_events(results, args.organization_id)
        exporter = JsonlExporter(WazuhConfig(True, args.log_directory))
        count = exporter.write(events)
        if exporter.failed:
            parser.exit(1, "SIEM export failed; repair log storage and replay the scan.\n")
        print(f"Appended {count} events from {len(events)} eligible events (replays are deduplicated).")
        return 0
    except Exception:
        parser.exit(1, "Could not replay scan; verify the input file, organization and configuration.\n")


if __name__ == "__main__":
    raise SystemExit(main())
