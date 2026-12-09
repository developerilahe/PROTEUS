"""PDEI-01 bounded follow-up: correct WhoisJSON normalization + credit probe.

One documented WhoisJSON lookup (free tier) and one zero-credit WhoisFreaks
usage probe. Only numeric credit counts and field names are recorded.
"""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
os.environ["PROTEUS_ENV_FILE"] = str(ROOT / ".env.tmp")

from experiments.hcd import authenticated as auth  # noqa: E402
from experiments.hcd.config import load_environment  # noqa: E402

presence = load_environment(providers_only=True, override=True)
now = datetime.now(timezone.utc).isoformat()
ledger = auth.AuthLedger(
    max_requests=4, max_credits=2, max_bytes=600_000,
    provider_limits={"WhoisJSON": 1, "WhoisFreaks": 2, "DNSniffer": 1},
    operation_limits={
        "whoisjson.whois": 1, "whoisfreaks.usage": 1,
        "whoisfreaks.whois": 1, "dnsniffer.domains": 1,
    },
)
results: list[dict[str, Any]] = []

# Correct endpoint identifier for the production validator.
try:
    value = auth.fetch("whoisjson.whois", ledger, params={"domain": "whoisjson.com"},
                       timeout=10.0, max_bytes=200_000)
    from core.providers.whoisjson import validate_response
    observation = validate_response(
        "whois", value, collection_time=now, query_domain="whoisjson.com"
    )
    payload = observation.as_dict()
    results.append({
        "operation": "whoisjson.whois",
        "http_status": ledger.entries[-1].status,
        "normalization_component": "core.providers.whoisjson.validate_response",
        "normalization_ok": True,
        "result_kind": payload.get("result_kind"),
        "entity_matches_query": payload.get("entity") == "whoisjson.com",
        "field_names": sorted(payload.get("fields", {})),
        "observation_time_present": bool(payload.get("observation_time")),
        "discarded_field_count": payload.get("discarded_fields"),
        "credits": ledger.entries[-1].credits,
    })
except Exception as exc:
    latest = ledger.entries[-1] if ledger.entries else None
    reasons = getattr(exc, "reasons", None)
    results.append({
        "operation": "whoisjson.whois", "normalization_ok": False,
        "error": type(exc).__name__, "reasons": list(reasons) if reasons else None,
        "http_status": latest.status if latest else None,
    })

try:
    usage = auth.fetch("whoisfreaks.usage", ledger, timeout=10.0, max_bytes=100_000)
    numbers: list[int] = []

    def collect_numbers(value: Any, depth: int = 0) -> None:
        if depth > 4 or len(numbers) >= 8:
            return
        if isinstance(value, dict):
            for key, item in value.items():
                if "key" in str(key).lower() or "token" in str(key).lower():
                    continue
                collect_numbers(item, depth + 1)
        elif isinstance(value, (list, tuple)):
            for item in value[:16]:
                collect_numbers(item, depth + 1)
        elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
            numbers.extend(int(n) for n in re.findall(r"\d+", str(value))[:8])

    if isinstance(usage, dict):
        collect_numbers(usage.get("apiCredits"))
    if numbers:
        ledger.verified_free_credits["WhoisFreaks"] = min(numbers)
    results.append({
        "operation": "whoisfreaks.usage",
        "http_status": ledger.entries[-1].status,
        "credit_numbers_only": numbers,
        "credits": ledger.entries[-1].credits,
        "paid_lookup_attempted": False,
        "reason": "No lookup until free-credit eligibility is established from numeric counts",
    })
except Exception as exc:
    results.append({"operation": "whoisfreaks.usage", "error": type(exc).__name__})

# Only after free-credit verification: one documented zero-dollar WHOIS lookup.
if ledger.verified_free_credits.get("WhoisFreaks", 0) >= 2:
    try:
        value = auth.fetch("whoisfreaks.whois", ledger,
                           params={"domainName": "whoisfreaks.com"},
                           timeout=10.0, max_bytes=200_000)
        entry = ledger.entries[-1]
        results.append({
            "operation": "whoisfreaks.whois", "http_status": entry.status,
            "success": entry.success, "credits": entry.credits,
            "response_fields": sorted(value) if isinstance(value, dict) else [],
            "rate_headers": entry.response_headers,
            "verified_free_credits_before": ledger.verified_free_credits["WhoisFreaks"],
        })
    except Exception as exc:
        latest = ledger.entries[-1] if ledger.entries else None
        results.append({
            "operation": "whoisfreaks.whois", "error": type(exc).__name__,
            "http_status": latest.status if latest else None,
        })

try:
    value = auth.fetch("dnsniffer.domains", ledger, params={"q": "example.com"},
                       timeout=10.0, max_bytes=200_000)
    entry = ledger.entries[-1]
    results.append({
        "operation": "dnsniffer.domains", "http_status": entry.status,
        "success": entry.success, "credits": entry.credits,
        "response_fields": sorted(value) if isinstance(value, dict) else [],
    })
except Exception as exc:
    latest = ledger.entries[-1] if ledger.entries else None
    results.append({
        "operation": "dnsniffer.domains", "error": type(exc).__name__,
        "http_status": latest.status if latest else None,
    })

report = {
    "schema": "pdei01-followup-validation-v1",
    "generated_at_utc": now,
    "credential_presence": presence,
    "enable_flags_set": sorted(k for k in os.environ if k.startswith("PROTEUS_ENABLE_") and os.environ[k].strip()),
    "operations": results,
    "attempts": ledger.attempted,
    "credits_consumed": ledger.credits_consumed,
    "bytes_transferred": ledger.bytes_transferred,
    "cost_usd": 0.0,
    "note": "No credential value or raw provider response value is written to this report.",
}
out = ROOT / "docs" / "validation" / "pdei01" / "controlled_validation_followup.json"
out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps(report, indent=2, sort_keys=True))
