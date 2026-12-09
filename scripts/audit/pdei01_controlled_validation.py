"""PDEI-01 bounded operational validation using the existing HCD client.

Reads credentials only from the explicitly approved local env file, never
prints values, makes at most one documented read-only request per eligible
provider, and records only status, rate/credit metadata and normalized shape.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
os.environ["PROTEUS_ENV_FILE"] = str(ROOT / ".env.tmp")

from experiments.hcd import authenticated as auth  # noqa: E402
from experiments.hcd.config import credential_status, load_environment  # noqa: E402
from experiments.hcd.indicators import parse_indicators  # noqa: E402

presence = load_environment(providers_only=True, override=True)
now = datetime.now(timezone.utc).isoformat()

ledger = auth.AuthLedger(
    max_requests=10,
    max_credits=4,
    max_bytes=4_000_000,
    provider_limits={
        "DNSniffer": 1, "WhoisFreaks": 2, "WhoisJSON": 1, "OTX": 1,
        "Pulsedive": 1, "abuse.ch": 0, "IPinfo": 1, "AbuseIPDB": 1,
    },
    operation_limits={
        "whoisjson.whois": 1, "abuseipdb.check": 1, "pulsedive.explore": 1,
        "whoisjson.whois_repeat": 0,
    },
)

PLAN = [
    {"op": "ipinfo.details", "params": {}, "path_suffix": "8.8.8.8/json",
     "why": "documented IPinfo example IP; Lite/root lookup is zero-cost"},
    {"op": "abuseipdb.check", "params": {"ipAddress": "8.8.8.8", "maxAgeInDays": "90"},
     "why": "documented AbuseIPDB check example; standard tier 1000/day"},
    {"op": "otx.subscribed", "params": {"limit": "1"},
     "why": "read-only authentication validation; no indicator enumeration"},
    {"op": "whoisjson.whois", "params": {"domain": "whoisjson.com"},
     "why": "provider-documented example domain; free tier 1000/month"},
    {"op": "whoisfreaks.usage", "params": {},
     "why": "zero-credit account/plan verification before any paid lookup"},
    {"op": "pulsedive.explore", "params": {"q": "example.com", "limit": "1"},
     "why": "single read-only free-tier query; free 50/day"},
    {"op": "dnsniffer.public", "params": {"q": "example.com"},
     "why": "keyless public read-only API; no metering per published docs"},
]

SKIPPED = [
    {
        "provider": "abuse.ch / URLhaus",
        "operation": "abusech.urlhaus",
        "reason": "Official terms reserve free access for not-for-profit use; "
                  "commercial/for-profit use may require a paid Spamhaus subscription. "
                  "Commercial eligibility is unresolved, so no request was sent.",
    },
    {
        "provider": "WhoisFreaks (live WHOIS)",
        "operation": "whoisfreaks.whois",
        "reason": "Deferred until the zero-credit usage probe verifies free credits; "
                  "no lookup is attempted on an unverified paid account.",
    },
]

results: list[dict[str, Any]] = []


def _shape(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return {"type": "object", "fields": sorted(str(k) for k in value)[:40]}
    if isinstance(value, list):
        return {"type": "array", "length": len(value)}
    return {"type": type(value).__name__}


def _normalization(op: str, value: Any) -> dict[str, Any]:
    try:
        if op == "whoisjson.whois":
            from core.providers.whoisjson import validate_response
            observation = validate_response(
                "whoisjson:whois", value, collection_time=now,
                query_domain="whoisjson.com",
            )
            return {"component": "core.providers.whoisjson.validate_response",
                    "ok": True, "fields": sorted(observation.to_dict())[:40]}
        if op in {"pulsedive.explore", "otx.subscribed"}:
            provider = "Pulsedive" if op.startswith("pulsedive") else "OTX"
            rows = parse_indicators(provider, value, now)
            return {"component": "experiments.hcd.indicators.parse_indicators",
                    "ok": True, "observations": len(rows)}
    except Exception as exc:
        return {"component": op, "ok": False, "error": type(exc).__name__}
    return {"component": "none", "ok": True, "reason": "no dedicated offline normalizer invoked"}


for step in PLAN:
    op_id = step["op"]
    op = auth.OPERATIONS[op_id]
    entry = {
        "operation": op_id, "provider": op.provider, "method": op.method,
        "path": op.path, "auth_style": op.auth_style, "credit_cost": op.credit_cost,
        "reason": step["why"],
    }
    status, eligibility = auth.operation_status(op_id)
    entry["eligibility"] = eligibility
    try:
        value = auth.fetch(
            op_id, ledger, params=step.get("params"), path_suffix=step.get("path_suffix", ""),
            timeout=10.0, max_bytes=500_000,
        )
        latest = ledger.entries[-1]
        entry.update({
            "attempted": True, "http_status": latest.status, "success": latest.success,
            "error_kind": latest.error_kind, "credits": latest.credits,
            "bytes": latest.bytes_transferred,
            "rate_headers": latest.response_headers,
            "response_shape": _shape(value),
            "normalization": _normalization(op_id, value),
        })
        if op_id == "whoisfreaks.usage" and isinstance(value, dict):
            numbers = [v for v in value.values() if isinstance(v, (int, float)) and not isinstance(v, bool)]
            if numbers:
                ledger.verified_free_credits["WhoisFreaks"] = int(max(numbers))
                entry["free_credit_probe"] = "numeric credit field present"
    except Exception as exc:
        latest = ledger.entries[-1] if ledger.entries else None
        entry.update({
            "attempted": True,
            "http_status": latest.status if latest else None,
            "success": False,
            "error_kind": type(exc).__name__ if isinstance(exc, auth.ProviderBlocked) else (latest.error_kind if latest else type(exc).__name__),
            "credits": latest.credits if latest else 0,
            "bytes": latest.bytes_transferred if latest else 0,
            "rate_headers": latest.response_headers if latest else {},
        })
    results.append(entry)

enable_flags = sorted(k for k in os.environ if k.startswith("PROTEUS_ENABLE_") and os.environ[k].strip())
report = {
    "schema": "pdei01-controlled-validation-v1",
    "generated_at_utc": now,
    "credential_presence": presence,
    "enable_flags_set": enable_flags,
    "operations": results,
    "skipped": SKIPPED,
    "ledger": ledger.as_dict(),
    "cost_usd": 0.0,
    "note": "Credential values are never read into this report; ledger URLs and errors are redacted by the existing client.",
}
out = ROOT / "docs" / "validation" / "pdei01" / "controlled_validation.json"
out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps({
    "report": str(out.relative_to(ROOT)),
    "enable_flags_set": enable_flags,
    "operations": [{
        "operation": r["operation"], "provider": r["provider"],
        "status": r.get("http_status"), "success": r.get("success"),
        "error": r.get("error_kind"), "credits": r.get("credits"),
        "rate_headers": r.get("rate_headers", {}),
    } for r in results],
    "attempts": ledger.attempted, "credits_consumed": ledger.credits_consumed,
    "bytes": ledger.bytes_transferred,
}, indent=2, sort_keys=True))
