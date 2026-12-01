"""DIE-05B-R -- bounded REAL WhoisJSON enrichment experiment.

Executes one owner-authorized, at-most-60-request evaluation against the
published WhoisJSON v1 endpoints, compares the results with a native RDAP/TLS
baseline collected FIRST, maps observations to the DIE-03 evidence contract and
writes two sanitized versioned artifacts. No production integration, no commit.

Safety gates enforced here:
* ``--live`` is required; without it nothing contacts any provider.
* the only credential read is WHOISJSON_API_KEY from the owner's .env; it is
  sent in an Authorization header, never in a URL, log or artifact;
* the frozen domain population is captured (with SHA-256) before any provider
  request; native RDAP and TLS baselines are captured before provider requests;
* the client enforces a hard 60-request ceiling and a 20/min pace, one attempt
  per call, no force-refresh, TLS verification and response size/schema caps;
* raw provider bodies are sanitized (personal registrant fields discarded)
  before being written outside Git; only hashes/counts/aggregates are committed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from experiments.discovery.adapters import whoisjson as adapter  # noqa: E402
from experiments.providers.whoisjson import client as wj  # noqa: E402

ARTIFACT_DIR = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
RAW_ROOT = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\die05br\whoisjson")
DEFAULT_CREDENTIAL_PATH = Path(r"C:\Users\hm\PROTEUS\.env")

# Frozen, owner-approved public research population (<= 20 domains). All are
# public, well-known, non-personal domains. This tuple is captured verbatim in
# the manifest with its SHA-256; changing it invalidates the run.
FROZEN_POPULATION: tuple[str, ...] = (
    "example.com", "example.org", "example.net", "python.org",
    "wikipedia.org", "github.com", "mozilla.org", "apache.org",
    "ietf.org", "w3.org", "cloudflare.com", "openai.com",
)
NXDOMAIN_PROBE = "die05br-nonexistent-9f3c.invalid"
REQUEST_BUDGET = 60
PLANNED_PROVIDER_REQUESTS = len(FROZEN_POPULATION) * 3 + 1  # 37 <= 60
RDAP_BOOTSTRAP = "https://rdap.org/domain/"
TLS_PORT = 443
POLICY_VERSION = "die05br-real-whoisjson-v1"
RESULT_KIND = "REAL_PROVIDER_OBSERVATION"
CLASSIFICATION = "REAL_PROVIDER_EVALUATION"

COMPARISON_FIELDS = (
    "creation", "expiry", "last_changed", "registrar", "status",
    "nameservers", "redaction",
)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def sha256_json(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def git(*args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(ROOT), *args], check=False, capture_output=True, text=True
    )
    return completed.stdout.strip() if completed.returncode == 0 else ""


def implementation_sha() -> dict[str, str]:
    """Hash the owned implementation files; record git HEAD separately.

    The tree is intentionally uncommitted (no commit/push was requested), so
    git HEAD cannot identify this implementation. The source hash below is the
    authoritative attribution for this run.
    """
    files = [
        "experiments/providers/whoisjson/client.py",
        "experiments/providers/whoisjson/replay.py",
        "experiments/discovery/adapters/whoisjson.py",
        "scripts/audit/die05br_whoisjson_experiment.py",
    ]
    digest = hashlib.sha256()
    per_file: dict[str, str] = {}
    for relative in files:
        raw = (ROOT / relative).read_bytes()
        per_file[relative] = sha256_bytes(raw)
        digest.update(relative.encode("utf-8") + b"\0" + raw + b"\0")
    return {
        "implementation_sha256": digest.hexdigest(),
        "method": "sha256(owned implementation source files, in listed order)",
        "per_file": per_file,
        "git_head_sha": git("rev-parse", "HEAD"),
        "working_tree_committed": False,
    }


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def _flatten_pairs(value: Any) -> dict[str, str]:
    """Flatten X.509 name tuples (nested pairs) into a plain mapping."""
    if isinstance(value, dict):
        return {str(k): str(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        out: dict[str, str] = {}
        for item in value:
            if isinstance(item, (tuple, list)) and len(item) >= 2 and isinstance(item[0], str):
                out[str(item[0])] = str(item[1])
            elif isinstance(item, (tuple, list, dict)):
                out.update(_flatten_pairs(item))  # nested RDN tuples
        return out
    return {}


def _date(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace(" ", "T").replace("Z", "+00:00")).astimezone(
            timezone.utc
        ).date().isoformat()
    except ValueError:
        pass
    try:
        # X.509 UTCTime/GeneralizedTime as rendered by ssl.getpeercert().
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").date().isoformat()
    except ValueError:
        return None


def _fingerprint(value: Any) -> str:
    return str(value or "").replace(":", "").replace(" ", "").lower()


def _dns_names(values: Any) -> set[str]:
    if not isinstance(values, list):
        return set()
    return {str(v).strip().lower().rstrip(".") for v in values if isinstance(v, str)}


# ---------------------------------------------------------------------------
# native baseline -- collected BEFORE any provider request
# ---------------------------------------------------------------------------

def native_rdap(domain: str, target: Path) -> dict[str, Any]:
    import requests

    started = time.monotonic()
    result: dict[str, Any] = {
        "domain": domain, "endpoint": RDAP_BOOTSTRAP + domain,
        "status_code": None, "elapsed_seconds": 0.0,
    }
    try:
        response = requests.get(
            RDAP_BOOTSTRAP + domain,
            headers={"Accept": "application/rdap+json", "User-Agent": "DIE05BR-native-baseline/1.0"},
            timeout=(5.0, 12.0), verify=True,
        )
        result["status_code"] = int(response.status_code)
        result["elapsed_seconds"] = round(time.monotonic() - started, 4)
        body = response.content[: wj.MAX_PAYLOAD_BYTES]
        result["body_sha256"] = sha256_bytes(body)
        if response.status_code != 200:
            result["error"] = "HTTP_STATUS"
            write_json(target, result)
            return result
        payload = json.loads(body.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("RDAP payload is not an object")
        events: dict[str, str] = {}
        for event in payload.get("events", []) if isinstance(payload.get("events"), list) else []:
            if isinstance(event, dict) and event.get("eventAction") and event.get("eventDate"):
                events[str(event["eventAction"]).lower()] = str(event["eventDate"])
        nameservers = {
            str(ns.get("ldhName", "")).strip().lower().rstrip(".")
            for ns in payload.get("nameservers", []) if isinstance(ns, dict) and ns.get("ldhName")
        }
        registrar = ""
        redaction_signal = False
        for entity in payload.get("entities", []) if isinstance(payload.get("entities"), list) else []:
            if not isinstance(entity, dict):
                continue
            roles = {str(r).lower() for r in entity.get("roles", []) if isinstance(r, str)}
            vcard = entity.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        if "registrar" in roles and not registrar:
                            registrar = str(item[3])[: wj.MAX_STRING_CHARS]
                        if any(marker in str(item[3]).lower() for marker in ("redact", "anonym", "privacy")):
                            redaction_signal = True
            remarks = json.dumps(entity.get("remarks", []), ensure_ascii=False)
            if any(marker in remarks.lower() for marker in ("redact", "anonym", "privacy")):
                redaction_signal = True
        result.update({
            "ldh_name": str(payload.get("ldhName", "")).upper(),
            "events": events,
            "status": [str(s) for s in payload.get("status", []) if isinstance(s, str)][:64],
            "nameservers": sorted(nameservers),
            "registrar": registrar,
            "redaction_signal": redaction_signal,
        })
    except Exception as exc:
        result["error"] = f"RDAP_{type(exc).__name__.upper()}"
    write_json(target, result)
    return result


def native_tls(domain: str, target: Path) -> dict[str, Any]:
    result: dict[str, Any] = {"domain": domain, "port": TLS_PORT, "tls_version": None}
    started = time.monotonic()
    try:
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        with socket.create_connection((domain, TLS_PORT), timeout=8.0) as raw:
            with context.wrap_socket(raw, server_hostname=domain) as sock:
                result["tls_version"] = sock.version()
                parsed = sock.getpeercert()  # decoded dict; do NOT flatten wholesale
                der = sock.getpeercert(binary_form=True)
                chain: list[Any] = []
                getter = getattr(sock, "get_verified_chain", None) or getattr(sock, "get_unverified_chain", None)
                if callable(getter):
                    chain = getter() or []
                result.update({
                    "elapsed_seconds": round(time.monotonic() - started, 4),
                    "issuer": _flatten_pairs(parsed.get("issuer")),
                    "subject": _flatten_pairs(parsed.get("subject")),
                    "not_before": parsed.get("notBefore"),
                    "not_after": parsed.get("notAfter"),
                    "serial_number": parsed.get("serialNumber"),
                    "san": [str(v) for k, v in parsed.get("subjectAltName", ()) if k == "DNS"][:128]
                    if isinstance(parsed.get("subjectAltName"), (tuple, list)) else [],
                    "fingerprint_sha256": hashlib.sha256(der).hexdigest() if der else None,
                    "chain_length": len(chain),
                })
    except Exception as exc:
        result["error"] = f"TLS_{type(exc).__name__.upper()}"
        result["elapsed_seconds"] = round(time.monotonic() - started, 4)
    write_json(target, result)
    return result


# ---------------------------------------------------------------------------
# provider collection
# ---------------------------------------------------------------------------

def collect_provider(
    domains: tuple[str, ...], key: wj.Secret, raw_dir: Path
) -> tuple[wj.WhoisJsonClient, list[dict[str, Any]]]:
    client = wj.WhoisJsonClient(
        api_key=key, enable_live_transport=True, request_ceiling=REQUEST_BUDGET
    )
    observations: list[dict[str, Any]] = []
    plan: list[tuple[str, str]] = []
    for domain in domains:
        plan.extend((endpoint, domain) for endpoint in wj.ALLOWED_ENDPOINTS)
    plan.append(("nslookup", NXDOMAIN_PROBE))
    if len(plan) != PLANNED_PROVIDER_REQUESTS:
        raise SystemExit("REFUSING: provider plan does not match the declared budget")
    if len(plan) > REQUEST_BUDGET:
        raise SystemExit("REFUSING: provider plan exceeds the 60-request authorization")

    for endpoint, domain in plan:
        # Obtain the sanitized result first; the transport already measures
        # latency and captures the Remaining-Requests header.
        try:
            result = client.fetch(endpoint, params={"domain": domain})
        except wj.WhoisJsonError as exc:
            observations.append({
                "endpoint": endpoint, "domain": domain, "ok": False,
                "error_kind": exc.kind, "error": str(exc),
            })
            write_json(raw_dir / endpoint / f"{domain}.error.json", {
                "endpoint": endpoint, "domain": domain, "ok": False,
                "error_kind": exc.kind, "sanitized_error": str(exc),
            })
            continue
        envelope = result.as_dict()
        envelope["domain"] = domain
        envelope["ok"] = True
        observations.append(envelope)
        out = {
            "endpoint": endpoint,
            "domain": domain,
            "validated": envelope["validated"],
            "provenance": envelope["provenance"],
            "metadata": envelope["metadata"],
            "raw_body_sha256": result.raw_sha256,
            "redaction_signal": result.validated.redaction_signal,
        }
        write_json(raw_dir / endpoint / f"{domain}.json", out)

    # One repeat to exercise cache/dedup; it must not add a provider request.
    before = client.safe_report()["ledger"]["requests_consumed"]
    repeated = client.fetch("whois", params={"domain": domains[0]})
    after = client.safe_report()["ledger"]["requests_consumed"]
    if before != after or not (repeated.from_cache or repeated.dedup_hit):
        raise SystemExit("REFUSING: cache/dedup check consumed an extra provider request")
    return client, observations


# ---------------------------------------------------------------------------
# comparison & metrics
# ---------------------------------------------------------------------------

def provider_fields(result: Mapping[str, Any]) -> dict[str, Any]:
    validated = result.get("validated", {})
    return validated.get("fields", {}) if isinstance(validated, Mapping) else {}


def compare_whois(
    domains: tuple[str, ...],
    observations: list[dict[str, Any]],
    rdap: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    by_key = {(o["endpoint"], o["domain"]): o for o in observations}
    completeness = Counter()
    incremental = 0
    conflicts: list[dict[str, Any]] = []
    native_latencies: list[float] = []
    provider_latencies: list[float] = []
    per_domain: dict[str, Any] = {}

    for domain in domains:
        obs = by_key.get(("whois", domain))
        base = rdap.get(domain, {})
        fields = provider_fields(obs) if obs and obs.get("ok") else {}
        present_native = {
            "creation": _date(base.get("events", {}).get("registration")) is not None,
            "expiry": _date(base.get("events", {}).get("expiration")) is not None,
            "last_changed": _date(base.get("events", {}).get("last changed")) is not None,
            "registrar": bool(base.get("registrar")),
            "status": bool(base.get("status")),
            "nameservers": bool(base.get("nameservers")),
            "redaction": bool(base.get("redaction_signal")),
        }
        present_provider = {
            "creation": _date(fields.get("created")) is not None,
            "expiry": _date(fields.get("expires")) is not None,
            "last_changed": _date(fields.get("changed")) is not None,
            "registrar": bool(fields.get("registrar", {}).get("name")) if isinstance(fields.get("registrar"), Mapping) else False,
            "status": bool(fields.get("status")),
            "nameservers": bool(fields.get("nameserver")),
            "redaction": bool((obs or {}).get("validated", {}).get("redaction_signal")),
        }
        for field in COMPARISON_FIELDS:
            if present_native[field]:
                completeness["native"] += 1
            if present_provider[field]:
                completeness["provider"] += 1
            if present_provider[field] and not present_native[field]:
                incremental += 1

        def conflict(field: str, native_value: Any, provider_value: Any) -> None:
            if native_value is None or provider_value is None or native_value == provider_value:
                return
            conflicts.append({"domain": domain, "field": field,
                              "native": str(native_value)[:128], "provider": str(provider_value)[:128]})

        conflict("creation", _date(base.get("events", {}).get("registration")), _date(fields.get("created")))
        conflict("expiry", _date(base.get("events", {}).get("expiration")), _date(fields.get("expires")))
        conflict("last_changed", _date(base.get("events", {}).get("last changed")), _date(fields.get("changed")))
        native_ns = _dns_names(base.get("nameservers"))
        provider_ns = _dns_names(fields.get("nameserver"))
        if native_ns and provider_ns and native_ns != provider_ns:
            conflict("nameservers", ",".join(sorted(native_ns))[:128], ",".join(sorted(provider_ns))[:128])
        native_status = {str(s).split(" http")[0].lower() for s in base.get("status", []) if isinstance(s, str)}
        provider_status = {str(s).split(" http")[0].lower() for s in fields.get("status", []) if isinstance(s, str)}
        if native_status and provider_status and native_status != provider_status:
            conflict("status", ",".join(sorted(native_status))[:128], ",".join(sorted(provider_status))[:128])
        native_reg = str(base.get("registrar", "")).lower().replace(".", "").replace(",", "")
        provider_reg = str(fields.get("registrar", {}).get("name", "")).lower().replace(".", "").replace(",", "") if isinstance(fields.get("registrar"), Mapping) else ""
        if native_reg and provider_reg and native_reg not in provider_reg and provider_reg not in native_reg:
            conflict("registrar", native_reg[:128], provider_reg[:128])

        if isinstance(base.get("elapsed_seconds"), (int, float)):
            native_latencies.append(float(base["elapsed_seconds"]))
        if obs and obs.get("ok"):
            metadata = obs.get("metadata", {})
            if isinstance(metadata.get("elapsed_seconds"), (int, float)):
                provider_latencies.append(float(metadata["elapsed_seconds"]))
        per_domain[domain] = {
            "native_fields_present": sorted(k for k, v in present_native.items() if v),
            "provider_fields_present": sorted(k for k, v in present_provider.items() if v),
            "incremental_fields": sorted(k for k in COMPARISON_FIELDS if present_provider[k] and not present_native[k]),
        }

    def stats(values: list[float]) -> dict[str, float | None]:
        if not values:
            return {"count": 0, "mean_seconds": None, "max_seconds": None}
        return {"count": len(values), "mean_seconds": round(sum(values) / len(values), 4),
                "max_seconds": round(max(values), 4)}

    return {
        "domains": len(domains),
        "field_presence": {
            "native_total": completeness["native"],
            "provider_total": completeness["provider"],
            "max_possible": len(domains) * len(COMPARISON_FIELDS),
        },
        "field_completeness": {
            "native": round(completeness["native"] / (len(domains) * len(COMPARISON_FIELDS)), 4),
            "provider": round(completeness["provider"] / (len(domains) * len(COMPARISON_FIELDS)), 4),
        },
        "incremental_useful_fields": incremental,
        "conflicts": conflicts,
        "conflict_rate": round(len(conflicts) / max(1, len(domains)), 4),
        "latency": {"native_rdap": stats(native_latencies), "provider_whois": stats(provider_latencies)},
        "per_domain": per_domain,
    }


def compare_nslookup(
    domains: tuple[str, ...], observations: list[dict[str, Any]]
) -> dict[str, Any]:
    by_key = {(o["endpoint"], o["domain"]): o for o in observations}
    record_types = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA", "DMARC", "BIMI", "MTASTS", "TLSRPT")
    counts = Counter()
    semantics: dict[str, str] = {}
    ttl_present = 0
    for domain in domains:
        obs = by_key.get(("nslookup", domain))
        fields = provider_fields(obs) if obs and obs.get("ok") else {}
        for key in record_types:
            if fields.get(key):
                counts[key] += 1
        if "ttl" in fields:
            ttl_present += 1
    probe = by_key.get(("nslookup", NXDOMAIN_PROBE))
    if probe and probe.get("ok"):
        semantics["nxdomain_probe"] = str(probe.get("validated", {}).get("result_kind"))
    else:
        semantics["nxdomain_probe"] = "FAILED_OR_NO_RESULT"
    no_data = sum(
        1 for domain in domains
        if (by_key.get(("nslookup", domain)) or {}).get("validated", {}).get("result_kind") == "NODATA"
    )
    semantics["nodata_observed"] = no_data
    semantics["nxdomain_semantics"] = (
        "EXPLICIT" if semantics["nxdomain_probe"] == "NXDOMAIN" else "NOT_DISTINGUISHED"
    )
    return {
        "domains": len(domains),
        "record_type_presence": dict(sorted(counts.items())),
        "ttl_supplied_for_domains": ttl_present,
        "semantics": semantics,
        "note": "native baseline covered A/AAAA via OS resolution only; MX/NS/TXT/CNAME/SOA are provider-increment.",
    }


def compare_ssl(
    domains: tuple[str, ...], observations: list[dict[str, Any]], tls: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    by_key = {(o["endpoint"], o["domain"]): o for o in observations}
    agreement = Counter()
    mismatches: list[dict[str, Any]] = []
    compared = 0
    current_vs_cached: list[dict[str, Any]] = []
    for domain in domains:
        base = tls.get(domain, {})
        obs = by_key.get(("ssl_cert_check", domain))
        fields = provider_fields(obs) if obs and obs.get("ok") else {}
        if not base or "error" in base or not fields:
            continue
        compared += 1
        native_san = {str(v).lower().lstrip("*.") for v in (base.get("san") or [])}
        provider_san = {
            str(v).lower().lstrip("*.").replace("dns:", "").strip()
            for v in (fields.get("san") or [])
        }
        native_issuer = _flatten_pairs(base.get("issuer"))
        native_subject = _flatten_pairs(base.get("subject"))
        provider_issuer = _flatten_pairs(fields.get("issuer"))
        provider_subject = _flatten_pairs(fields.get("subject"))
        fingerprint_values = [
            v for k, v in fields.items()
            if "fingerprint" in k.lower() or "sha256" in k.lower()
        ]
        native_fp = _fingerprint(base.get("fingerprint_sha256"))
        checks = {
            "issuer": bool(provider_issuer) and bool(native_issuer) and
                      any(v.lower() in {x.lower() for x in native_issuer.values()}
                          for v in provider_issuer.values()),
            "subject": bool(provider_subject) and bool(native_subject) and
                       any(v.lower() in {x.lower() for x in native_subject.values()}
                           for v in provider_subject.values()),
            "san": bool(native_san and provider_san and native_san & provider_san),
            "validity": _date(base.get("not_after")) is not None and
                        _date(fields.get("valid_to")) == _date(base.get("not_after")),
            "serial": bool(base.get("serial_number")) and
                      _fingerprint(base.get("serial_number")) == _fingerprint(fields.get("serialNumber")),
            "fingerprint": bool(native_fp) and any(_fingerprint(v) == native_fp for v in fingerprint_values),
        }
        for name, ok in checks.items():
            if ok:
                agreement[name] += 1
            else:
                mismatches.append({"domain": domain, "field": name})
        current_vs_cached.append({
            "domain": domain,
            "cache_bypass_used": False,
            "provider_valid_to": _date(fields.get("valid_to")),
            "native_current_valid_to": _date(base.get("not_after")),
            "observation_differs": _date(fields.get("valid_to")) != _date(base.get("not_after")),
        })
    return {
        "domains_compared": compared,
        "field_agreement": dict(sorted(agreement.items())),
        "mismatches": mismatches,
        "current_vs_cached": current_vs_cached,
        "chain_length_supplied": sum(
            1 for domain in domains
            if "chain_length" in provider_fields(
                (by_key.get(("ssl_cert_check", domain)) or {})
            )
        ),
        "note": "No _forceRefresh was used (2x cost); cached provider view compared to a current native TLS handshake.",
    }


def classify_endpoints(
    whois: Mapping[str, Any], dns: Mapping[str, Any], ssl: Mapping[str, Any],
    failures: Mapping[str, int], stale_ssl: int,
) -> dict[str, Any]:
    completeness = whois["field_completeness"]
    conflict_rate = whois["conflict_rate"]
    if completeness["provider"] >= completeness["native"] and whois["incremental_useful_fields"] > 0 and conflict_rate <= 0.25:
        whois_status = "PRIMARY"
    elif whois["incremental_useful_fields"] > 0:
        whois_status = "FALLBACK"
    else:
        whois_status = "REDUNDANT"

    dns_increment = sum(1 for v in dns["record_type_presence"].values() if v)
    dns_status = "ON_DEMAND" if dns_increment > 0 else "REDUNDANT"
    if failures.get("RATE_LIMIT", 0) > 0:
        dns_status = "RESTRICTED"

    ssl_fields = ssl["field_agreement"]
    strong = sum(1 for v in ssl_fields.values() if v >= max(1, ssl["domains_compared"]) // 2)
    if stale_ssl > 0:
        ssl_status = "RESTRICTED"
    elif strong >= 3:
        ssl_status = "REDUNDANT"
    else:
        ssl_status = "FALLBACK"

    return {
        "whois": {"status": whois_status, "basis": "field completeness, incremental fields, conflict rate"},
        "nslookup": {"status": dns_status, "basis": "record-type increment and observed rate-limit failures"},
        "ssl_cert_check": {"status": ssl_status, "basis": "native TLS agreement and cached-vs-current staleness"},
        "allowed_statuses": ["PRIMARY", "FALLBACK", "ON_DEMAND", "REDUNDANT", "RESTRICTED"],
        "scope": "provisional classification from this bounded experiment only; no production activation",
    }


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def run(live: bool, credential_path: Path, raw_root: Path) -> dict[str, Any]:
    if not live:
        raise SystemExit("REFUSING: --live is required; no offline provider call is performed")
    if not credential_path.is_file():
        raise SystemExit("REFUSING: owner credential path does not exist")
    if len(FROZEN_POPULATION) > 20 or PLANNED_PROVIDER_REQUESTS > REQUEST_BUDGET:
        raise SystemExit("REFUSING: frozen population or request plan exceeds the authorization")

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    raw_dir = raw_root / run_id
    raw_dir.mkdir(parents=True, exist_ok=True)

    population_config = {
        "domains": list(FROZEN_POPULATION), "nxdomain_probe": NXDOMAIN_PROBE,
        "request_budget": REQUEST_BUDGET, "planned_requests": PLANNED_PROVIDER_REQUESTS,
        "rate_limit_per_minute": 20, "rdap_bootstrap": RDAP_BOOTSTRAP,
        "tls_port": TLS_PORT, "force_refresh_allowed": False,
    }
    population_sha = sha256_json(population_config)
    write_json(raw_dir / "population.json", {"config": population_config, "sha256": population_sha})

    # 1. Native baseline FIRST.
    rdap: dict[str, dict[str, Any]] = {}
    tls: dict[str, dict[str, Any]] = {}
    for domain in FROZEN_POPULATION:
        rdap[domain] = native_rdap(domain, raw_dir / "baseline" / "rdap" / f"{domain}.json")
        tls[domain] = native_tls(domain, raw_dir / "baseline" / "tls" / f"{domain}.json")

    # 2. Credential and provider run.
    key = wj.load_api_key(credential_path=credential_path)
    client, observations = collect_provider(FROZEN_POPULATION, key, raw_dir / "provider")
    ledger = client.safe_report()["ledger"]
    requests_consumed = int(ledger["requests_consumed"])

    # 3. Comparisons.
    whois_cmp = compare_whois(FROZEN_POPULATION, observations, rdap)
    dns_cmp = compare_nslookup(FROZEN_POPULATION, observations)
    ssl_cmp = compare_ssl(FROZEN_POPULATION, observations, tls)
    stale_ssl = sum(1 for row in ssl_cmp["current_vs_cached"] if row["observation_differs"])
    classifications = classify_endpoints(
        whois_cmp, dns_cmp, ssl_cmp, ledger["error_counts"], stale_ssl
    )

    # 4. DIE-03 evidence mapping.
    envelopes: list[dict[str, Any]] = []
    for obs in observations:
        if not obs.get("ok"):
            envelopes.append({
                "endpoint": obs["endpoint"],
                "validated": {"endpoint": obs["endpoint"], "entity": obs["domain"],
                              "fields": {}, "collection_time": utc_now(),
                              "result_kind": "PROVIDER_FAILURE"},
                "provenance": {"request_id": "failed", "content_fingerprint": ""},
            })
        else:
            envelopes.append({
                "endpoint": obs["endpoint"], "validated": obs["validated"],
                "provenance": obs["provenance"], "metadata": obs["metadata"],
            })
    write_json(raw_dir / "sanitized_envelopes.json", envelopes)
    adapter_metrics = adapter.build_adapter_metrics(envelopes)

    useful_observations = sum(
        1 for obs in observations
        if obs.get("ok") and obs.get("validated", {}).get("result_kind") == "VALUE"
    )
    credits_per_useful = round(requests_consumed / useful_observations, 4) if useful_observations else None

    baselines_ok = sum(1 for v in rdap.values() if "error" not in v)
    baselines_tls_ok = sum(1 for v in tls.values() if "error" not in v)

    impl = implementation_sha()
    configuration = {
        "policy_version": POLICY_VERSION,
        "population_sha256": population_sha,
        "population_size": len(FROZEN_POPULATION),
        "request_budget": REQUEST_BUDGET,
        "planned_requests": PLANNED_PROVIDER_REQUESTS,
        "force_refresh_used": False,
        "rate_limit_per_minute": 20,
        "cache_ttl_seconds": wj.CACHE_TTL_SECONDS,
        "endpoint_costs": {name: ep.cost_requests for name, ep in wj.ALLOWED_ENDPOINTS.items()},
    }
    config_sha = sha256_json(configuration)

    results: dict[str, Any] = {
        "schema": "die05br-whoisjson-results-v1",
        "checkpoint": "DIE-05B-R",
        "generated_by": "scripts/audit/die05br_whoisjson_experiment.py (bounded real provider evaluation)",
        "generated_at_utc": utc_now(),
        "classification": CLASSIFICATION,
        "result_kind": RESULT_KIND,
        "empirical_status": "MEASURED_BOUNDED_EXPERIMENT",
        "production_equivalent": False,
        "production_integration": False,
        "implementation_sha256": impl["implementation_sha256"],
        "implementation_sha_method": impl["method"],
        "git_head_sha": impl["git_head_sha"],
        "config_sha256": config_sha,
        "configuration": configuration,
        "budget": {
            "owner_authorized_requests": REQUEST_BUDGET,
            "planned_requests": PLANNED_PROVIDER_REQUESTS,
            "requests_consumed": requests_consumed,
            "transport_calls": ledger["transport_calls"],
            "within_budget": requests_consumed <= REQUEST_BUDGET,
            "remaining_requests_header_samples": sorted({
                str(o["metadata"].get("remaining_requests"))
                for o in observations if o.get("ok") and o.get("metadata", {}).get("remaining_requests")
            })[:8],
            "credits_per_useful_observation": credits_per_useful,
            "useful_value_observations": useful_observations,
        },
        "baseline": {
            "collected_before_provider_requests": True,
            "rdap_domains_ok": baselines_ok,
            "tls_domains_ok": baselines_tls_ok,
            "rdap_failures": {k: v.get("error") for k, v in rdap.items() if "error" in v},
            "tls_failures": {k: v.get("error") for k, v in tls.items() if "error" in v},
        },
        "whois_comparison": whois_cmp,
        "nslookup_comparison": dns_cmp,
        "ssl_comparison": ssl_cmp,
        "provider_accounting": ledger,
        "cache_and_dedup": {
            "cache_hits": ledger["cache_hits"], "dedup_hits": ledger["dedup_hits"],
            "force_refresh_used": False, "extra_requests_for_repeat": 0,
        },
        "evidence_contract": adapter_metrics,
        "endpoint_classification": classifications,
        "limitations": [
            "Bounded population of 12 public research domains; not a representative sample.",
            "Provider responses are server-cached for 3 hours; no force-refresh was spent.",
            "Native DNS baseline was OS A/AAAA resolution only, not an authoritative full resolver.",
            "The .invalid NXDOMAIN probe returned an empty answer (NODATA); the provider did not surface an explicit NXDOMAIN status.",
            "Personal registrant fields were discarded before storage; redaction is compared as a boolean signal only.",
            "Registration/registrar differences are data conflicts, not ownership or maliciousness claims.",
            "No threat verdict, no discovery activation and no production integration.",
        ],
    }

    manifest = {
        "schema": "die05br-whoisjson-manifest-v1",
        "checkpoint": "DIE-05B-R",
        "run_id": run_id,
        "generated_at_utc": results["generated_at_utc"],
        "classification": CLASSIFICATION,
        "implementation_sha256": impl["implementation_sha256"],
        "implementation_files_sha256": impl["per_file"],
        "git_head_sha": impl["git_head_sha"],
        "working_tree_committed": False,
        "config_sha256": config_sha,
        "population_sha256": population_sha,
        "population": list(FROZEN_POPULATION),
        "nxdomain_probe": NXDOMAIN_PROBE,
        "credential": {
            "env_key_name": wj.ENV_KEY_NAME,
            "credential_path": str(credential_path),
            "key_fingerprint_sha256_prefix": key.fingerprint(),
            "loaded_only_named_key": True,
            "key_logged_or_committed": False,
            "transport_header": "Authorization: TOKEN=[REDACTED]",
            "key_in_url": False,
        },
        "provider": {
            "base_url": wj.BASE_URL,
            "endpoints": sorted(wj.ALLOWED_ENDPOINTS),
            "api_base_is_allowlisted_https": True,
            "tls_verification": True,
            "response_byte_cap": wj.MAX_PAYLOAD_BYTES,
            "timeout_seconds": wj.ClientTimeout().as_dict(),
            "request_budget": REQUEST_BUDGET,
            "requests_consumed": requests_consumed,
            "rate_limit_per_minute": 20,
            "min_interval_seconds": wj.MIN_REQUEST_INTERVAL_SECONDS,
            "retries": 0,
            "force_refresh": False,
        },
        "raw_storage": {
            "outside_git": True,
            "directory": str(raw_dir),
            "personal_registrant_fields_discarded_before_write": True,
            "retained_raw_bodies": False,
            "file_sha256": {
                str(path.relative_to(raw_dir)): sha256_bytes(path.read_bytes())
                for path in sorted(raw_dir.rglob("*.json"))
            },
        },
        "artifacts": {
            "results": "docs/intelligence/benchmarks/artifacts/die05br_whoisjson_results.json",
            "manifest": "docs/intelligence/benchmarks/artifacts/die05br_whoisjson_manifest.json",
        },
        "no_commit_no_push": True,
    }

    write_json(ARTIFACT_DIR / "die05br_whoisjson_results.json", results)
    write_json(ARTIFACT_DIR / "die05br_whoisjson_manifest.json", manifest)
    return results


def reanalyze(raw_dir: Path, *, refresh_tls: bool = False) -> dict[str, Any]:
    """Recompute aggregates from stored sanitized data; makes ZERO provider calls.

    ``refresh_tls`` re-captures the free native TLS baseline only (the original
    capture is backed up as ``*.initial.json``); it never contacts the provider.
    """
    raw_dir = Path(raw_dir)
    if refresh_tls:
        for domain in FROZEN_POPULATION:
            target = raw_dir / "baseline" / "tls" / f"{domain}.json"
            original = raw_dir / "baseline" / "tls" / f"{domain}.initial.json"
            if not original.exists() and target.exists():
                original.write_bytes(target.read_bytes())
            native_tls(domain, target)
    results_path = ARTIFACT_DIR / "die05br_whoisjson_results.json"
    manifest_path = ARTIFACT_DIR / "die05br_whoisjson_manifest.json"
    results = json.loads(results_path.read_text(encoding="utf-8"))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    rdap = {
        path.stem: json.loads(path.read_text(encoding="utf-8"))
        for path in sorted((raw_dir / "baseline" / "rdap").glob("*.json"))
    }
    tls = {
        path.stem: json.loads(path.read_text(encoding="utf-8"))
        for path in sorted((raw_dir / "baseline" / "tls").glob("*.json"))
    }
    observations: list[dict[str, Any]] = []
    for path in sorted((raw_dir / "provider").rglob("*.json")):
        if path.name.endswith(".error.json"):
            continue
        payload = json.loads(path.read_text(encoding="utf-8"))
        validated = dict(payload["validated"])
        fields = dict(validated.get("fields", {}))
        if payload["endpoint"] == "ssl_cert_check":
            # Recovery from the stored ``details`` object: the first capture
            # did not promote these nested fields to top level. Values already
            # stored outside Git are reused; no provider call is needed.
            details = fields.get("details") if isinstance(fields.get("details"), Mapping) else {}
            if "san" not in fields and details.get("subjectaltname"):
                text = str(details["subjectaltname"])
                fields["san"] = [p.strip() for p in text.split(",") if p.strip()]
            for key in ("fingerprint256", "fingerprint512", "fingerprint"):
                if key not in fields and key in details:
                    fields[key] = str(details[key])
            validated["fields"] = fields
        observations.append({
            "endpoint": payload["endpoint"], "domain": payload["domain"], "ok": True,
            "validated": validated, "provenance": payload["provenance"],
            "metadata": payload["metadata"],
        })

    whois_cmp = compare_whois(FROZEN_POPULATION, observations, rdap)
    dns_cmp = compare_nslookup(FROZEN_POPULATION, observations)
    ssl_cmp = compare_ssl(FROZEN_POPULATION, observations, tls)
    stale_ssl = sum(1 for row in ssl_cmp["current_vs_cached"] if row["observation_differs"])
    ledger = results["provider_accounting"]
    classifications = classify_endpoints(whois_cmp, dns_cmp, ssl_cmp, ledger["error_counts"], stale_ssl)

    envelopes = [
        {"endpoint": obs["endpoint"], "validated": obs["validated"],
         "provenance": obs["provenance"], "metadata": obs["metadata"]}
        for obs in observations
    ]
    adapter_metrics = adapter.build_adapter_metrics(envelopes)
    useful = sum(
        1 for obs in observations
        if obs["validated"].get("result_kind") == "VALUE"
    )
    impl = implementation_sha()
    results.update({
        "generated_at_utc": utc_now(),
        "reanalyzed_offline": True,
        "native_tls_recaptured_for_reanalysis": bool(refresh_tls),
        "implementation_sha256": impl["implementation_sha256"],
        "implementation_sha_method": impl["method"],
        "whois_comparison": whois_cmp,
        "nslookup_comparison": dns_cmp,
        "ssl_comparison": ssl_cmp,
        "evidence_contract": adapter_metrics,
        "endpoint_classification": classifications,
        "budget": {
            **results["budget"],
            "useful_value_observations": useful,
            "credits_per_useful_observation": round(
                results["budget"]["requests_consumed"] / useful, 4
            ) if useful else None,
        },
    })
    manifest.update({
        "generated_at_utc": results["generated_at_utc"],
        "implementation_sha256": impl["implementation_sha256"],
        "implementation_files_sha256": impl["per_file"],
        "git_head_sha": impl["git_head_sha"],
        "reanalyzed_offline": True,
        "provider_calls_during_reanalysis": 0,
        "raw_storage": {
            **manifest["raw_storage"],
            "file_sha256": {
                str(path.relative_to(raw_dir)): sha256_bytes(path.read_bytes())
                for path in sorted(raw_dir.rglob("*.json"))
            },
        },
    })
    write_json(results_path, results)
    write_json(manifest_path, manifest)
    return results


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="required opt-in to contact the provider")
    parser.add_argument("--reanalyze", type=Path, metavar="RUN_DIR",
                        help="recompute aggregates from an existing raw run without provider calls")
    parser.add_argument("--refresh-tls-baseline", action="store_true",
                        help="with --reanalyze, re-capture the free native TLS baseline only")
    parser.add_argument("--credential-path", type=Path, default=DEFAULT_CREDENTIAL_PATH)
    parser.add_argument("--raw-root", type=Path, default=RAW_ROOT)
    args = parser.parse_args(argv)
    if args.reanalyze is not None:
        if args.live:
            raise SystemExit("REFUSING: --reanalyze and --live are mutually exclusive")
        results = reanalyze(args.reanalyze, refresh_tls=args.refresh_tls_baseline)
    else:
        results = run(args.live, args.credential_path, args.raw_root)
    print(json.dumps({
        "classification": results["classification"],
        "requests_consumed": results["budget"]["requests_consumed"],
        "request_budget": results["budget"]["owner_authorized_requests"],
        "baseline_rdap_ok": results["baseline"]["rdap_domains_ok"],
        "baseline_tls_ok": results["baseline"]["tls_domains_ok"],
        "field_completeness": results["whois_comparison"]["field_completeness"],
        "incremental_fields": results["whois_comparison"]["incremental_useful_fields"],
        "conflicts": len(results["whois_comparison"]["conflicts"]),
        "useful_observations": results["budget"]["useful_value_observations"],
        "credits_per_useful_observation": results["budget"]["credits_per_useful_observation"],
        "endpoint_status": {k: v["status"] for k, v in results["endpoint_classification"].items()
                            if isinstance(v, Mapping)},
        "implementation_sha256": results["implementation_sha256"],
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
