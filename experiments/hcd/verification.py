"""HCD5 evidence normalization and predeclared readiness; no network effects."""
from dataclasses import asdict
from datetime import datetime, timezone
import ipaddress
import time

import dns.rdata
from core.enrichment.rdap import _registration
from core.mail_security.dns_client import validate_query_name
from core.mail_security.spf import parse_spf
from core.mail_security.policies import tags
from core.inspection.network import is_prohibited_address

VERSION = "hcd5-verification-v1"
TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "TXT": 16}
SUCCESS = {"POSITIVE", "NODATA", "NXDOMAIN"}


def fresh(row, now=None):
    return bool(row and row.get("state") in SUCCESS and
                row.get("fresh_until", 0) > (time.time() if now is None else now))


def normalize_dns(name, kind, payload, acquired):
    name = validate_query_name(name)
    row = {"name": name, "type": kind, "resolver": "Quad9 (9.9.9.9) UDP/53",
           "observed_epoch": acquired, "state": "INVALID_RESPONSE", "records": [],
           "ttl": None, "fresh_until": acquired, "connection_permission": "NOT_AUTHORIZED"}
    try:
        question = payload["Question"]
        if (len(question) != 1 or question[0]["name"].rstrip(".").lower() != name
                or question[0]["type"] != TYPES[kind] or payload.get("TC")):
            return row
        status = payload["Status"]
        if type(status) is not int:
            return row
        row["rcode"] = status
        if status not in (0, 3):
            row["state"] = {2: "SERVFAIL", 5: "REFUSED"}.get(status, "INVALID_RESPONSE")
            return row
        records = []
        for item in payload.get("Answer", []):
            if item["type"] != TYPES[kind]:
                continue
            parsed = dns.rdata.from_text(1, TYPES[kind], item["data"])
            ttl = int(item["TTL"])
            if ttl < 0 or ttl > 2147483647:
                return row
            value = (b"".join(parsed.strings).decode("ascii", "backslashreplace")
                     if kind == "TXT" else parsed.to_text())
            records.append({"owner": item["name"].rstrip(".").lower(), "value": value, "ttl": ttl})
        if status == 3 and records:
            return row
        row.update(state="NXDOMAIN" if status == 3 else "POSITIVE" if records else "NODATA",
                   records=records)
        ttls = [r["ttl"] for r in records]
        if not ttls:
            for item in payload.get("Authority", []):
                if item.get("type") == 6:
                    soa = dns.rdata.from_text(1, 6, item["data"])
                    ttls.append(min(int(item["TTL"]), soa.minimum))
        ttl = min(ttls) if ttls else 0  # no invented negative-cache lifetime
        row.update(ttl=ttl, fresh_until=acquired + ttl)
        return row
    except (KeyError, TypeError, ValueError, UnicodeError, dns.exception.DNSException):
        return row


def normalize_rdap(payload, domain, source, acquired):
    data = asdict(_registration(payload, domain))
    return {"domain": domain, "state": "FOUND", "fields": data, "source": source,
            "observed_epoch": acquired, "fresh_until": acquired + 86400,
            "ownership": "UNKNOWN", "source_lineage": source,
            "personal_contact_data_retained": False}


def mail_assessment(identity, registrable, queries, now=None):
    now = time.time() if now is None else now
    mx = queries.get(identity + "|MX", {})
    txt = queries.get(identity + "|TXT", {})
    direct = queries.get("_dmarc." + identity + "|TXT", {})
    result = {"mx_state": "UNAVAILABLE", "spf_state": "UNAVAILABLE",
              "dmarc_state": "UNAVAILABLE", "dmarc_policy": None,
              "dmarc_scope": None, "mail_provider": "UNRESOLVED",
              "sending_capability": "UNKNOWN", "mailbox_existence": "UNKNOWN",
              "mx_evaluated": mx.get("state") in SUCCESS,
              "spf_evaluated": txt.get("state") in SUCCESS, "dmarc_evaluated": False,
              "complete": False}
    if mx.get("state") in SUCCESS:
        values = [r["value"] for r in mx.get("records", [])]
        result["mx_state"] = ("EXPIRED" if not fresh(mx, now) else
            "NULL_MX" if values == ["0 ."] else "CONFLICTING_MX" if "0 ." in values else
            "EXPLICIT_MX" if values else "NO_EXPLICIT_MX_OBSERVED")
        result["mx_records"] = values
        result["mx_observed_epoch"] = mx.get("observed_epoch")
    if txt.get("state") in SUCCESS:
        spf = [r["value"] for r in txt.get("records", []) if r["value"].lower().startswith("v=spf1")]
        state = "ABSENT"
        if len(spf) > 1:
            state = "INVALID_MULTIPLE"
        elif spf:
            try:
                parse_spf(spf[0])
                state = "PRESENT_SYNTAX_VALID"
            except ValueError:
                state = "PRESENT_SYNTAX_INVALID"
        result["spf_state"] = state if fresh(txt, now) else "EXPIRED"
    policy = direct
    scope = identity
    direct_values = [r["value"] for r in direct.get("records", []) if r["value"].startswith("v=DMARC1")]
    if (identity != registrable and direct.get("state") in SUCCESS and not direct_values):
        policy = queries.get("_dmarc." + registrable + "|TXT", {})
        scope = registrable
    result["dmarc_evaluated"] = policy.get("state") in SUCCESS
    if policy.get("state") in SUCCESS:
        values = [r["value"] for r in policy.get("records", []) if r["value"].startswith("v=DMARC1")]
        state = "ABSENT"
        if len(values) > 1:
            state = "INVALID_MULTIPLE"
        elif values:
            try:
                parsed = tags(values[0])
                if parsed.get("v") != "DMARC1" or parsed.get("p") not in {"none", "quarantine", "reject"}:
                    raise ValueError("invalid policy")
                state = "PRESENT"
                result["dmarc_policy"] = parsed.get("sp", parsed["p"]) if scope != identity else parsed["p"]
                if result["dmarc_policy"] not in {"none", "quarantine", "reject"}:
                    state = "INVALID"
                result["dmarc_scope"] = "ORGANIZATIONAL_FALLBACK" if scope != identity else "EXPLICIT"
                result["policy_record_name"] = "_dmarc." + scope
            except ValueError:
                state = "INVALID"
        result["dmarc_state"] = state if fresh(policy, now) else "EXPIRED"
    result["complete"] = all(result[k] for k in ("mx_evaluated", "spf_evaluated", "dmarc_evaluated"))
    return result


def independence(associations):
    """Unknown lineage never increases independent corroboration."""
    groups = {}
    for row in associations:
        lineage = row.get("original_source")
        key = lineage or "UNRESOLVED_LINEAGE"
        groups.setdefault(key, []).append(row.get("provider", "UNKNOWN"))
    verified = {r["original_source"] for r in associations
                if r.get("original_source") and r.get("independently_validated") is True}
    return {"provider_count": len({r.get("provider") for r in associations}),
            "lineage_groups": groups, "independent_corroboration": len(verified) >= 2,
            "note": "provider counts and separate technical observations are not threat corroboration"}


def assess(candidate, queries, registration=None, provider_rows=(), now=None, strategy=6):
    now = time.time() if now is None else now
    host, root = candidate["identity"], candidate["registrable_domain"]
    dns_rows = [queries.get(host + "|" + kind, {}) for kind in TYPES] if strategy >= 1 else []
    fresh_rows = [r for r in dns_rows if fresh(r, now)]
    addresses = []
    for r in fresh_rows:
        if r.get("type") in {"A", "AAAA"}:
            for value in r["records"]:
                ip = ipaddress.ip_address(value["value"])
                if not is_prohibited_address(ip):
                    addresses.append(str(ip))
    mx = mail_assessment(host, root, queries, now) if strategy >= 1 else {}
    old = candidate.get("existing", [])
    registration_supported = any(r.get("registration_supported") is True for r in old)
    if strategy >= 2 and registration:
        reg_fresh = registration.get("fresh_until")
        if reg_fresh is None and registration.get("acquired_at"):
            acquired = datetime.fromisoformat(
                registration["acquired_at"].replace("Z", "+00:00")).timestamp()
            reg_fresh = acquired + registration.get("retention_days", 30) * 86400
        reg_ok = registration.get("state") == "FOUND" or registration.get("registration_supported") is True
        registration_supported |= bool(reg_ok and (reg_fresh or 0) > now)
    if strategy >= 3:
        registration_supported |= any(r.get("registration_supported") for r in provider_rows)
    threats = [r for r in provider_rows if r.get("threat_association")] if strategy >= 5 else []
    infrastructure = [r for r in provider_rows if r.get("infrastructure_context")] if strategy >= 4 else []
    correlation = independence(threats)
    conflict = (any(r.get("state") == "NXDOMAIN" for r in fresh_rows)
                and any(r.get("state") == "POSITIVE" for r in fresh_rows))
    reasons = []
    if candidate["resemblance"] >= .75:
        reasons.append("strong_brand_resemblance")
    if candidate.get("recent_observation"):
        reasons.append("recent_source_observation")
    if registration_supported:
        reasons.append("registration_evidence")
    if fresh_rows:
        reasons.append("fresh_dns_response")
    if addresses:
        reasons.append("public_address_evidence")
    if mx.get("mx_state") == "EXPLICIT_MX":
        reasons.append("explicit_mx")
    if threats:
        reasons.append("provider_reported_association")
    if infrastructure:
        reasons.append("infrastructure_context")
    legitimate = candidate.get("legitimate_association", "UNRESOLVED")
    # Frozen before acquisition. NXDOMAIN alone cannot establish readiness.
    ready = (candidate["resemblance"] >= .75 and legitimate != "SUPPORTED" and not conflict
             and registration_supported and (bool(addresses) or mx.get("mx_state") == "EXPLICIT_MX"))
    return {
        "identity": host, "observed_identity": True, "registration_evidence": bool(registration_supported),
        "dns_evaluated": any(r.get("state") in SUCCESS for r in dns_rows),
        "fresh_dns": bool(fresh_rows), "dns_existence": any(r.get("state") == "POSITIVE" for r in fresh_rows),
        "public_addresses": sorted(set(addresses)), "address_resolution": bool(addresses),
        "mail": mx, "threat_associations": threats, "correlation": correlation,
        "brand_relevance": candidate["resemblance"], "legitimate_association": legitimate,
        "evidence_conflict": conflict, "evidence_confidence": "CONFLICTING" if conflict else
            "MULTIPLE_TECHNICAL_TYPES" if registration_supported and fresh_rows else "LIMITED",
        "investigation_ready": ready, "priority": len(reasons) - (3 if conflict else 0),
        "priority_reasons": reasons, "policy": VERSION,
        "maliciousness": "UNKNOWN", "human_reviewed": False,
        "limitations": ["No website or mailbox verification", "No independent human ground truth",
                       "DNS and registration are not proof of targeting or maliciousness"],
    }
