"""Passive mail evidence only. Never performs DNS, SMTP or provider requests."""
from datetime import datetime, timezone
import re


def mail_evidence(provider, payload, acquired_at, *, now=None):
    now = now or datetime.now(timezone.utc)
    result = {"provider": provider, "acquired_at": acquired_at,
              "mx_state": "EVIDENCE_UNAVAILABLE", "mx_exchanges": [],
              "spf_state": "EVIDENCE_UNAVAILABLE", "dmarc_state": "EVIDENCE_UNAVAILABLE",
              "dmarc_policy": None, "observed_at": None, "infrastructure_current": False,
              "mail_provider": "UNRESOLVED", "maliciousness": "UNKNOWN",
              "note": "MX is not proof of sending capability, mailbox existence or malicious intent"}
    try:
        age = (now - datetime.fromisoformat(acquired_at.replace("Z", "+00:00"))).total_seconds()
    except (ValueError, TypeError):
        age = 31 * 86400
    if age < 0 or age >= 30 * 86400:
        result.update(mx_state="EVIDENCE_EXPIRED", spf_state="EVIDENCE_EXPIRED",
                      dmarc_state="EVIDENCE_EXPIRED")
        return result
    if provider == "DNSniffer":
        data = payload.get("data") or {}
        status = data.get("status") or {}
        if status.get("status") not in {"ok", "nodata", "nxdomain"}:
            return result
        result["observed_at"] = status.get("checked_at")
        records = data.get("records", [])
        normalized = [(r.get("type"), str(r.get("value", "")), r.get("name", data.get("domain", "")))
                      for r in records]
        result["infrastructure_current"] = any(
            r.get("current") is True and r.get("type") in {"A", "AAAA", "MX"} for r in records)
    elif provider == "WhoisFreaks":
        snapshots = payload.get("historicalDnsRecords") or []
        if not snapshots:
            return result
        latest = max(snapshots, key=lambda r: r.get("queryTime", ""))
        result["observed_at"] = latest.get("queryTime")
        normalized = []
        for r in latest.get("dnsRecords", []):
            kind = r.get("dnsType")
            if kind == "MX":
                fields = r.get("mx_record_columns") or {}
                value = f"{fields.get('priority', '')} {fields.get('target', '')}".strip()
            else:
                fields = r.get("txt_record_columns") or r.get("spf_record_columns") or {}
                value = fields.get("strings", "")
                if isinstance(value, list):
                    value = "".join(value)
            normalized.append((kind, value, r.get("name", "")))
    else:
        return result
    observed = result["observed_at"]
    try:
        stamp = datetime.fromisoformat(observed.replace("Z", "+00:00"))
        stamp = stamp.replace(tzinfo=timezone.utc) if stamp.tzinfo is None else stamp
        if (now-stamp).total_seconds() < 0 or (now-stamp).total_seconds() >= 30*86400:
            result.update(mx_state="EVIDENCE_EXPIRED", spf_state="EVIDENCE_EXPIRED",
                          dmarc_state="EVIDENCE_EXPIRED", infrastructure_current=False)
            return result
    except (AttributeError, ValueError, TypeError):
        result["infrastructure_current"] = False
        return result
    mx = [value for kind, value, _ in normalized if kind == "MX"]
    result["mx_state"] = ("NULL_MX" if mx == ["0 ."] else
                          "MX_PRESENT" if mx and "0 ." not in mx else
                          "CONFLICTING_MX" if mx else "NO_EXPLICIT_MX_OBSERVED")
    result["mx_exchanges"] = mx
    txt = [value.strip('"') for kind, value, _ in normalized if kind in {"TXT", "SPF"}]
    result["spf_state"] = "PRESENT" if any(v.lower().startswith("v=spf1") for v in txt) else "NOT_OBSERVED"
    dmarc = [value.strip('"') for kind, value, name in normalized
             if kind == "TXT" and name.lower().startswith("_dmarc.")
             and value.strip('"').lower().startswith("v=dmarc1")]
    if dmarc:
        result["dmarc_state"] = "PRESENT"
        policy = re.search(r"(?:^|;)\s*p=(none|quarantine|reject)\b", dmarc[0], re.I)
        result["dmarc_policy"] = policy.group(1).lower() if policy else "UNKNOWN"
    return result


def funnel(candidate, evidence=()):
    """Independent attributes; priority is inspectability, never a threat score."""
    registration = any(r.get("registration_supported") is True for r in evidence)
    mail = [r["mail"] for r in evidence if "mail" in r]
    states = {
        "generated_hypothesis": "PREDICTIVE_GENERATION" in candidate.source_categories,
        "observed_identity": candidate.observed,
        "registration_evidence": registration,
        "current_infrastructure_evidence": any(m["infrastructure_current"] for m in mail),
        "brand_resemblance": candidate.observed or bool(candidate.attributions),
        "legitimate_association": "UNRESOLVED",
        "mail_evidence": any(m["mx_state"] in {"MX_PRESENT", "NULL_MX", "NO_EXPLICIT_MX_OBSERVED"} for m in mail),
        "provider_threat_association": candidate.reported_by_provider,
        "independent_corroboration": False,
        "human_reviewed": False,
    }
    reasons = [key for key in ("observed_identity", "registration_evidence",
               "current_infrastructure_evidence", "mail_evidence", "provider_threat_association")
               if states[key]]
    return {"states": states, "priority": len(reasons), "priority_reasons": reasons,
            "evidence_gaps": [k for k,v in states.items() if v is False or v == "UNRESOLVED"],
            "mail": mail, "policy": "hcd4-inspectability-v1; not a maliciousness score"}


def evidence_rank(candidates, evidence, k):
    from .registry import source_neutral_score
    return sorted(candidates, key=lambda c: (
        -funnel(c, evidence.get(c.canonical_hostname, []))["priority"],
        -source_neutral_score(c)[0], c.canonical_hostname, c.brand_id))[:k]
