"""Display projection for selective existing-data lookups; excludes personal data."""


def evidence_fields(provider, payload):
    if isinstance(payload, list):
        payload = payload[0] if payload else {}
    if provider == "WhoisJSON":
        keys = ("created", "changed", "expires", "registrar", "registered", "status", "ips")
    elif provider == "WhoisFreaks":
        keys = ("create_date", "update_date", "expiry_date", "domain_registered", "domain_status")
    elif provider == "IPinfo":
        keys = ("asn", "org", "country", "country_code", "bogon")
    elif provider == "AbuseIPDB":
        payload = payload.get("data", {})
        keys = ("abuseConfidenceScore", "totalReports", "lastReportedAt", "isp", "usageType")
    elif provider == "Pulsedive":
        keys = ("risk", "stamp_seen", "stamp_updated")
    else:
        keys = ("pulse_info", "validation")
    values = {k: payload[k] for k in keys if k in payload and payload[k] is not None}
    if provider == "OTX":
        values = {"pulse_count": (payload.get("pulse_info") or {}).get("count", 0)}
    if provider == "WhoisJSON" and isinstance(values.get("registrar"), dict):
        values["registrar"] = {k: v for k, v in values["registrar"].items()
                               if k in {"name", "id", "ianaId"}}
    if provider == "WhoisFreaks":
        values["registrar"] = (payload.get("domain_registrar") or {}).get("registrar_name")
    return values, [k for k in keys if k not in values]
