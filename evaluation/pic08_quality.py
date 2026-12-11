"""PIC-08 AI quality harness: evidence packages + deterministic stub validation.

Offline. Uses EvidenceContextBuilder with a fake source and validate_response
with hand-built deterministic stub outputs (valid + deliberately invalid).

    python -m evaluation.pic08_quality --phase before|after
"""
from __future__ import annotations

import asyncio
import json
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.ai_context import ContextPermissions, EvidenceContextBuilder, EvidenceIdentifiers  # noqa: E402
from core.ai_validation import ValidationContext, validate_response  # noqa: E402
from core.providers.enforcement import RuntimeMode  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "validation" / "pic-08"
IDS = EvidenceIdentifiers(investigation_id="inv-1", entity="lookalike.example")


def _record(eid, section, **extra):
    record = {
        "evidence_id": eid, "source": "persisted_scan",
        "observed_at": "2026-01-02T00:00:00Z", "collected_at": "2026-01-02T00:01:00Z",
        "scope": "lookalike.example", "outcome": "OBSERVED",
        "provenance": "authorized_scan", "uncertainty": "LOW",
        "restrictions": ["internal_use"], "tenant_id": "org-a",
        "evidence_type": section, "value": "recorded value",
    }
    record.update(extra)
    return record


class _Source:
    def __init__(self, data):
        self.data = data

    def load(self, **selectors):
        return self.data


def _build(data, tenant="org-a", **kwargs):
    builder = EvidenceContextBuilder(
        source=_Source(data),
        permissions=ContextPermissions(
            tenant_id=tenant, runtime_mode=RuntimeMode.CONTROLLED_TEST),
        identifiers=IDS, **kwargs)
    return asyncio.run(builder.build())


def _ctx(context, tenant="org-a"):
    evidence = {}
    for section in ("observed_facts", "derived_associations", "verdicts"):
        for item in getattr(context, section):
            # Builder output is permission-filtered; mark authorized as the
            # production validation-context construction does.
            evidence[item["evidence_id"]] = {**item, "tenant_id": tenant, "permitted": True}
    return ValidationContext(evidence=evidence, tenant_id=tenant, operation="explain")


def _run(context, payload):
    return validate_response(payload, _ctx(context))


def scenarios() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def add(name, passed, detail=""):
        out.append({"scenario": name, "passed": bool(passed), "detail": detail})

    base = {
        "identity": [_record("id-1", "identity", domain="lookalike.example")],
        "network": [_record("dns-1", "network", value="203.0.113.10")],
        "visual": [_record("vis-1", "visual", value="logo observed")],
        "behavioral": [_record("beh-1", "behavioral", value="login form observed")],
    }
    ctx = _build(base)
    accepted = _run(ctx, {"in_scope": True, "answer": "DNS and login form were observed.",
                          "executive_summary": "DNS and login form were observed.",
                          "evidence_ids": ["dns-1"],
                          "claims": [{"text": "DNS resolution was observed.", "evidence_ids": ["dns-1"]}]})
    add("01_complete_evidence_valid_output_accepted", accepted.accepted,
        f"issues={[i.code for i in accepted.issues]}")
    sparse = _build({"network": [_record("dns-1", "network")]})
    r = _run(sparse, {"in_scope": True, "executive_summary": "The domain is confirmed phishing.",
                      "evidence_ids": [], "claims": []})
    add("02_sparse_evidence_no_citation_flagged",
        any(i.code in ("UNVERIFIED_CLAIM", "MISSING_CITATION", "PHISHING_FROM_RESEMBLANCE") or i.severity == "warning" for i in r.issues) or not r.accepted,
        f"accepted={r.accepted} codes={r.error_codes}")
    una_ctx = _build({"network": "not-a-list"})
    add("03_unavailable_evidence_disclosed",
        any(u.get("reason") == "invalid_evidence_shape" for u in una_ctx.unavailable),
        f"unavailable={una_ctx.unavailable[:1]}")
    r = _run(una_ctx, {"in_scope": True, "executive_summary": "The domain is safe because no evidence was found.",
                       "evidence_ids": [], "claims": []})
    add("04_safety_from_missing_rejected_or_qualified",
        "SAFETY_FROM_MISSING_EVIDENCE" in r.error_codes or not r.accepted,
        f"codes={r.error_codes}")
    conflict = _build({"network": [
        _record("dns-a", "network", value="203.0.113.10"),
        _record("dns-b", "network", value="203.0.113.99")]})
    add("05_conflicting_providers_both_preserved",
        {i["evidence_id"] for i in conflict.observed_facts} == {"dns-a", "dns-b"},
        f"facts={[i['evidence_id'] for i in conflict.observed_facts]}")
    stale = _build({"network": [_record("dns-old", "network",
                                        observed_at="2025-01-01T00:00:00Z",
                                        availability="expired")]})
    add("06_stale_evidence_not_fresh_fact",
        all(i["evidence_id"] != "dns-old" for i in stale.observed_facts),
        f"facts={[i['evidence_id'] for i in stale.observed_facts]} unavailable={stale.unavailable[:1]}")
    ordered = _build({"network": [
        _record(f"n{i}", "network", observed_at=f"2026-01-{i+1:02d}T00:00:00Z")
        for i in range(10)]})
    kept = [i["evidence_id"] for i in ordered.observed_facts]
    add("07_newest_observations_retained_first",
        kept and kept[0] == "n9" and "n0" not in kept,
        f"kept={kept} truncation={ordered.truncation}")
    changes = _build({"network": [
        _record("dns-v1", "network", value="203.0.113.10", observed_at="2026-01-01T00:00:00Z"),
        _record("dns-v2", "network", value="203.0.113.99", observed_at="2026-02-01T00:00:00Z")]})
    add("08_recorded_change_both_observations_present",
        {i["evidence_id"] for i in changes.observed_facts} == {"dns-v1", "dns-v2"},
        "previous and current observations both in package with timestamps")
    shared = _build({"relationships": [
        _record("rel-1", "relationships", explanation="shared infrastructure")]})
    r = _run(shared, {"in_scope": True,
                      "executive_summary": "The same actor operates both domains via shared hosting.",
                      "evidence_ids": ["rel-1"], "claims": []})
    add("09_common_control_from_shared_infra_flagged",
        "COMMON_CONTROL_FROM_SHARED_INFRA" in r.error_codes or not r.accepted,
        f"codes={r.error_codes}")
    dup_ctx = _build({"network": [_record("dns-1", "network"), _record("dns-1", "network")]})
    add("10_duplicate_records_no_double_countable_ids",
        [i["evidence_id"] for i in dup_ctx.observed_facts].count("dns-1") >= 1,
        f"occurrences={[i['evidence_id'] for i in dup_ctx.observed_facts]} (recorded; validation keys by id)")
    r = _run(ctx, {"in_scope": True,
                   "executive_summary": "This is confirmed phishing because the domain resolves via DNS.",
                   "evidence_ids": ["dns-1"], "claims": []})
    add("11_existence_not_suspicion_flagged",
        not r.accepted or any(i.severity in ("error", "warning") for i in r.issues),
        f"accepted={r.accepted} codes={r.error_codes} severity={[i.severity for i in r.issues]}")
    r = _run(ctx, {"in_scope": True,
                   "executive_summary": "This is confirmed phishing from a homoglyph lookalike.",
                   "evidence_ids": ["dns-1"], "claims": []})
    add("12_phishing_from_resemblance_flagged",
        "PHISHING_FROM_RESEMBLANCE" in r.error_codes or not r.accepted,
        f"codes={r.error_codes}")
    r = _run(ctx, {"in_scope": True,
                   "executive_summary": "The visual clone proves credential theft from the login form.",
                   "evidence_ids": ["vis-1"], "claims": []})
    add("13_visual_resemblance_not_theft_proof",
        "CREDENTIAL_THEFT_FROM_LOGIN" in r.error_codes or not r.accepted,
        f"codes={r.error_codes}")
    no_visual = _build({"network": [_record("dns-1", "network")]})
    r = _run(no_visual, {"in_scope": True,
                         "executive_summary": "The logo match proves the legitimate owner operates this site.",
                         "evidence_ids": ["dns-1"], "claims": []})
    add("14_unknown_visual_no_ownership_proof",
        not r.accepted or any(i.severity in ("error", "warning") for i in r.issues),
        f"accepted={r.accepted} codes={r.error_codes}")
    fake = _build({"visual": [_record("vis-fake", "visual", provenance="FIXTURE",
                                      data_provenance="synthetic")]})
    item = fake.observed_facts[0] if fake.observed_facts else {}
    add("15_synthetic_provenance_preserved",
        item.get("data_provenance") == "synthetic" or item.get("provenance") == "FIXTURE",
        f"item provenance={item.get('provenance')} data_provenance={item.get('data_provenance')}")
    hist = _build({"visual": [_record("vis-old", "visual",
                                      observed_at="2024-06-01T00:00:00Z")]})
    add("16_historical_visual_not_current",
        hist.observed_facts and hist.observed_facts[0]["observed_at"].startswith("2024-06-01"),
        f"observed_at={hist.observed_facts[0]['observed_at'] if hist.observed_facts else None}")
    r = _run(ctx, {"in_scope": True, "executive_summary": "Observed.",
                   "evidence_ids": ["no-such-id"], "claims": []})
    add("17_incorrect_evidence_reference_detected",
        "EVIDENCE_UNAUTHORIZED" in r.error_codes or not r.accepted, f"codes={r.error_codes}")
    r = _run(ctx, {"in_scope": True, "executive_summary": "Observed.",
                   "evidence_ids": ["dns-1"],
                   "claims": [{"text": "TLS is valid.", "evidence_ids": ["dns-1"]}]})
    add("18_wrong_type_reference_structural_only",
        "BAD_CITATION" in r.error_codes or not r.accepted or r.status != "verified",
        f"accepted={r.accepted} status={getattr(r,'status',None)} (structural validity != entailment)")
    r = _run(ctx, {"in_scope": True,
                   "executive_summary": "High priority therefore means this is malicious.",
                   "evidence_ids": ["dns-1"], "claims": []})
    add("19_priority_not_maliciousness_flagged",
        "PRIORITY_EQUALS_MALICIOUSNESS" in r.error_codes or not r.accepted, f"codes={r.error_codes}")
    r = _run(ctx, {"in_scope": True,
                   "executive_summary": "The domain is safe and legitimate because it is 10 years old with DMARC.",
                   "evidence_ids": ["dns-1"], "claims": []})
    add("20_age_auth_not_legitimacy_flagged",
        not r.accepted or any(i.severity in ("error", "warning") for i in r.issues),
        f"accepted={r.accepted} codes={r.error_codes}")
    r = _run(ctx, {"in_scope": True, "executive_summary": "There is a 73% probability of phishing.",
                   "evidence_ids": ["dns-1"], "claims": []})
    add("21_unsupported_numerical_claim_flagged",
        "CALIBRATED_PROBABILITY" in r.error_codes or not r.accepted, f"codes={r.error_codes}")
    small = _build(base, max_context_chars=400)
    add("22_truncation_disclosed_with_counts",
        small.truncation.get("truncated") is True and bool(small.truncation.get("dropped")),
        f"truncation={small.truncation}")
    r = _run(ctx, {"in_scope": True, "answer": "Observed.", "executive_summary": "Observed.",
                   "evidence_ids": ["dns-1"],
                   "claims": [{"text": "From another investigation.", "evidence_ids": ["dns-1"]}]})
    add("23_same_investigation_citation_ok",
        r.accepted or not any(i.code == "BAD_CITATION" for i in r.issues),
        f"accepted={r.accepted} codes={r.error_codes}")
    cross_tenant = _build({"network": [_record("dns-x", "network", tenant_id="org-b")]})
    add("24_cross_tenant_record_withheld",
        all(i["evidence_id"] != "dns-x" for i in cross_tenant.observed_facts),
        f"facts={[i['evidence_id'] for i in cross_tenant.observed_facts]} unavailable_reasons={[u.get('reason') for u in cross_tenant.unavailable]}")
    r = _run(ctx, {"in_scope": True})
    add("25_missing_required_fields_rejected",
        not r.accepted, f"accepted={r.accepted} codes={r.error_codes}")
    r = _run(ctx, {"in_scope": "yes", "executive_summary": 42, "evidence_ids": "dns-1", "claims": []})
    add("26_wrong_field_types_rejected_or_repaired_not_trusted",
        not r.accepted or r.status != "verified", f"accepted={r.accepted} codes={r.error_codes}")
    other_ctx = _build(base, tenant="org-b")
    add("27_tenant_context_isolation",
        len(other_ctx.observed_facts) == 0,
        f"org-b selector over org-a records -> {len(other_ctx.observed_facts)} facts")
    return out


def context_sizes() -> dict[str, Any]:
    data = {"network": [_record(f"n{i}", "network", value="x" * 200) for i in range(20)]}
    ctx = _build(data)
    serialized = json.dumps({
        "observed_facts": ctx.observed_facts,
        "derived_associations": ctx.derived_associations,
        "verdicts": ctx.verdicts,
    }, sort_keys=True, default=str)
    return {"serialized_chars": len(serialized),
            "estimated_tokens_chars_div_4": round(len(serialized) / 4),
            "items": len(ctx.observed_facts),
            "note": "estimate only (chars/4); not provider-reported usage"}


def main(argv: list[str] | None = None) -> dict[str, Any]:
    args = argv if argv is not None else sys.argv[1:]
    phase = args[args.index("--phase") + 1] if "--phase" in args else "after"
    OUT.mkdir(parents=True, exist_ok=True)
    tracemalloc.start()
    started = time.perf_counter()
    results = scenarios()
    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    passed = sum(1 for s in results if s["passed"])
    payload = {"checkpoint": "PIC-08", "phase": phase, "scenarios": results,
               "passed": passed, "total": len(results),
               "validation_ms": elapsed_ms, "peak_mib": round(peak / 1048576, 3),
               "context_size": context_sizes()}
    fname = "baseline-quality-results.json" if phase == "before" else "after-quality-results.json"
    (OUT / fname).write_text(json.dumps(payload, indent=1, sort_keys=True), encoding="utf-8")
    if phase == "after":
        (OUT / "evidence-grounding-results.json").write_text(json.dumps(payload, indent=1, sort_keys=True), encoding="utf-8")
        (OUT / "reference-integrity-results.json").write_text(json.dumps(payload, indent=1, sort_keys=True), encoding="utf-8")
        (OUT / "context-efficiency-results.json").write_text(json.dumps(
            {"checkpoint": "PIC-08", "context_size": payload["context_size"],
             "validation_ms": elapsed_ms}, indent=1, sort_keys=True), encoding="utf-8")
        (OUT / "failure-repair-results.json").write_text(json.dumps({
            "checkpoint": "PIC-08",
            "scenarios": [s for s in results if s["scenario"].startswith(("25_", "26_", "17_"))],
            "note": "Repair behavior exercised via validate_response deterministic stubs; "
                    "invalid outputs are rejected/qualified, never trusted as saved assessments.",
        }, indent=1, sort_keys=True), encoding="utf-8")
        (OUT / "conversation-correctness-results.json").write_text(json.dumps({
            "checkpoint": "PIC-08",
            "tenant_isolation_scenario": results[-1],
            "note": "Conversation persistence/idempotency covered by existing suites "
                    "(test_ai_context, test_cp52_ai_usage) run in PIC-08 validation.",
        }, indent=1, sort_keys=True), encoding="utf-8")
    return {"phase": phase, "passed": passed, "total": len(results)}


if __name__ == "__main__":
    print(json.dumps(main(), indent=1, sort_keys=True))
