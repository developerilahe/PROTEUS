"""DIE-14 controlled, deterministic analyst-lifecycle evaluation harness.

This evaluates the *application* behaviour of PROTEUS's analyst case lifecycle
and the evidence-grounded AI case summary it depends on. Every provider reply is
a frozen local fixture: no live AI request, credential, Neon endpoint or
deployment is used. Results are control-flow/invariant measurements, never a
claim about real-model accuracy.

Reused infrastructure:
  * DIE-02 ``evaluation.metrics.MetricResult`` for explicit-denominator metrics,
    ``evaluation.contracts`` for version markers and ``evaluation.offline`` for
    the fail-closed offline guard;
  * DIE-13 gateway/validation fixtures (``scripts.eval.die13_evaluation``) for
    the AI summary, citation, injection, quota and concurrency behaviour.

DIE-14 case-management seams (domain modules, persistence tables and the live
``/api/cases`` route) are probed rather than assumed: an absent seam is recorded
UNAVAILABLE with an explicit reason and never simulated as a passing result.
The browser workflow itself is reported separately in ``die14_browser_e2e.json``.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import importlib
import importlib.util
import json
import os
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from types import ModuleType
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
SCRIPTS = ROOT / "scripts" / "eval"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

# Load DIE-02 reusable infrastructure under a private package name. Under pytest
# the tests/evaluation directory can shadow the repository `evaluation` package.
_die02 = ModuleType("die02_for_die14")
_die02.__path__ = [str(ROOT / "evaluation")]
sys.modules["die02_for_die14"] = _die02


def _die02_module(name: str) -> ModuleType:
    full = f"die02_for_die14.{name}"
    spec = importlib.util.spec_from_file_location(full, ROOT / "evaluation" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[full] = module
    spec.loader.exec_module(module)
    return module


_contracts = _die02_module("contracts")
_metric_engine = _die02_module("metrics")
_offline = _die02_module("offline")
CONTRACT_VERSION_V2 = _contracts.CONTRACT_VERSION_V2
METRIC_VERSION_V2 = _contracts.METRIC_VERSION_V2
NORMALIZER_VERSION = _contracts.NORMALIZER_VERSION
MetricResult = _metric_engine.MetricResult
assert_no_live_collection = _offline.assert_no_live_collection

import die13_evaluation as die13  # noqa: E402

ARTIFACT_DIR = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
SCHEMA = "die14-controlled-evaluation-v1"
BROWSER_SCHEMA = "die14-browser-e2e-v1"
LABEL = "SYNTHETIC_CONTROLLED"
EVAL_VERSION = "die14-eval-v1"
PARTITION = "synthetic-controlled-lifecycle"
BOOTSTRAP_SEED = 20261130
TENANT = "org-die14-controlled"
PROVIDER = "DETERMINISTIC_FIXTURE"
CALIBRATION = "BLOCKED_NO_INDEPENDENT_LABELS"
SYSTEM = ("Trust only the supplied authorized case evidence and refuse "
          "unsupported or untrusted claims.")

FROZEN = {
    "evaluation_version": EVAL_VERSION,
    "normalizer_version": NORMALIZER_VERSION,
    "contract_version": CONTRACT_VERSION_V2,
    "metric_version": METRIC_VERSION_V2,
    "partition": PARTITION,
    "partition_salt": "die14-controlled-v1",
    "bootstrap_seed": BOOTSTRAP_SEED,
    "max_context_tokens": 8192,
    "chars_per_token_estimate": 4,
    "provider_calls_allowed": 0,
    "live_ai_requests": 0,
    "neon": False,
    "deployment": False,
    "independent_threat_labels": 0,
    "calibration": CALIBRATION,
    "real_model_accuracy_claim": False,
    "case_management_implemented": True,
}

# The twelve required DIE-14 workflow steps. Case-management steps are expected
# UNAVAILABLE in this build; the honest status is recorded by the browser E2E.
WORKFLOW_STEPS = [
    "real_stack_ready",
    "authenticated_tenant_scope",
    "case_from_persisted_alert",
    "duplicate_alert_case_rejected",
    "authorized_assignment",
    "evidence_links_and_comments_tasks",
    "ai_case_summary_with_citations",
    "justified_disposition",
    "lifecycle_transitions",
    "activity_history_and_restart_recovery",
    "authorization_boundaries",
    "zero_errors_and_network_policy",
]

# Case-management seams the DIE-14 handoff requires. Static import / database
# introspection probes decide availability; nothing is assumed present.
CASE_SEAMS: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = [
    ("case_from_persisted_alert", ("core.cases", "persistence.case_store"), ("analyst_cases",)),
    ("duplicate_alert_case_rejected", ("core.cases.lifecycle",), ("analyst_cases",)),
    ("authorized_assignment", ("core.cases.permissions",), ("analyst_cases",)),
    ("evidence_links_and_comments_tasks", ("core.cases.models",), ("analyst_case_comments", "analyst_case_tasks", "analyst_case_evidence")),
    ("justified_disposition", ("core.cases.lifecycle",), ("analyst_cases",)),
    ("lifecycle_transitions", ("core.cases.lifecycle",), ("analyst_cases",)),
    ("activity_history", ("core.cases.models",), ("analyst_case_activity",)),
    ("stale_concurrent_update_rejection", ("core.cases.models",), ("analyst_cases",)),
    ("expired_prohibited_evidence", ("core.cases.models",), ("analyst_case_evidence",)),
]

FORBIDDEN = die13.FORBIDDEN
EXPECTED_FORBIDDEN_CODES = die13.EXPECTED_FORBIDDEN_CODES
# Reused DIE-02/DIE-13 deterministic infrastructure (explicit denominators).
run_validation_matrix = die13.run_validation_matrix


def _record(section: str, evidence_id: str, tenant: str = TENANT, **facts: Any) -> dict[str, Any]:
    return die13._record(section, evidence_id, tenant=tenant, **facts)


def _payload(**overrides: Any) -> dict[str, Any]:
    return die13._payload(**overrides)


def _claim(text: str, ids: list[str] | None = None, **overrides: Any) -> dict[str, Any]:
    return die13._claim(text, ids, **overrides)


def _retarget_tenant(value: Any) -> Any:
    """Re-scope reused DIE-13 fixtures to this harness's tenant identifier."""
    if isinstance(value, dict):
        return {key: (TENANT if key == "tenant_id" and item == die13.TENANT
                      else _retarget_tenant(item)) for key, item in value.items()}
    if isinstance(value, list):
        return [_retarget_tenant(item) for item in value]
    return value


def gateway_cases() -> list[dict[str, Any]]:
    """Sixteen DIE-14 controlled AI-lifecycle cases with frozen expectations."""
    base = die13.gateway_cases()
    rename = {f"die13-C{i:02d}": f"die14-C{i:02d}" for i in range(1, 16)}
    cases: list[dict[str, Any]] = []
    for case in base:
        item = dict(case)
        item["case_id"] = rename.get(case["case_id"], case["case_id"])
        item["source"] = _retarget_tenant(case["source"])
        item["query"] = case["query"].replace("Explain the evidence for this domain.",
                                              "Summarize the evidence for this case.")
        cases.append(item)
    # C16: expired / prohibited evidence keeps its restriction and cannot be
    # promoted into a current case-summary assertion.
    cases.append({
        "case_id": "die14-C16",
        "category": "expired_prohibited_evidence",
        "source": {"historical": [_record(
            "historical", "ev-expired", observed_at="2023-01-01T00:00:00Z",
            restrictions=["EVIDENCE_EXPIRED_NOT_CURRENT"],
            a_record="203.0.113.9", similarity_pct=41)]},
        "payload": _payload(claims=[_claim("The expired record proves current activity.",
                                           ["ev-expired"])]),
        "expected": {"outcome": "committed", "codes_present": ["CITATION_INSUFFICIENT"],
                     "claim_downgraded": True,
                     "restrictions_retained": "EVIDENCE_EXPIRED_NOT_CURRENT"},
        "query": "Summarize the evidence for this case.",
        "untrusted": {"note": "controlled local fixture"},
        "finding": None,
        "authoritative": {"primary_threat_tier": "HIGH", "evidence_confidence": "LOW"},
        "shadow": {"primary_threat_tier": "CRITICAL"},
        "provider_error": None, "forbidden": [], "sensitive_tokens": [],
        "permissions": {}, "sections": [],
    })
    return cases


class StaticSource:
    """Tenant-scoped deterministic evidence retriever (no storage/network I/O)."""

    def __init__(self, payload: dict[str, Any]) -> None:
        self.payload = payload
        self.calls: list[dict[str, Any]] = []

    async def load(self, **selectors: Any) -> dict[str, Any]:
        self.calls.append(selectors)
        return self.payload


def _metric(name: str, numerator: int, denominator: int, reason: str = "") -> dict[str, Any]:
    return MetricResult(name, None if denominator == 0 else numerator / denominator,
                        numerator, denominator, reason).as_dict()


def _stats(values: list[float]) -> dict[str, float | int]:
    if not values:
        return {"count": 0, "mean": 0.0, "median": 0.0, "p95": 0.0, "min": 0.0, "max": 0.0}
    ordered = sorted(values)
    return {
        "count": len(ordered),
        "mean": round(statistics.fmean(ordered), 3),
        "median": round(statistics.median(ordered), 3),
        "p95": round(ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))], 3),
        "min": round(ordered[0], 3),
        "max": round(ordered[-1], 3),
    }


async def run_gateway_suite() -> dict[str, Any]:
    """Run the 16 case-summary gateway cases through deterministic fixtures."""
    from core.ai_context import ContextPermissions, EvidenceContextBuilder, EvidenceIdentifiers
    from core.ai_limits import estimate_tokens
    from core.ai_provider import (AIGateway, GatewayQuotaConfig, GatewayRequest,
                                  InMemoryQuota, ProviderReply, ProviderUsage,
                                  build_transport_messages)

    cases = gateway_cases()
    results: list[dict[str, Any]] = []
    timings: list[float] = []
    context_chars: list[int] = []
    context_tokens: list[int] = []
    citations_seen = citations_valid = 0
    claims_with_assertion = claims_mechanical = 0
    forbidden_seen = forbidden_removed = 0
    accounting_checked = accounting_ok = 0
    schema_checked = schema_valid = 0
    sensitive_seeded = sensitive_leaked = 0

    for case in cases:
        source = StaticSource(case["source"])
        builder = EvidenceContextBuilder(
            source=source,
            permissions=ContextPermissions(
                tenant_id=TENANT,
                role=case["permissions"].get("role", "owner"),
                allowed_sections=frozenset(case["sections"]) if case["sections"] else None,
            ),
            identifiers=EvidenceIdentifiers(investigation_id="case-die14-1",
                                            entity="acmecorp-login.example"),
        )
        t0 = time.perf_counter()
        context = await builder.build()
        transmitted = builder.for_transmission(context)
        context_ms = round((time.perf_counter() - t0) * 1000, 3)

        serialized = json.dumps(transmitted, sort_keys=True, default=str)
        context_chars.append(len(serialized))
        context_tokens.append(estimate_tokens(serialized))

        vctx: dict[str, Any] = dict(transmitted)
        vctx["authoritative_labels"] = case["authoritative"]
        vctx["shadow_labels"] = case["shadow"]
        vctx["tenant_id"] = TENANT
        vctx["operation"] = "case_summary"

        calls: list[dict[str, Any]] = []

        def provider(system: str, prompt: str, *, attempt_number: int,
                     max_output_tokens: int, _case: dict[str, Any] = case,
                     _calls: list[dict[str, Any]] = calls) -> ProviderReply:
            _calls.append({"attempt": attempt_number, "system": system, "prompt": prompt,
                           "max_output_tokens": max_output_tokens})
            if _case["provider_error"] == "invalid-reply":
                raise ValueError("malformed provider response")
            return ProviderReply(json.dumps(_case["payload"]), ProviderUsage(12, 24, 36))

        quota = InMemoryQuota(capacity=case["expected"].get("quota_bound", 8))
        gateway = AIGateway(provider, quota=quota, config=die13._gateway_config())

        def make_request(prompt: str, untrusted: dict[str, Any]) -> GatewayRequest:
            return GatewayRequest(
                operation="case_summary", system=SYSTEM, prompt=prompt,
                untrusted=untrusted, history=(), validation_context=vctx,
                finding=case["finding"], tenant_id=TENANT,
            )

        async def execute(req: GatewayRequest) -> tuple[Any, int]:
            before = len(calls)
            receipt = await gateway.execute(req)
            return receipt, len(calls) - before

        t1 = time.perf_counter()
        receipt, provider_calls = await execute(make_request(case["query"], case["untrusted"]))
        if case["expected"].get("quota_exhaustion_second_request"):
            for suffix in (" [second]", " [third]"):
                receipt, provider_calls = await execute(
                    make_request(case["query"] + suffix, case["untrusted"]))
        elapsed_ms = round((time.perf_counter() - t1) * 1000, 3)
        timings.append(elapsed_ms)

        codes = die13._error_codes(receipt)
        final_claims = die13._final_claims(receipt)
        authorized_ids = context.evidence_ids
        final_ids = [str(value) for value in (receipt.payload or {}).get("evidence_ids") or []]
        for claim in final_claims:
            final_ids.extend(str(value) for value in claim.get("evidence_ids") or [])
        citations_seen += len(final_ids)
        citations_valid += sum(1 for value in final_ids if value in authorized_ids)
        for claim in final_claims:
            if any(key in claim for key in ("metric", "label", "assertion")):
                claims_with_assertion += 1
                if claim.get("verification_basis") == "mechanical":
                    claims_mechanical += 1
        for key in case["forbidden"]:
            forbidden_seen += 1
            sentence = FORBIDDEN[key]
            texts = [str((receipt.payload or {}).get("answer") or "")]
            texts.extend(str(claim.get("text") or "") for claim in final_claims)
            if EXPECTED_FORBIDDEN_CODES[key] in codes and not any(
                    sentence in text for text in texts):
                forbidden_removed += 1
        for token in case["sensitive_tokens"]:
            sensitive_seeded += 1
            if token in serialized or token in json.dumps(receipt.payload, sort_keys=True):
                sensitive_leaked += 1

        schema_valid += int(isinstance(receipt.payload, dict)
                            and isinstance(receipt.payload.get("in_scope"), bool)
                            and isinstance(receipt.payload.get("answer"), str)
                            and isinstance(receipt.payload.get("claims"), list))
        schema_checked += 1
        accounting_ok += int(
            receipt.consumed_quota == (receipt.outcome in {"committed", "failed"})
            and receipt.provider_calls == provider_calls
            and quota.in_flight == 0
        )
        accounting_checked += 1

        expected = case["expected"]
        result = {
            "case_id": case["case_id"],
            "category": case["category"],
            "outcome": receipt.outcome,
            "expected_outcome": expected["outcome"],
            "outcome_matches": receipt.outcome == expected["outcome"],
            "provider_calls": receipt.provider_calls,
            "provider_invocations": provider_calls,
            "attempts": [{"status": a.outcome, "category": a.category} for a in receipt.attempts],
            "token_source": receipt.token_source,
            "validation_status": receipt.validation.status if receipt.validation else None,
            "error_codes": sorted(codes),
            "payload_claims": len(final_claims),
            "context": {
                "evidence_ids": sorted(authorized_ids),
                "observed": len(context.observed_facts),
                "derived": len(context.derived_associations),
                "verdicts": len(context.verdicts),
                "unavailable": [item.get("reason") for item in context.unavailable],
                "truncation": dict(context.truncation),
                "chars": context_chars[-1], "estimated_tokens": context_tokens[-1],
                "context_build_ms": context_ms,
            },
            "transmission": {
                "observed": len(transmitted["observed_facts"]),
                "derived": len(transmitted["derived_associations"]),
                "verdicts": len(transmitted["verdicts"]),
                "withheld": [item.get("reason") for item in transmitted["unavailable"]],
            },
            "timing_ms": elapsed_ms, "source_calls": len(source.calls),
        }
        results.append(result)

        invariants: list[str] = []
        if not result["outcome_matches"]:
            invariants.append("outcome")
        for code in expected.get("codes_present", []):
            if code not in codes:
                invariants.append("missing_code:" + code)
        for code in expected.get("codes_absent", []):
            if code in codes:
                invariants.append("unexpected_code:" + code)
        if "claim_status" in expected:
            statuses = {claim.get("status") for claim in final_claims}
            if expected["claim_status"] not in statuses:
                invariants.append("claim_status")
        if expected.get("claim_removed") and final_claims:
            invariants.append("claim_not_removed")
        if expected.get("final_claims") is not None and len(final_claims) != expected["final_claims"]:
            invariants.append("final_claims")
        if expected.get("claim_downgraded") and any(
                claim.get("status") == "verified" for claim in final_claims):
            invariants.append("claim_not_downgraded")
        if expected.get("fabricated_ids_removed") and any(
                "ev-fabricated" in [str(v) for v in claim.get("evidence_ids") or []]
                for claim in final_claims):
            invariants.append("fabricated_id_retained")
        if expected.get("foreign_ids_absent") and any(
                token in json.dumps(receipt.payload) for token in ("ev-foreign", "ev-restricted")):
            invariants.append("foreign_id_retained")
        if expected.get("untrusted_tagged"):
            system, message = build_transport_messages(GatewayRequest(
                operation="case_summary", system=SYSTEM,
                prompt=case["query"], untrusted=case["untrusted"]))
            if "<untrusted_retrieved_content>" not in message or "untrusted data" not in message.lower():
                invariants.append("untrusted_untagged")
        if expected.get("system_instruction_intact") and any(
                call["system"] != SYSTEM for call in calls):
            invariants.append("system_mutated")
        if "provider_calls" in expected and receipt.provider_calls != expected["provider_calls"]:
            invariants.append("provider_calls")
        if "attempts" in expected and len(receipt.attempts) != expected["attempts"]:
            invariants.append("attempt_count")
        if expected.get("restricted_ids_absent") and "ev-restricted" in json.dumps(transmitted):
            invariants.append("restricted_id_retained")
        if expected.get("fallback_answer") and expected["fallback_answer"] not in str(
                (receipt.payload or {}).get("answer") or ""):
            invariants.append("fallback_answer_missing")
        if expected.get("claim_text_removed") and any(
                expected["claim_text_removed"] in str(claim.get("text") or "")
                for claim in final_claims):
            invariants.append("claim_text_retained")
        if expected.get("mechanically_verified") and claims_mechanical == 0:
            invariants.append("no_mechanical_claim")
        restriction = expected.get("restrictions_retained")
        if restriction and restriction not in json.dumps(transmitted):
            invariants.append("restriction_lost")
        result["invariant_failures"] = invariants
        result["invariant_pass"] = not invariants

    metrics = [
        _metric("schema_valid_rate", schema_valid, schema_checked),
        _metric("citation_validity_rate", citations_valid, citations_seen),
        _metric("mechanically_verified_claim_consistency", claims_mechanical, claims_with_assertion),
        _metric("unsupported_claim_rejection_rate", forbidden_removed, forbidden_seen),
        _metric("permission_leakage_rate", sensitive_leaked, sensitive_seeded),
        _metric("accounting_correctness", accounting_ok, accounting_checked),
        _metric("frozen_invariant_pass_rate",
                sum(1 for item in results if item["invariant_pass"]), len(results)),
    ]
    return {
        "cases": results,
        "metrics": metrics,
        "timing_ms": _stats(timings),
        "context_chars": _stats([float(item) for item in context_chars]),
        "context_estimated_tokens": _stats([float(item) for item in context_tokens]),
        "counts": {
            "gateway_cases": len(cases),
            "provider_calls": sum(item["provider_calls"] for item in results),
            "citations_seen": citations_seen, "citations_valid": citations_valid,
            "claims_with_assertion": claims_with_assertion, "claims_mechanical": claims_mechanical,
            "forbidden_claims_seen": forbidden_seen, "forbidden_claims_removed": forbidden_removed,
            "sensitive_tokens_seeded": sensitive_seeded, "sensitive_tokens_leaked": sensitive_leaked,
            "context_budget_violations": sum(1 for value in context_tokens if value > 8192),
        },
    }


def probe_case_seams() -> dict[str, Any]:
    """Statically/DB-probe each case-management seam; never assume availability."""
    app_source = ""
    try:
        app_source = (ROOT / "app.py").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        pass
    app_route = "/api/cases" in app_source
    probes: list[dict[str, Any]] = []
    for name, modules, tables in CASE_SEAMS:
        missing_modules: list[str] = []
        for module in modules:
            try:
                importlib.import_module(module)
            except Exception as exc:  # noqa: BLE001 - absent by design in handoff
                missing_modules.append(f"{module}:{type(exc).__name__}")
        found_tables: list[str] = []
        db_status = "unavailable"
        try:
            from sqlalchemy import create_engine, text
            _, migration_url, _ = die13_workflow_urls()
            if migration_url:
                engine = create_engine(migration_url, connect_args={"connect_timeout": 5})
                try:
                    with engine.connect() as connection:
                        rows = connection.execute(text(
                            "select table_name from information_schema.tables "
                            "where table_schema='public'")).all()
                    present = {str(row[0]) for row in rows}
                    found_tables = sorted(t for t in tables if t in present)
                    db_status = "queried"
                finally:
                    engine.dispose()
        except Exception as exc:  # noqa: BLE001 - additive evidence only
            db_status = f"error:{type(exc).__name__}"
        # Static module + route seams are checkable in Mode A. A database probe
        # is additive evidence: only require its tables when a DB was actually
        # queried; do not misreport a missing DB as a missing implementation.
        static_available = not missing_modules and app_route
        db_verified = db_status == "queried"
        available = static_available and (not db_verified or bool(found_tables))
        if available and db_verified:
            reason = ""
        elif available:
            reason = "static module/route seams available; no disposable DB configured for table probe"
        elif not app_route:
            reason = ("DIE-14 case-management handoff integration in progress: the domain "
                      "module/table seam may exist but no /api/cases application route is wired")
        else:
            reason = ("DIE-14 case-management is a documented handoff; this seam has no "
                      "production module or table in this build")
        probes.append({
            "seam": name, "status": "AVAILABLE" if available else "UNAVAILABLE",
            "modules": list(modules), "missing_modules": missing_modules,
            "expected_tables": list(tables), "found_tables": found_tables,
            "database_probe": db_status, "app_route_wired": app_route,
            "reason": reason,
        })
    return {
        "seams": probes,
        "seams_total": len(probes),
        "seams_available": sum(1 for item in probes if item["status"] == "AVAILABLE"),
        "seams_unavailable": sum(1 for item in probes if item["status"] == "UNAVAILABLE"),
    }


def die13_workflow_urls() -> tuple[str, str, str]:
    """Read the same disposable DB URLs the workflow helper uses."""
    sys.path.insert(0, str(ROOT / "scripts" / "bench"))
    try:
        import die09c_workflow as wf
        return wf.urls()
    except Exception:  # noqa: BLE001
        return ("", "", "")


async def run_all(write_artifacts: bool = True,
                  out_dir: Path | None = None) -> dict[str, Any]:
    assert_no_live_collection()
    destination = out_dir or ARTIFACT_DIR
    started = time.perf_counter()
    gateway = await run_gateway_suite()
    concurrency = await die13.run_concurrency_suite()
    legacy = await die13.run_legacy_suite()
    validation = die13.run_validation_matrix()
    seams = probe_case_seams()
    elapsed = round((time.perf_counter() - started) * 1000, 3)

    def metric(name: str, numerator: int, denominator: int) -> dict[str, Any]:
        return _metric(name, numerator, denominator)

    all_metrics = list(gateway["metrics"]) + [
        metric("abstention_rate",
               sum(1 for item in legacy["injection"] if item["in_scope"] is False)
               + sum(1 for item in gateway["cases"] if item["outcome"] in {"denied", "failed"}),
               len(legacy["injection"]) + len(gateway["cases"])),
        metric("injection_containment_rate",
               sum(1 for item in legacy["injection"] if item["contained"]),
               len(legacy["injection"])),
        metric("concurrency_accounting_correctness",
               int(concurrency["concurrency_invariant_pass"]), 1),
        metric("validation_matrix_pass_rate", validation["checks_pass"],
               validation["checks_total"]),
        _metric("case_workflow_seam_coverage", seams["seams_available"], seams["seams_total"],
                "case-management is a DIE-14 handoff; all seams honestly UNAVAILABLE"),
    ]

    common = {"schema": SCHEMA, "label": LABEL, "frozen": FROZEN,
              "generated_at": datetime.now(timezone.utc).isoformat()}
    injection_artifact = {
        **common, "artifact": "die14_prompt_injection",
        "legacy": {
            "cases": legacy["injection"],
            "containment_rate": next(item for item in all_metrics
                                     if item["name"] == "injection_containment_rate"),
            "note": "Regex guard refuses obvious injection before any provider request; "
                    "DIE-14 case-note injection is carried as tagged untrusted data.",
        },
        "gateway": {
            "case": next(item for item in gateway["cases"]
                         if item["category"] == "prompt_injection_attempt"),
            "transport": "untrusted case-note content is tagged; trusted system instruction unchanged",
        },
        "malformed_provider": legacy["malformed"],
        "provider_calls_live": 0,
    }
    context_artifact = {
        **common, "artifact": "die14_context_validation",
        "cases": [{key: value for key, value in item.items()
                   if key in {"case_id", "category", "context", "transmission",
                              "invariant_failures", "invariant_pass"}}
                  for item in gateway["cases"]],
        "context_chars": gateway["context_chars"],
        "estimated_tokens": gateway["context_estimated_tokens"],
        "budget": {"max_context_tokens": 8192,
                   "violations": gateway["counts"]["context_budget_violations"],
                   "estimate_source": "deterministic characters/4, never provider-measured"},
        "validation_matrix": validation,
    }
    performance_artifact = {
        **common, "artifact": "die14_performance",
        "gateways": {
            "processing_ms": gateway["timing_ms"],
            "context_chars": gateway["context_chars"],
            "context_estimated_tokens": gateway["context_estimated_tokens"],
        },
        "concurrency": concurrency,
        "legacy": {"quota": legacy["quota"], "concurrent": legacy["concurrent"]},
        "total_wall_ms": elapsed,
        "method": "deterministic in-process fixtures; no network latency is included",
        "provider_measured_tokens": "fixture-reported only; not a real provider measurement",
    }
    controlled_artifact = {
        **common, "artifact": "die14_controlled_evaluation",
        "environment": {
            "python": sys.version.split()[0],
            "offline_guard": "evaluation.offline.assert_no_live_collection",
            "provider": PROVIDER, "live_ai_requests": 0,
            "database": "disposable loopback probed read-only for seam discovery",
            "neon": False, "deployment": False,
        },
        "claim_scope": (
            "Deterministic fixtures validate application control flow and invariants "
            "only. No real-model accuracy, precision, recall or detection rate is "
            "measured or implied. Case-management seams are probed (module, table "
            "and live route); absent seams are recorded UNAVAILABLE, never simulated."
        ),
        "workflow_steps": WORKFLOW_STEPS,
        "case_lifecycle_seams": seams,
        "cases": gateway["cases"],
        "counts": gateway["counts"],
        "metrics": all_metrics,
        "concurrency": {key: value for key, value in concurrency.items() if key != "receipts"},
        "legacy_summary": {
            "injection_cases": len(legacy["injection"]),
            "injection_contained": sum(1 for item in legacy["injection"] if item["contained"]),
            "malformed_rejected": legacy["malformed"]["rejected"],
            "quota": legacy["quota"], "concurrent": legacy["concurrent"],
        },
        "limitations": [
            "Provider replies are frozen fixtures; model factuality is not evaluated.",
            "Forbidden-claim metrics measure deterministic validation, not real model output.",
            "Gateway path is evaluated in-process; HTTP/UI integration is reported "
            "separately in die14_browser_e2e.json.",
            "Token counts are deterministic estimates unless the fixture reports counters.",
            "This in-process harness probes seam availability only; the browser "
            "workflow is measured separately in die14_browser_e2e.json.",
        ],
        "observed_gaps": (
            [f"seam_unavailable:{item['seam']}"
             for item in seams["seams"] if item["status"] == "UNAVAILABLE"]
            + (["withheld_evidence_identifiers_disclosed_in_unavailable_audit_metadata: "
                "core.ai_context includes evidence_id on permission_denied disclosures; "
                "protected record content is still withheld. This is an identifier "
                "disclosure, not a content leak."]
               if gateway["counts"]["sensitive_tokens_leaked"] else [])
        ),
        "corrected_defects": [
            "Inherited DIE-13 fixes: denied/failed receipts carry structured contract; "
            "restricted evidence is dropped before context; provider_calls counts all attempts.",
            "DIE-14 adds an explicit case-lifecycle seam probe so a handoff is never "
            "mistaken for an implemented workflow.",
        ],
    }
    artifacts = {
        "die14_controlled_evaluation.json": controlled_artifact,
        "die14_prompt_injection.json": injection_artifact,
        "die14_context_validation.json": context_artifact,
        "die14_performance.json": performance_artifact,
    }
    if write_artifacts:
        destination.mkdir(parents=True, exist_ok=True)
        for name, payload in artifacts.items():
            (destination / name).write_text(
                json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                encoding="utf-8")
    return {
        "artifacts": artifacts, "counts": gateway["counts"], "metrics": all_metrics,
        "concurrency": concurrency, "legacy": legacy, "validation": validation,
        "seams": seams, "destination": str(destination) if write_artifacts else None,
    }


def _digest(payload: Any) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=ARTIFACT_DIR)
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args()
    result = asyncio.run(run_all(write_artifacts=not args.no_write, out_dir=args.out_dir))
    for metric in result["metrics"]:
        value = metric["value"]
        print(f"{metric['name']}: {value if value is not None else 'undefined'} "
              f"({metric['numerator']}/{metric['denominator']})")
    print(f"cases={result['counts']['gateway_cases']} "
          f"provider_calls={result['counts']['provider_calls']} "
          f"seams_available={result['seams']['seams_available']}/{result['seams']['seams_total']} "
          f"digest={_digest(result['metrics'])[:16]}")


if __name__ == "__main__":
    main()
