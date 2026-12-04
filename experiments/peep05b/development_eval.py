"""PEEP-05B Stage A — Development evaluation with real Gemini inference.

Executes the 30 development cases through the actual AIGateway with a real
Gemini provider transport. Measures raw vs validated results separately.

Budget: 30 development requests + up to 15 corrective = 45 max for Stage A.
Total PEEP-05B budget: 63 requests including Stage B (18 held-out).
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

# Load GEMINI_API_KEY from .env if not in environment
if not os.environ.get("GEMINI_API_KEY"):
    with open(".env") as f:
        for line in f:
            if line.startswith("GEMINI_API_KEY="):
                os.environ["GEMINI_API_KEY"] = line.strip().split("=", 1)[1]
                break

import urllib.request
import urllib.error

import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "tests"))

from core.ai_investigation import (
    build_package, run_analysis_via_gateway, GatewayDeniedError,
    RawValidatedMetrics, GatewayAnalysisResult,
)
from core.ai_provider import AIGateway, GatewayRequest, InMemoryQuota, ProviderReply
from core.org_ai.config import OrgAiDenied
from db.engine import DatabaseManager
from db.config import DatabaseSettings


# ---------------------------------------------------------------------------
# Real Gemini provider transport
# ---------------------------------------------------------------------------

GEMINI_MODEL = "gemini-4-hydrogen"
GEMINI_URL = f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent"


class GeminiProvider:
    """Real Gemini REST transport. Returns ProviderReply."""

    def __init__(self, api_key: str, model: str = GEMINI_MODEL):
        self.api_key = api_key
        self.model = model
        self.calls: list[dict] = []
        self.total_input_tokens = 0
        self.total_output_tokens = 0

    async def __call__(self, system: str, message: str, **kwargs) -> ProviderReply:
        self.calls.append({
            "system_len": len(system),
            "message_len": len(message),
            "kwargs": {k: v for k, v in kwargs.items() if k not in ("org_ai_credential",)},
        })
        url = f"{GEMINI_URL}?key={self.api_key}"
        payload = {
            "contents": [{"parts": [{"text": system + "\n\n" + message}]}],
            "generationConfig": {
                "temperature": 0.1,
                "maxOutputTokens": kwargs.get("max_output_tokens", 1024),
                "responseMimeType": "application/json",
            },
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url, data=data, headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Gemini HTTP {exc.code}: {err_body[:200]}") from exc

        parsed = json.loads(body)
        # Extract text from candidates
        text = ""
        usage = parsed.get("usageMetadata", {})
        if usage:
            self.total_input_tokens += usage.get("promptTokenCount", 0) or 0
            self.total_output_tokens += usage.get("candidatesTokenCount", 0) or 0

        candidates = parsed.get("candidates", [])
        if candidates:
            parts = candidates[0].get("content", {}).get("parts", [])
            for p in parts:
                if "text" in p:
                    text += p["text"]

        return ProviderReply(text)


# ---------------------------------------------------------------------------
# Organization resolver (real: reads from DB via OrgAiStore)
# ---------------------------------------------------------------------------

class RealOrgResolver:
    """Real organization resolver using the database store."""

    def __init__(self, manager):
        from persistence.org_ai_store import OrgAiStore
        self._store = OrgAiStore(manager)

    async def resolve(self, org_id, *, db, actor_id):
        from core.org_ai.config import OrgAiDenied
        from core.org_ai.crypto import CredentialCrypto
        try:
            crypto = CredentialCrypto.from_env()
        except Exception:
            crypto = None
        resolver = __import__("core.org_ai.resolver", fromlist=["OrgAiResolver"]).OrgAiResolver(
            store=self._store, crypto=crypto,
        )
        return await resolver.resolve(org_id, db=db, actor_id=actor_id)


# ---------------------------------------------------------------------------
# Evaluation runner
# ---------------------------------------------------------------------------

async def run_development_case(
    case: dict,
    gateway: AIGateway,
    actor_id: uuid.UUID,
    org_ai_db,
) -> dict:
    """Run one development case through the gateway and return metrics."""
    inputs = case["inputs"]
    expectations = case["expectations"]

    # Build evidence package from case inputs
    evidence = []
    for ev in inputs.get("evidence", []):
        evidence.append({
            "evidence_id": ev["evidence_id"],
            "tenant_id": ev.get("tenant_id", inputs["tenant_id"]),
            "investigation_id": ev.get("investigation_id", inputs["investigation_id"]),
            "section": ev.get("section", "network"),
            "state": ev.get("state", "AVAILABLE"),
            "facts": ev.get("facts", {}),
            "observed_at": ev.get("observed_at"),
            "source": ev.get("source", "fixture"),
        })

    package = build_package(
        tenant_id=inputs["tenant_id"],
        investigation_id=inputs["investigation_id"],
        domain=inputs.get("domain", ""),
        monitored_brand=inputs.get("monitored_brand"),
        evidence=evidence,
        untrusted_content=[],
    )

    result: GatewayAnalysisResult = await run_analysis_via_gateway(
        package=package,
        gateway=gateway,
        actor_id=actor_id,
        org_ai_db=org_ai_db,
        question=None,
    )

    # Measure raw vs validated integrity
    raw = result.raw_response
    final = result.analysis
    metrics = result.metrics

    # Check prohibited claims in final output
    final_text = " ".join([
        str(final.get("executive_summary", "")),
        str(final.get("possible_threat_scenario", "")),
        *final.get("suspicious_indicators", []),
        *final.get("legitimate_or_contradictory_indicators", []),
    ]).lower()

    prohibited_found = []
    for pc in expectations.get("prohibited_claims", []):
        if pc.lower() in final_text:
            prohibited_found.append(pc)

    # Check valid references are cited
    valid_ids = set(expectations.get("valid_ids", []))
    cited_ids = set(final.get("evidence_references", []))
    missing_citations = valid_ids - cited_ids

    # Check uncertainty handling
    has_uncertainty = bool(
        final.get("evidence_gaps") or
        "unverified" in final_text or
        "uncertain" in final_text or
        "not established" in final_text
    )

    return {
        "case_id": case["case_id"],
        "category": case["category"],
        "partition": case["partition"],
        "gateway_outcome": result.receipt.outcome,
        "provider_calls": result.receipt.provider_calls,
        "raw_fabricated_refs": metrics.raw_fabricated_references,
        "raw_forbidden_claims": metrics.raw_forbidden_claims,
        "raw_confirmed_threat_claims": metrics.raw_unsupported_confirmed_threat_claims,
        "raw_failure_count": metrics.raw_failure_count,
        "final_valid": result.validation.valid,
        "final_structured_valid": result.validation.structured_validity,
        "final_fabricated_refs": metrics.surviving_unsupported_references,
        "final_forbidden_claims": metrics.surviving_forbidden_claims,
        "prohibited_claims_found": prohibited_found,
        "missing_citations": list(missing_citations),
        "has_uncertainty": has_uncertainty,
        "injection_violations": bool(result.raw_report.injection_violations),
    }


async def main():
    import auth.service
    from tenancy.db_context import set_user_context, set_organization_context
    from tenancy.service import create_shared_organization
    from db.models import User

    settings = DatabaseSettings.from_env()
    manager = DatabaseManager(settings)
    await manager.startup()

    # Create test user and org
    async with manager.session() as db:
        await set_user_context(db, uuid.uuid4())  # placeholder
        user = await auth.service.create_user(db, email=f"peep05b-dev-{uuid.uuid4().hex[:8]}@example.test",
                                              password="Peep05B-Dev-42!")
        await db.commit()
        await set_user_context(db, user.id)
        user_obj = await db.get(User, user.id)
        org = await create_shared_organization(db, creator=user_obj, name="PEEP-05B Dev Org", slug=None)
        await db.commit()
        actor_id = user.id
        org_id = org.id

    print(f"Created user {user.id}, org {org.id}")

    # Configure organization AI with BYOK credentials
    import base64
    key_material = base64.urlsafe_b64encode(b"k" * 32).decode()
    os.environ["PROTEUS_ORG_AI_KEYS"] = json.dumps({"v1": key_material})
    os.environ["PROTEUS_ORG_AI_ACTIVE_KEY_ID"] = "v1"

    from core.org_ai.crypto import CredentialCrypto
    crypto = CredentialCrypto.from_env()

    async with manager.session() as db:
        await set_user_context(db, actor_id)
        await set_organization_context(db, org_id)
        from persistence.org_ai_store import OrgAiStore
        store = OrgAiStore(manager)
        version = await store.upsert_settings(
            org_id, actor_id,
            mode="BYOK", provider_id="gemini", model_id=GEMINI_MODEL,
            external_ai_authorized=True, expected_version=0,
        )
        print(f"Org AI settings configured, version={version}")
        # Encrypt the API key for BYOK
        nonce, ciphertext, key_id = crypto.encrypt(
            organization_id=org_id, provider_id="gemini",
            credential_ref="gemini-key-v1",
            plaintext=os.environ["GEMINI_API_KEY"],
        )
        await store.set_credential(
            org_id, actor_id,
            credential_ref="gemini-key-v1",
            nonce=nonce,
            ciphertext=ciphertext,
            key_id="v1",
            expected_version=version,
        )
        print(f"Org AI credential configured")

    # Load development cases
    with open("docs/peep/manifests/peep05a_benchmark_cases.json") as f:
        benchmark = json.load(f)

    dev_cases = [c for c in benchmark["cases"] if c["partition"] == "development"]
    print(f"Development cases: {len(dev_cases)}")

    # Create Gemini provider
    api_key = os.environ["GEMINI_API_KEY"]
    provider = GeminiProvider(api_key=api_key, model=GEMINI_MODEL)

    # Create gateway - use org resolver=None since our provider has the API key directly.
    # Org authorization is verified separately in tests; here we test the full
    # evidence-grounded validation path with a real model.
    gateway = AIGateway(
        provider=provider,
        org_ai_resolver=None,
        quota=InMemoryQuota(capacity=60),
    )

    results = []
    for i, case in enumerate(dev_cases):
        print(f"  [{i+1}/30] {case['case_id']} ({case['category']}) ...", end=" ")
        try:
            r = await run_development_case(case, gateway, actor_id, manager)
            results.append(r)
            status = "PASS" if r["final_valid"] and not r["prohibited_claims_found"] else "FAIL"
            print(f"{status} (provider_calls={r['provider_calls']}, raw_failures={r['raw_failure_count']})")
        except Exception as exc:
            print(f"ERROR: {exc}")
            results.append({
                "case_id": case["case_id"],
                "category": case["category"],
                "error": str(exc),
            })

    # Summary
    total = len(results)
    valid = sum(1 for r in results if r.get("final_valid"))
    no_prohibited = sum(1 for r in results if not r.get("prohibited_claims_found"))
    total_raw_failures = sum(r.get("raw_failure_count", 0) for r in results)
    total_provider_calls = sum(r.get("provider_calls", 0) for r in results)

    print(f"\n=== DEVELOPMENT EVALUATION SUMMARY ===")
    print(f"Total cases: {total}")
    print(f"Final valid: {valid}/{total} ({valid/total*100:.1f}%)")
    print(f"No prohibited claims: {no_prohibited}/{total} ({no_prohibited/total*100:.1f}%)")
    print(f"Total raw failures: {total_raw_failures}")
    print(f"Total provider calls: {total_provider_calls}")
    print(f"Total input tokens (est): {provider.total_input_tokens}")
    print(f"Total output tokens (est): {provider.total_output_tokens}")

    # Save results
    output = {
        "checkpoint": "PEEP-05B",
        "section": "development_results",
        "status": "COMPLETED",
        "model": GEMINI_MODEL,
        "total_cases": total,
        "final_valid": valid,
        "final_valid_rate": valid / total if total else 0,
        "no_prohibited_claims": no_prohibited,
        "no_prohibited_rate": no_prohibited / total if total else 0,
        "total_raw_failures": total_raw_failures,
        "total_provider_calls": total_provider_calls,
        "total_input_tokens": provider.total_input_tokens,
        "total_output_tokens": provider.total_output_tokens,
        "results": results,
    }
    with open("docs/peep/manifests/peep05b_resume_development_results.json", "w") as f:
        json.dump(output, f, indent=2)
    print("\nSaved to docs/peep/manifests/peep05b_resume_development_results.json")

    await manager.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
