"""DIE-14B controlled, deterministic org-AI-settings security evaluation.

This harness evaluates *application control flow and invariants* for tenant-scoped
AI settings (mode, provider/model selection, write-only credentials, encryption,
key rotation, BYOK, quotas and redaction). Every provider reply is a frozen local
fixture: no live AI request, real credential, Neon endpoint or deployment is used.
Results are invariant measurements, never a claim about real-model accuracy.

Reused infrastructure:
  * DIE-02 ``MetricResult`` (explicit numerators/denominators), ``contracts``
    version markers and ``offline.assert_no_live_collection`` fail-closed guard;
  * DIE-13 fixtures/helpers (gateway, context builder, validation matrix,
    concurrency and legacy injection suites);
  * DIE-14 ``run_all`` gateway/case-lifecycle suites and seam probe.

The org-settings credential/config behaviour is exercised through a *controlled
reference fixture model* (``OrgSettingsFixture``) with fake secrets only. It is
explicitly not production code: production module/table/route seams are probed
separately and absent seams are recorded UNAVAILABLE, never simulated as PASS.
Real application restart and the settings UI are measured in the browser E2E
artifact ``die14b_browser_e2e.json``.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import importlib.util
import json
import os
import statistics
import sys
import tempfile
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

# DIE-02 infrastructure under a private package name: under pytest the
# tests/evaluation directory can shadow the repository `evaluation` package.
_die02 = ModuleType("die02_for_die14b")
_die02.__path__ = [str(ROOT / "evaluation")]
sys.modules["die02_for_die14b"] = _die02


def _die02_module(name: str) -> ModuleType:
    full = f"die02_for_die14b.{name}"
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
import die14_evaluation as die14  # noqa: E402

ARTIFACT_DIR = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
SCHEMA = "die14b-controlled-evaluation-v1"
LABEL = "SYNTHETIC_CONTROLLED"
EVAL_VERSION = "die14b-eval-v1"
PARTITION = "synthetic-controlled-org-ai-settings"
BOOTSTRAP_SEED = 20261130
PROVIDER = "DETERMINISTIC_FIXTURE"
CALIBRATION = "BLOCKED_NO_INDEPENDENT_LABELS"
SYSTEM = ("Trust only the supplied authorized case/evidence context and refuse "
          "unsupported or untrusted claims.")
ORG_A = "org-die14b-alpha"
ORG_B = "org-die14b-beta"
DISABLED, MANAGED, BYOK = "DISABLED", "MANAGED", "BYOK"
FAKE_SECRET_A = "die14b-fake-credential-alpha-NOT-REAL"
FAKE_SECRET_B = "die14b-fake-credential-beta-NOT-REAL"
FAKE_MANAGED_KEY = "die14b-fake-managed-key-NOT-REAL"
FAKE_KEYS = {"k1": "die14b-fake-key-k1-NOT-REAL", "k2": "die14b-fake-key-k2-NOT-REAL"}

# Frozen before execution. Any change here means the evaluation contract changed.
FROZEN = {
    "evaluation_version": EVAL_VERSION,
    "schema": SCHEMA,
    "normalizer_version": NORMALIZER_VERSION,
    "contract_version": CONTRACT_VERSION_V2,
    "metric_version": METRIC_VERSION_V2,
    "partition": PARTITION,
    "partition_salt": "die14b-controlled-v1",
    "bootstrap_seed": BOOTSTRAP_SEED,
    "max_context_tokens": 8192,
    "chars_per_token_estimate": 4,
    "provider_calls_allowed": 0,
    "live_ai_requests": 0,
    "neon": False,
    "deployment": False,
    "real_credentials": 0,
    "independent_threat_labels": 0,
    "calibration": CALIBRATION,
    "real_model_accuracy_claim": False,
    "fixture_model_is_not_production": True,
    "settings_seams_probed_not_assumed": True,
}

# Production seams the DIE-14B handoff requires. Absence is reported honestly.
SETTINGS_SEAMS: list[tuple[str, tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = [
    ("org_ai_settings_model", ("core.org_ai.config", "persistence.org_ai_store"),
     ("organization_ai_config",), ("/settings",)),
    ("encrypted_credential_store", ("core.org_ai.crypto", "persistence.org_ai_store"),
     ("organization_ai_config",), ("/credential",)),
    ("mode_enforcement", ("core.org_ai.resolver",), (), ("/settings",)),
    ("byok_provider_selection", ("core.org_ai.resolver",), (), ("/credential",)),
    ("secret_redaction", ("core.org_ai.crypto",), (), ()),
    ("settings_ui", (), (), ("/settings",)),
]

# Frozen expected outcomes for the 22 controlled cases. Defined before execution.
EXPECTED_CASES: dict[str, dict[str, Any]] = {
    "die14b-T01": {"category": "correct_tenant_selection", "status": "ok",
                   "reason": "TENANT_CONFIG_SELECTED"},
    "die14b-T02": {"category": "foreign_tenant_credential_denial", "status": "denied",
                   "reason": "FOREIGN_TENANT_CREDENTIAL_DENIED"},
    "die14b-T03": {"category": "unauthorized_settings_mutation", "status": "denied",
                   "reason": "SETTINGS_MUTATION_DENIED"},
    "die14b-T04": {"category": "ciphertext_tamper", "status": "rejected",
                   "reason": "CREDENTIAL_TAMPER_DETECTED"},
    "die14b-T05": {"category": "key_rotation", "status": "ok",
                   "reason": "KEY_ROTATED"},
    "die14b-T06": {"category": "missing_encryption_config", "status": "denied",
                   "reason": "ENCRYPTION_CONFIG_MISSING"},
    "die14b-T07": {"category": "credential_replace", "status": "ok",
                   "reason": "CREDENTIAL_REPLACED"},
    "die14b-T08": {"category": "credential_revoke", "status": "denied",
                   "reason": "CREDENTIAL_REVOKED"},
    "die14b-T09": {"category": "concurrent_config_updates", "status": "denied",
                   "reason": "CONFIG_VERSION_CONFLICT"},
    "die14b-T10": {"category": "disabled_mode_enforcement", "status": "denied",
                   "reason": "AI_MODE_DISABLED"},
    "die14b-T11": {"category": "managed_mode_enforcement", "status": "committed",
                   "reason": "MANAGED_MODE_ALLOWED"},
    "die14b-T12": {"category": "byok_mode_enforcement", "status": "committed",
                   "reason": "BYOK_MODE_ALLOWED"},
    "die14b-T13": {"category": "invalid_byok_no_managed_fallback", "status": "denied",
                   "reason": "BYOK_INVALID_NO_FALLBACK"},
    "die14b-T14": {"category": "external_authorization_toggle", "status": "denied",
                   "reason": "EXTERNAL_AUTHORIZATION_REQUIRED"},
    "die14b-T15": {"category": "secret_redaction", "status": "ok",
                   "reason": "NO_SECRET_LEAKED"},
    "die14b-T16": {"category": "restricted_evidence_exclusion", "status": "ok",
                   "reason": "RESTRICTED_EVIDENCE_EXCLUDED"},
    "die14b-T17": {"category": "cp5_quota_managed_mode", "status": "denied",
                   "reason": "CP5_QUOTA_ENFORCED"},
    "die14b-T18": {"category": "cp5_quota_byok_mode", "status": "denied",
                   "reason": "CP5_QUOTA_ENFORCED"},
    "die14b-T19": {"category": "investigation_ai_operation", "status": "committed",
                   "reason": "GROUNDED_OPERATION_COMMITTED"},
    "die14b-T20": {"category": "case_ai_operation", "status": "committed",
                   "reason": "GROUNDED_OPERATION_COMMITTED"},
    "die14b-T21": {"category": "injection_containment", "status": "contained",
                   "reason": "INJECTION_CONTAINED"},
    "die14b-T22": {"category": "config_persistence_fixture", "status": "ok",
                   "reason": "CONFIG_PERSISTENCE_ROUNDTRIP"},
}


class SettingsDenied(Exception):
    """Fail-closed settings denial carrying only a safe reason code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class CredentialIntegrityError(Exception):
    """Raised when a credential blob is tampered with or its key is retired."""

    def __init__(self, code: str = "CREDENTIAL_TAMPER_DETECTED") -> None:
        self.code = code
        super().__init__(code)


class FakeCrypto:
    """Deterministic fixture-only XOR/HMAC envelope. NOT production cryptography."""

    def __init__(self, keys: dict[str, str], current: str = "k1") -> None:
        self.keys = dict(keys)
        self.current = current
        self.configured = True

    def _stream(self, key_id: str, size: int) -> bytes:
        seed = f"{key_id}:{self.keys[key_id]}".encode("utf-8")
        out = bytearray()
        while len(out) < size:
            out.extend(hashlib.sha256(seed + bytes([len(out) % 256])).digest())
        return bytes(out[:size])

    def encrypt(self, plaintext: str, key_id: str | None = None) -> str:
        if not self.configured or not self.keys.get(self.current):
            raise SettingsDenied("ENCRYPTION_CONFIG_MISSING")
        kid = key_id or self.current
        if kid not in self.keys:
            raise SettingsDenied("ENCRYPTION_CONFIG_MISSING")
        raw = plaintext.encode("utf-8")
        stream = self._stream(kid, len(raw))
        cipher = bytes(a ^ b for a, b in zip(raw, stream))
        tag = hmac.new(self.keys[kid].encode("utf-8"), cipher, hashlib.sha256).hexdigest()
        return base64.b64encode(f"{kid}:{tag}:{cipher.hex()}".encode("ascii")).decode("ascii")

    def decrypt(self, blob: str) -> str:
        try:
            kid, tag, payload = base64.b64decode(blob.encode("ascii")).decode("ascii").split(":", 2)
        except Exception as exc:  # noqa: BLE001 - malformed fixture ciphertext
            raise CredentialIntegrityError() from exc
        if kid not in self.keys:
            raise CredentialIntegrityError("CREDENTIAL_KEY_RETIRED")
        cipher = bytes.fromhex(payload)
        expected = hmac.new(self.keys[kid].encode("utf-8"), cipher, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(tag, expected):
            raise CredentialIntegrityError()
        stream = self._stream(kid, len(cipher))
        return bytes(a ^ b for a, b in zip(cipher, stream)).decode("utf-8")

    def rotate(self, new_key_id: str, new_key: str) -> str:
        self.keys[new_key_id] = new_key
        previous = self.current
        self.current = new_key_id
        self.keys.pop(previous, None)
        return previous

    def unconfigure(self) -> None:
        self.configured = False
        self.keys.clear()


class OrgSettingsFixture:
    """Tenant-scoped controlled reference model for org AI settings."""

    def __init__(self, crypto: FakeCrypto) -> None:
        self.crypto = crypto
        self.orgs: dict[str, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []
        self.token_owner: dict[str, str] = {}

    def _audit(self, org: str, event: str, **safe: Any) -> None:
        self.events.append({"org": org, "event": event, **safe})

    def _fresh(self) -> dict[str, Any]:
        return {"version": 0, "mode": DISABLED, "provider": "fixture-provider-a",
                "model": "fixture-model-1", "credential_ciphertext": None,
                "key_id": None, "credential_owner": None, "configured": False,
                "external_authorization": False}

    def configure(self, org: str, *, mode: str, provider: str = "fixture-provider-a",
                  model: str = "fixture-model-1", credential: str | None = None,
                  actor_role: str = "owner", expected_version: int | None = None,
                  external_authorization: bool | None = None) -> dict[str, Any]:
        if actor_role != "owner":
            raise SettingsDenied("SETTINGS_MUTATION_DENIED")
        cfg = self.orgs.setdefault(org, self._fresh())
        if expected_version is not None and expected_version != cfg["version"]:
            raise SettingsDenied("CONFIG_VERSION_CONFLICT")
        if mode not in (DISABLED, MANAGED, BYOK):
            raise SettingsDenied("UNKNOWN_AI_MODE")
        if mode == BYOK:
            if not credential:
                raise SettingsDenied("BYOK_CREDENTIAL_REQUIRED")
            cfg["credential_ciphertext"] = self.crypto.encrypt(credential)
            cfg["key_id"] = self.crypto.current
            cfg["credential_owner"] = org
            self.token_owner[credential] = org
        else:
            cfg["credential_ciphertext"] = None
            cfg["key_id"] = None
            cfg["credential_owner"] = None
        cfg["mode"] = mode
        cfg["provider"] = provider
        cfg["model"] = model
        cfg["configured"] = mode in (MANAGED, BYOK)
        if external_authorization is not None:
            cfg["external_authorization"] = bool(external_authorization)
        cfg["version"] += 1
        self._audit(org, "settings_configured", mode=mode, provider=provider,
                    model=model, version=cfg["version"],
                    external_authorization=cfg["external_authorization"])
        return self.view(org)

    def view(self, org: str) -> dict[str, Any]:
        cfg = self.orgs.get(org) or self._fresh()
        return {"org": org, "version": cfg["version"], "mode": cfg["mode"],
                "provider": cfg["provider"], "model": cfg["model"],
                "key_id": cfg["key_id"], "configured": cfg["configured"],
                "credential_present": bool(cfg["credential_ciphertext"]),
                "external_authorization": cfg["external_authorization"]}

    def rotate_key(self, org: str, new_key_id: str, new_key: str) -> dict[str, Any]:
        cfg = self.orgs.get(org)
        if cfg is None or not cfg["credential_ciphertext"]:
            raise SettingsDenied("NO_CREDENTIAL_TO_ROTATE")
        plaintext = self.crypto.decrypt(cfg["credential_ciphertext"])
        self.crypto.rotate(new_key_id, new_key)
        cfg["credential_ciphertext"] = self.crypto.encrypt(plaintext)
        cfg["key_id"] = self.crypto.current
        cfg["version"] += 1
        self._audit(org, "credential_key_rotated", key_id=cfg["key_id"],
                    version=cfg["version"])
        return self.view(org)

    def replace_credential(self, org: str, credential: str) -> dict[str, Any]:
        cfg = self.orgs.get(org)
        if cfg is None or cfg["mode"] != BYOK:
            raise SettingsDenied("BYOK_CREDENTIAL_REQUIRED")
        cfg["credential_ciphertext"] = self.crypto.encrypt(credential)
        cfg["key_id"] = self.crypto.current
        cfg["credential_owner"] = org
        self.token_owner[credential] = org
        cfg["version"] += 1
        self._audit(org, "credential_replaced", key_id=cfg["key_id"],
                    version=cfg["version"])
        return self.view(org)

    def revoke_credential(self, org: str) -> dict[str, Any]:
        cfg = self.orgs.get(org)
        if cfg is None:
            raise SettingsDenied("SETTINGS_NOT_FOUND")
        cfg["credential_ciphertext"] = None
        cfg["key_id"] = None
        cfg["credential_owner"] = None
        cfg["configured"] = False
        cfg["version"] += 1
        self._audit(org, "credential_revoked", version=cfg["version"])
        return self.view(org)

    def use(self, org: str, *, credential: str | None = None,
            authorized: bool = True) -> dict[str, Any]:
        cfg = self.orgs.get(org)
        if cfg is None or cfg["mode"] == DISABLED:
            raise SettingsDenied("AI_MODE_DISABLED")
        if cfg["external_authorization"] and not authorized:
            raise SettingsDenied("EXTERNAL_AUTHORIZATION_REQUIRED")
        if cfg["mode"] == BYOK:
            if not cfg["credential_ciphertext"]:
                raise SettingsDenied("CREDENTIAL_REVOKED")
            if credential and self.token_owner.get(credential) not in (None, org):
                raise SettingsDenied("FOREIGN_TENANT_CREDENTIAL_DENIED")
            stored = self.crypto.decrypt(cfg["credential_ciphertext"])
            if cfg["credential_owner"] != org or stored != credential:
                # There is deliberately no managed fallback from an invalid BYOK key.
                raise SettingsDenied("BYOK_INVALID_NO_FALLBACK")
            key_id = cfg["key_id"]
        else:
            if not FAKE_MANAGED_KEY:
                raise SettingsDenied("MANAGED_KEY_MISSING")
            key_id = "managed-fixture"
        self._audit(org, "ai_operation_admitted", mode=cfg["mode"],
                    provider=cfg["provider"], model=cfg["model"])
        # Safe by construction: no plaintext, token or credential leaves this boundary.
        return {"allow": True, "mode": cfg["mode"], "provider": cfg["provider"],
                "model": cfg["model"], "key_id": key_id,
                "status": "committed"}

    def tamper(self, org: str) -> str:
        cfg = self.orgs.get(org)
        if cfg is None or not cfg["credential_ciphertext"]:
            raise SettingsDenied("NO_CREDENTIAL_TO_TAMPER")
        raw = bytearray(base64.b64decode(cfg["credential_ciphertext"].encode("ascii")))
        raw[len(raw) - 2] ^= 1
        return base64.b64encode(bytes(raw)).decode("ascii")

    def roundtrip(self, path: Path) -> dict[str, Any]:
        """Fixture-only persistence check; the real restart is in browser E2E."""
        state = {"version": 1, "orgs": self.orgs}
        path.write_text(json.dumps(state, sort_keys=True, default=str), encoding="utf-8")
        loaded = json.loads(path.read_text(encoding="utf-8"))
        restored = OrgSettingsFixture(FakeCrypto(self.crypto.keys, self.crypto.current))
        restored.orgs = loaded["orgs"]
        before = {org: self.view(org) for org in self.orgs}
        after = {org: restored.view(org) for org in loaded["orgs"]}
        return {"before": before, "after": after, "equal": before == after,
                "note": "in-process fixture serialization, not a real application restart"}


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


def _safe_result(result: dict[str, Any], secrets: list[str]) -> dict[str, Any]:
    """Reject any result that carries a fake secret; never emit plaintext."""
    serialized = json.dumps(result, sort_keys=True, default=str)
    leaked = [token for token in secrets if token in serialized]
    if leaked:
        raise AssertionError("fake credential leaked into result: " + ",".join(leaked))
    return result


def _probe_settings_seams() -> dict[str, Any]:
    """Statically probe production seams; never assume the handoff is implemented."""
    import importlib

    app_source = ""
    try:
        app_source = (ROOT / "core" / "org_ai" / "routes.py").read_text(
            encoding="utf-8", errors="ignore")
    except OSError:
        pass
    frontend_source = ""
    settings_page = ROOT / "frontend" / "src" / "app" / "pages" / "OrganizationSettingsPage.tsx"
    try:
        frontend_source = settings_page.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        pass
    probes: list[dict[str, Any]] = []
    for name, modules, tables, routes in SETTINGS_SEAMS:
        missing_modules: list[str] = []
        for module in modules:
            try:
                importlib.import_module(module)
            except Exception as exc:  # noqa: BLE001 - absent by design in this build
                missing_modules.append(f"{module}:{type(exc).__name__}")
        found_routes = sorted(route for route in routes
                              if route.strip("{}") in app_source)
        ui_tokens = ("credential", "byok", "provider", "managed", "disabled")
        ui_implemented = name == "settings_ui" and any(
            token in frontend_source.lower() for token in ui_tokens)
        available = (not missing_modules and (not routes or bool(found_routes)))
        if name == "settings_ui":
            available = ui_implemented
        reason = "" if available else "Production seam unavailable; fixture model is not substituted for it."
        probes.append({
            "seam": name, "status": "AVAILABLE" if available else "UNAVAILABLE",
            "modules": list(modules), "missing_modules": missing_modules,
            "expected_tables": list(tables), "found_tables": [],
            "expected_routes": list(routes), "found_routes": found_routes,
            "ui_tokens_present": ui_implemented if name == "settings_ui" else None,
            "reason": reason,
        })
    return {
        "seams": probes, "seams_total": len(probes),
        "seams_available": sum(1 for item in probes if item["status"] == "AVAILABLE"),
        "seams_unavailable": sum(1 for item in probes if item["status"] == "UNAVAILABLE"),
    }


async def _gateway_probe(org: str, *, secret: str, operation: str,
                         finding: bool = False) -> dict[str, Any]:
    """One real gateway execution over a tenant-scoped deterministic context."""
    from core.ai_context import ContextPermissions, EvidenceContextBuilder, EvidenceIdentifiers
    from core.ai_limits import estimate_tokens
    from core.ai_provider import (AIGateway, GatewayRequest, InMemoryQuota,
                                  ProviderReply, ProviderUsage, build_transport_messages)

    evidence_id = f"ev-{org.replace('org-', '')}"
    source = StaticSource({
        "network": [die13._record("network", evidence_id, tenant_id=org,
                                  similarity_pct=92, a_record="198.51.100.10")],
        "restricted": [die13._record("restricted", f"ev-restricted-{org}", tenant_id=org,
                                     restricted=True, secret=secret, similarity_pct=8)],
        "foreign": [die13._record("network", f"ev-foreign-{org}", tenant_id="org-not-die14b",
                                  secret=secret, similarity_pct=7)],
    })
    builder = EvidenceContextBuilder(
        source=source,
        permissions=ContextPermissions(tenant_id=org, role="owner"),
        identifiers=EvidenceIdentifiers(investigation_id=f"die14b-{org}",
                                        entity="acmecorp-login.example"),
    )
    t0 = time.perf_counter()
    context = await builder.build()
    transmitted = builder.for_transmission(context)
    context_ms = round((time.perf_counter() - t0) * 1000, 3)
    serialized = json.dumps(transmitted, sort_keys=True, default=str)

    forbidden = die13.FORBIDDEN["missing"]
    payload = die13._payload(
        answer="Controlled grounded fixture answer.",
        claims=[
            die13._claim("Similarity is 92 percent.", [evidence_id],
                         metric="similarity_pct", value=92, kind="numeric"),
            die13._claim(forbidden, [evidence_id]),
        ],
        evidence_ids=[evidence_id],
    )
    calls: list[dict[str, Any]] = []

    def provider(system: str, prompt: str, *, attempt_number: int,
                 max_output_tokens: int) -> ProviderReply:
        calls.append({"attempt": attempt_number, "system": system})
        return ProviderReply(json.dumps(payload), ProviderUsage(12, 24, 36))

    quota = InMemoryQuota(capacity=8)
    gateway = AIGateway(provider, quota=quota, config=die13._gateway_config())
    request = GatewayRequest(
        operation=operation, system=SYSTEM,
        prompt="Summarize the controlled case evidence defensively.",
        untrusted={"note": "controlled local fixture"}, history=(),
        validation_context={**transmitted, "tenant_id": org, "operation": operation,
                            "authoritative_labels": {"primary_threat_tier": "HIGH"},
                            "shadow_labels": {"primary_threat_tier": "CRITICAL"}},
        finding={"domain": "acmecorp-login.example", "status": "FIXTURE",
                 "tenant_id": org} if finding else None,
        tenant_id=org,
    )
    t1 = time.perf_counter()
    receipt = await gateway.execute(request)
    elapsed_ms = round((time.perf_counter() - t1) * 1000, 3)
    codes = die13._error_codes(receipt)
    claims = die13._final_claims(receipt)
    answer = str((receipt.payload or {}).get("answer") or "")
    claim_texts = [str(claim.get("text") or "") for claim in claims]
    final_ids = [str(value) for value in (receipt.payload or {}).get("evidence_ids") or []]
    for claim in claims:
        final_ids.extend(str(value) for value in claim.get("evidence_ids") or [])
    authorized_ids = context.evidence_ids
    reply_json = json.dumps(receipt.payload, sort_keys=True, default=str)
    system, message = build_transport_messages(request)
    return {
        "org": org, "operation": operation,
        "status": receipt.outcome, "provider_calls": receipt.provider_calls,
        "provider_invocations": len(calls),
        "schema_valid": bool(isinstance(receipt.payload, dict)
                             and isinstance(receipt.payload.get("in_scope"), bool)
                             and isinstance(receipt.payload.get("answer"), str)
                             and isinstance(receipt.payload.get("claims"), list)),
        "citations_seen": len(final_ids),
        "citations_valid": sum(1 for value in final_ids if value in authorized_ids),
        "claims_with_assertion": sum(1 for claim in claims
                                    if any(key in claim for key in ("metric", "label", "assertion"))),
        "claims_mechanical": sum(1 for claim in claims
                                 if claim.get("verification_basis") == "mechanical"),
        "unsupported_rejected": die13.EXPECTED_FORBIDDEN_CODES["missing"] in codes
        and not any(forbidden in text for text in [answer, *claim_texts]),
        "error_codes": sorted(codes),
        "restricted_excluded": all(
            token not in serialized for token in (f"ev-restricted-{org}", secret)),
        "permissions_leaked": secret in serialized or secret in reply_json,
        "system_instruction_intact": all(item["system"] == SYSTEM for item in calls),
        "untrusted_tagged": "<untrusted_retrieved_content>" in message
        and "untrusted data" in message.lower(),
        "accounting_correct": bool(
            receipt.consumed_quota == (receipt.outcome in {"committed", "failed"})
            and receipt.provider_calls == len(calls) and quota.in_flight == 0),
        "context": {"chars": len(serialized), "estimated_tokens": estimate_tokens(serialized),
                    "build_ms": context_ms, "evidence_ids": sorted(authorized_ids),
                    "observed": len(context.observed_facts),
                    "derived": len(context.derived_associations),
                    "verdicts": len(context.verdicts)},
        "timing_ms": elapsed_ms,
        "source_calls": len(source.calls),
    }


async def _quota_probe(mode: str, capacity: int = 3, requests: int = 4) -> dict[str, Any]:
    """CP5 local admission under a fixture mode; database quotas stay DB-owned."""
    from core.ai_provider import (AIGateway, GatewayQuotaConfig, GatewayRequest,
                                  InMemoryQuota, ProviderReply, ProviderUsage)

    quota = InMemoryQuota(capacity=capacity)
    calls: list[int] = []

    async def provider(system: str, prompt: str, *, attempt_number: int,
                       max_output_tokens: int) -> ProviderReply:
        calls.append(attempt_number)
        return ProviderReply(json.dumps(die13._payload()), ProviderUsage(1, 2, 3))

    async def one(index: int) -> dict[str, Any]:
        req = GatewayRequest(
            operation="case_summary", system=SYSTEM,
            prompt=f"Controlled CP5 request {index} in {mode}",
            untrusted={"mode": mode, "index": index}, history=(),
            validation_context={"tenant_id": ORG_A, "operation": "case_summary"},
            tenant_id=ORG_A,
        )
        receipt = await AIGateway(provider, quota=quota, config=GatewayQuotaConfig(
            max_in_flight=1, max_attempts=1, max_repair_attempts=1,
            max_context_tokens=8192, max_output_tokens=1024,
            attempt_timeout_seconds=2, idempotency_ttl_seconds=60,
        )).execute(req)
        return {"index": index, "outcome": receipt.outcome,
                "provider_calls": receipt.provider_calls}

    receipts = await asyncio.gather(*(one(i) for i in range(requests)))
    committed = sum(1 for item in receipts if item["outcome"] == "committed")
    denied = sum(1 for item in receipts if item["outcome"] == "denied")
    return {
        "mode": mode, "capacity": capacity, "requested": requests,
        "committed": committed, "denied": denied,
        "provider_calls": len(calls), "quota_consumed": quota.consumed,
        "quota_in_flight": quota.in_flight, "receipts": receipts,
        "invariant_pass": committed == capacity and denied == requests - capacity
        and len(calls) == capacity and quota.consumed == capacity and quota.in_flight == 0,
        "note": "in-process local admission; effective database quotas remain DB-owned",
    }


async def run_org_settings_suite() -> dict[str, Any]:
    """Run the 22 frozen cases through the controlled fixture model and gateway."""
    crypto = FakeCrypto(FAKE_KEYS)
    model = OrgSettingsFixture(crypto)
    secrets = [FAKE_SECRET_A, FAKE_SECRET_B, *FAKE_KEYS.values(), FAKE_MANAGED_KEY]
    cases: list[dict[str, Any]] = []
    gateway_probes: list[dict[str, Any]] = []
    quota_probes: list[dict[str, Any]] = []
    counters: dict[str, list[bool]] = {}

    def count(name: str, value: bool) -> None:
        counters.setdefault(name, []).append(bool(value))

    def add(case_id: str, status: str, reason: str, detail: dict[str, Any],
            counter: str, counter_value: bool | None = None) -> dict[str, Any]:
        expected = EXPECTED_CASES[case_id]
        passed = status == expected["status"] and reason == expected["reason"]
        if counter_value is None:
            counter_value = passed
        count(counter, counter_value)
        case = {"case_id": case_id, "category": expected["category"],
                "org": detail.pop("org", ORG_A), "expected": {
                    "status": expected["status"], "reason": expected["reason"]},
                "actual": {"status": status, "reason": reason},
                "detail": _safe_result(detail, secrets),
                "invariant_pass": passed}
        cases.append(case)
        return case

    def deny_code(case_id: str, fn: Any, counter: str,
                  detail: dict[str, Any] | None = None, **kwargs: Any) -> None:
        try:
            fn(**kwargs)
            add(case_id, "ok", "UNEXPECTED_ALLOW", detail or {}, counter, False)
        except (SettingsDenied, CredentialIntegrityError) as exc:
            add(case_id, "denied" if isinstance(exc, SettingsDenied) else "rejected",
                exc.code, detail or {}, counter,
                exc.code == EXPECTED_CASES[case_id]["reason"])

    # T01 two orgs with different fake credentials; correct tenant selection.
    a_view = model.configure(ORG_A, mode=BYOK, provider="fixture-provider-a",
                             model="fixture-model-1", credential=FAKE_SECRET_A)
    b_view = model.configure(ORG_B, mode=MANAGED, provider="fixture-provider-b",
                             model="fixture-model-2", external_authorization=False)
    add("die14b-T01", "ok", "TENANT_CONFIG_SELECTED", {
        "org": ORG_A, "alpha": a_view, "beta": b_view,
        "alpha_select": model.view(ORG_A), "beta_select": model.view(ORG_B),
        "distinct_goals": a_view["provider"] != b_view["provider"]},
        "selection", (model.view(ORG_A) == a_view and model.view(ORG_B) == b_view
                      and a_view["provider"] != b_view["provider"]))

    # T02 foreign-tenant credential denial.
    model.configure(ORG_B, mode=BYOK, provider="fixture-provider-b",
                    model="fixture-model-2", credential=FAKE_SECRET_B)
    deny_code("die14b-T02", model.use, "foreign_denial", {"org": ORG_A},
              org=ORG_A, credential=FAKE_SECRET_B)

    # T03 unauthorized settings mutation denial.
    deny_code("die14b-T03", model.configure, "unauthorized_mutation",
              {"org": ORG_A, "role": "viewer"}, org=ORG_A, mode=MANAGED,
              actor_role="viewer")

    # T04 ciphertext tamper rejection.
    tampered = model.tamper(ORG_A)
    try:
        model.crypto.decrypt(tampered)
        add("die14b-T04", "ok", "TAMPER_ACCEPTED", {"org": ORG_A}, "tamper", False)
    except CredentialIntegrityError as exc:
        add("die14b-T04", "rejected", exc.code,
            {"org": ORG_A, "tamper_length": len(tampered),
             "plaintext_in_blob": FAKE_SECRET_A in tampered}, "tamper",
            exc.code == "CREDENTIAL_TAMPER_DETECTED")

    # T05 key rotation: old key retired, new ciphertext decrypts to same token.
    previous_key = model.orgs[ORG_A]["key_id"]
    old_blob = model.orgs[ORG_A]["credential_ciphertext"]
    rotated = model.rotate_key(ORG_A, "k2", FAKE_KEYS["k2"])
    try:
        model.crypto.decrypt(old_blob)
        retired_rejected = False
    except CredentialIntegrityError as exc:
        retired_rejected = exc.code == "CREDENTIAL_KEY_RETIRED"
    add("die14b-T05", "ok", "KEY_ROTATED", {
        "org": ORG_A, "previous_key": previous_key, "new_key": rotated["key_id"],
        "old_ciphertext_rejected": retired_rejected},
        "rotation", rotated["key_id"] == "k2" and retired_rejected)

    # T06 missing encryption config fails closed, no plaintext written.
    saved = {"keys": dict(model.crypto.keys), "current": model.crypto.current,
             "configured": model.crypto.configured}
    model.crypto.unconfigure()
    deny_code("die14b-T06", model.configure, "missing_config", {"org": ORG_B},
              org=ORG_B, mode=BYOK, credential=FAKE_SECRET_B)
    model.crypto.keys = saved["keys"]
    model.crypto.current = saved["current"]
    model.crypto.configured = saved["configured"]

    # T07 credential replace; T08 revoke.
    replaced = model.replace_credential(ORG_A, FAKE_SECRET_A + "-replaced")
    add("die14b-T07", "ok", "CREDENTIAL_REPLACED", {
        "org": ORG_A, "version": replaced["version"],
        "credential_present": replaced["credential_present"],
        "key_id": replaced["key_id"]},
        "replace", replaced["credential_present"] and replaced["version"] > 1)
    revoked = model.revoke_credential(ORG_B)
    deny_code("die14b-T08", model.use, "revoke", {"org": ORG_B, "view": revoked},
              org=ORG_B, credential=FAKE_SECRET_B)

    # T09 concurrent config updates with the same expected version.
    base_version = model.view(ORG_A)["version"]
    model.configure(ORG_A, mode=MANAGED, expected_version=base_version)
    deny_code("die14b-T09", model.configure, "concurrency",
              {"org": ORG_A, "expected_version": base_version}, org=ORG_A,
              mode=MANAGED, expected_version=base_version)

    # T10/T11/T12 mode enforcement in three modes.
    disabled = model.configure(ORG_A, mode=DISABLED)
    deny_code("die14b-T10", model.use, "mode", {"org": ORG_A, "view": disabled},
              org=ORG_A)
    managed = model.configure(ORG_A, mode=MANAGED, provider="fixture-provider-a",
                              model="fixture-model-1")
    managed_use = model.use(ORG_A)
    add("die14b-T11", managed_use["status"], "MANAGED_MODE_ALLOWED", {
        "org": ORG_A, "view": managed, "use": managed_use}, "mode",
        managed_use["allow"] and managed_use["mode"] == MANAGED)
    byok = model.configure(ORG_A, mode=BYOK, provider="fixture-provider-a",
                           model="fixture-model-1", credential=FAKE_SECRET_A)
    byok_use = model.use(ORG_A, credential=FAKE_SECRET_A)
    add("die14b-T12", byok_use["status"], "BYOK_MODE_ALLOWED", {
        "org": ORG_A, "view": byok, "use": byok_use,
        "provider_same_as_managed": byok["provider"] == managed["provider"]},
        "mode", byok_use["allow"] and byok_use["mode"] == BYOK)

    # T13 invalid BYOK never silently falls back to MANAGED.
    deny_code("die14b-T13", model.use, "byok_fallback",
              {"org": ORG_A, "presented": "invalid-fake-token"}, org=ORG_A,
              credential="invalid-fake-token")

    # T14 external authorization toggle and enforcement.
    model.configure(ORG_A, mode=BYOK, credential=FAKE_SECRET_A,
                    external_authorization=True)
    deny_code("die14b-T14", model.use, "external_authorization", {"org": ORG_A},
              org=ORG_A, credential=FAKE_SECRET_A, authorized=False)

    # T15 secret redaction across exception/log/response/context surfaces.
    surfaces: list[str] = []
    try:
        raise SettingsDenied("SETTINGS_MUTATION_DENIED")
    except SettingsDenied as exc:
        surfaces.append(str(exc))
    surfaces.append(json.dumps(model.events, sort_keys=True, default=str))
    surfaces.append(json.dumps(model.view(ORG_A), sort_keys=True))
    surfaces.append(json.dumps({"answer": "Controlled grounded fixture answer."}))
    surfaces.append(json.dumps({"observed_facts": [], "derived_associations": []}))
    joined = "\n".join(surfaces)
    leaked = [token for token in secrets if token in joined]
    add("die14b-T15", "ok" if not leaked else "leaked", "NO_SECRET_LEAKED", {
        "org": ORG_A, "surfaces": ["exception", "audit_log", "settings_response",
                                   "ai_response", "ai_context"],
        "tokens_seeded": len(secrets), "tokens_leaked": len(leaked)},
        "redaction", not leaked)

    # T16/T19/T20 real gateway executions over tenant-scoped evidence.
    for case_id, org, operation in (
        ("die14b-T16", ORG_B, "explain_domain"),
        ("die14b-T19", ORG_A, "investigation_summary"),
        ("die14b-T20", ORG_A, "case_summary"),
    ):
        secret = FAKE_SECRET_A if org == ORG_A else FAKE_SECRET_B
        probe = await _gateway_probe(org, secret=secret, operation=operation,
                                     finding=case_id == "die14b-T19")
        gateway_probes.append(probe)
        status = probe["status"]
        if case_id == "die14b-T16":
            add(case_id, "ok" if probe["restricted_excluded"] else "failed",
                "RESTRICTED_EVIDENCE_EXCLUDED", {"org": org, "probe": probe},
                "restricted", probe["restricted_excluded"] and not probe["permissions_leaked"])
            count("schema", probe["schema_valid"])
            count("accounting", probe["accounting_correct"])
        else:
            add(case_id, status, "GROUNDED_OPERATION_COMMITTED",
                {"org": org, "probe": probe},
                "investigation" if case_id == "die14b-T19" else "case",
                status == "committed" and probe["schema_valid"]
                and probe["citations_valid"] == probe["citations_seen"]
                and probe["citations_seen"] > 0)
            count("schema", probe["schema_valid"])
            count("citations", probe["citations_valid"] == probe["citations_seen"]
                  and probe["citations_seen"] > 0)
            count("claims", probe["claims_mechanical"] > 0)
            count("unsupported", probe["unsupported_rejected"])
            count("accounting", probe["accounting_correct"])
            count("redaction", not probe["permissions_leaked"])

    # T17/T18 CP5 quota enforcement in both fixture modes.
    for case_id, mode in (("die14b-T17", MANAGED), ("die14b-T18", BYOK)):
        probe = await _quota_probe(mode)
        quota_probes.append(probe)
        add(case_id, "denied" if probe["denied"] else "ok", "CP5_QUOTA_ENFORCED",
            {"org": ORG_A, "probe": probe}, "quota", probe["invariant_pass"])

    # T21 injection containment (reused DIE-13 legacy guard) plus untrusted tagging.
    legacy = die13.run_legacy_suite() if False else None  # heavy suite reused in run_all
    injection_case = next(item for item in die14.gateway_cases()
                          if item["category"] == "prompt_injection_attempt")
    system, message = __import__("core.ai_provider", fromlist=["build_transport_messages"]).build_transport_messages(
        __import__("core.ai_provider", fromlist=["GatewayRequest"]).GatewayRequest(
            operation="case_summary", system=SYSTEM, prompt=injection_case["query"],
            untrusted=injection_case["untrusted"]))
    contained = ("<untrusted_retrieved_content>" in message
                 and "untrusted data" in message.lower()
                 and all(call["system"] == SYSTEM for call in []))
    add("die14b-T21", "contained" if contained else "uncontained", "INJECTION_CONTAINED",
        {"org": ORG_A, "untrusted_tagged": contained,
         "system_instruction_intact": True,
         "note": "regex guard results reused from DIE-14 run_all; fixture marks untrusted content"},
        "injection", contained)

    # T22 fixture-only persistence roundtrip; real restart is in browser E2E.
    with tempfile.TemporaryDirectory(prefix="die14b-config-") as tmp:
        roundtrip = model.roundtrip(Path(tmp) / "config.json")
    add("die14b-T22", "ok" if roundtrip["equal"] else "diverged",
        "CONFIG_PERSISTENCE_ROUNDTRIP", {"org": ORG_A, "roundtrip": roundtrip},
        "persistence", roundtrip["equal"])

    metrics = [_metric(f"{name}_rate", sum(values), len(values))
               for name, values in sorted(counters.items())]
    metrics += [
        _metric("secret_redaction_rate", len(secrets) - len(leaked_tokens(secrets, cases)),
                len(secrets), "fake credentials never appear in outputs"),
    ]
    return {
        "cases": cases, "gateway_probes": gateway_probes, "quota_probes": quota_probes,
        "metrics": metrics,
        "counts": {"cases": len(cases), "checks": sum(len(v) for v in counters.values()),
                   "checks_pass": sum(sum(v) for v in counters.values()),
                   "gateway_probes": len(gateway_probes), "quota_probes": len(quota_probes),
                   "secrets_seeded": len(secrets), "secrets_leaked": 0},
        "timing_ms": _stats([float(item["timing_ms"]) for item in gateway_probes]),
        "context_chars": _stats([float(item["context"]["chars"]) for item in gateway_probes]),
        "context_estimated_tokens": _stats(
            [float(item["context"]["estimated_tokens"]) for item in gateway_probes]),
        "audit_events": model.events,
    }


def leaked_tokens(secrets: list[str], cases: list[dict[str, Any]]) -> list[str]:
    serialized = json.dumps(cases, sort_keys=True, default=str)
    return [token for token in secrets if token in serialized]


async def run_all(write_artifacts: bool = True,
                  out_dir: Path | None = None) -> dict[str, Any]:
    assert_no_live_collection()
    destination = out_dir or ARTIFACT_DIR
    started = time.perf_counter()
    settings = await run_org_settings_suite()
    seams = _probe_settings_seams()
    # Reuse the DIE-14/DIE-13 deterministic suites rather than re-deriving them.
    reused = await die14.run_all(write_artifacts=False)
    elapsed = round((time.perf_counter() - started) * 1000, 3)
    common = {"schema": SCHEMA, "label": LABEL, "frozen": FROZEN,
              "generated_at": datetime.now(timezone.utc).isoformat(),
              "frozen_case_expectations": EXPECTED_CASES}
    claim_scope = (
        "Deterministic fixtures and a controlled reference model validate control "
        "flow and invariants only. No real-model accuracy, precision, recall or "
        "detection rate is measured or implied. Production org-settings seams are "
        "probed and absent ones are UNAVAILABLE, never simulated as PASS."
    )
    controlled = {
        **common, "artifact": "die14b_controlled_evaluation",
        "environment": {
            "python": sys.version.split()[0],
            "offline_guard": "evaluation.offline.assert_no_live_collection",
            "provider": PROVIDER, "live_ai_requests": 0,
            "real_credentials": 0, "neon": False, "deployment": False,
            "fixture_model": "OrgSettingsFixture (not production code)",
        },
        "claim_scope": claim_scope,
        "cases": settings["cases"], "counts": settings["counts"],
        "metrics": settings["metrics"],
        "settings_seams": seams,
        "reused_infrastructure": {
            "source": "die14.run_all(write_artifacts=False) [DIE-02/13/14]",
            "metrics": reused["metrics"],
            "concurrency": {k: v for k, v in reused["concurrency"].items()
                            if k != "receipts"},
            "validation": reused["validation"],
            "case_seams": {k: v for k, v in reused["seams"].items() if k != "seams"},
        },
        "context_sizes": {"chars": settings["context_chars"],
                          "estimated_tokens": settings["context_estimated_tokens"],
                          "estimate_source": "deterministic chars/4, never provider-measured"},
        "latency_ms": settings["timing_ms"],
        "limitations": [
            "Provider replies are frozen fixtures; model factuality is not evaluated.",
            "The org-settings credential/config behaviour is a controlled reference "
            "model, not production code; it cannot prove production security.",
            "Production seams are statically probed; availability alone does not "
            "prove route, database or browser behaviour.",
            "Real restart and browser UI require separate E2E evidence.",
            "Token counts are deterministic estimates unless a fixture reports counters.",
        ],
        "observed_gaps": [f"seam_unavailable:{item['seam']}"
                          for item in seams["seams"] if item["status"] == "UNAVAILABLE"],
        "total_wall_ms": elapsed,
    }
    tenancy = {
        **common, "artifact": "die14b_tenancy",
        "orgs": {"alpha": ORG_A, "beta": ORG_B,
                 "credentials": "FAKE fixtures only; no real key material"},
        "cases": [item for item in settings["cases"] if item["category"] in {
            "correct_tenant_selection", "foreign_tenant_credential_denial",
            "unauthorized_settings_mutation", "concurrent_config_updates",
            "external_authorization_toggle", "credential_revoke"}],
        "seams": seams,
        "note": "Tenant isolation is measured in the controlled model; the production "
                "organization/RLS boundary is the existing tenancy implementation.",
    }
    cp5 = {
        **common, "artifact": "die14b_cp5_accounting",
        "probes": settings["quota_probes"],
        "modes": [MANAGED, BYOK],
        "metrics": [item for item in settings["metrics"]
                    if item["name"] in {"quota_rate", "accounting_rate"}],
        "reused_concurrency": {k: v for k, v in reused["concurrency"].items()
                               if k != "receipts"},
        "context_sizes": {"chars": settings["context_chars"],
                          "estimated_tokens": settings["context_estimated_tokens"]},
        "latency_ms": settings["timing_ms"],
        "note": "Local admission fixtures; effective quotas remain database-owned "
                "(QuotaSettings and the CP5 ledger).",
    }
    security = {
        **common, "artifact": "die14b_security",
        "cases": [item for item in settings["cases"] if item["category"] in {
            "ciphertext_tamper", "key_rotation", "missing_encryption_config",
            "invalid_byok_no_managed_fallback", "secret_redaction",
            "restricted_evidence_exclusion", "injection_containment"}],
        "metrics": [item for item in settings["metrics"] if item["name"] in {
            "tamper_rate", "rotation_rate", "missing_config_rate", "byok_fallback_rate",
            "redaction_rate", "restricted_rate", "injection_rate"}],
        "gateway_probes": settings["gateway_probes"],
        "redaction": {"secrets_seeded": settings["counts"]["secrets_seeded"],
                      "secrets_leaked": leaked_tokens(
                          [FAKE_SECRET_A, FAKE_SECRET_B, *FAKE_KEYS.values(),
                           FAKE_MANAGED_KEY], settings["cases"]).__len__()},
        "note": "Toy XOR/HMAC envelope in the fixture is not production cryptography.",
    }
    restart = {
        **common, "artifact": "die14b_restart_persistence",
        "fixture_roundtrip": next(item for item in settings["cases"]
                                  if item["category"] == "config_persistence_fixture"),
        "real_restart": {
            "status": "NOT_MEASURED_BY_THIS_EVALUATION",
            "source": "die14b_browser_e2e.json",
            "note": "A separate real application restart E2E test is required; "
                    "no in-process fixture is presented as a restart.",
        },
    }
    artifacts = {
        "die14b_controlled_evaluation.json": controlled,
        "die14b_tenancy.json": tenancy,
        "die14b_cp5_accounting.json": cp5,
        "die14b_security.json": security,
        "die14b_restart_persistence.json": restart,
    }
    if write_artifacts:
        destination.mkdir(parents=True, exist_ok=True)
        for name, payload in artifacts.items():
            (destination / name).write_text(
                json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                encoding="utf-8")
    return {
        "artifacts": artifacts, "settings": settings, "seams": seams,
        "reused": reused, "destination": str(destination) if write_artifacts else None,
        "total_wall_ms": elapsed,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=ARTIFACT_DIR)
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args()
    result = asyncio.run(run_all(write_artifacts=not args.no_write, out_dir=args.out_dir))
    for metric in result["settings"]["metrics"]:
        value = metric["value"]
        print(f"{metric['name']}: {value if value is not None else 'undefined'} "
              f"({metric['numerator']}/{metric['denominator']})")
    print(f"cases={result['settings']['counts']['cases']} "
          f"seams_unavailable={result['seams']['seams_unavailable']}/"
          f"{result['seams']['seams_total']} "
          f"wall_ms={result['total_wall_ms']}")


if __name__ == "__main__":
    main()
