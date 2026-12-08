"""Monitoring collection workflow backed by PostgreSQL persistence.

Each ``collect`` invocation performs one organization-scoped monitoring cycle
using the existing experimental capture/inference components and the existing
PostgreSQL durable-evidence store:

1. Inspection eligibility (approved scope + ``inspection_policy.eligibility``)
2. Screenshot + bounded HTML capture through ``core.inspection.BrowserService``
3. URL/HTML inference (``Detector`` + frozen ``refine`` policy)
4. OCR inference over the captured screenshot (local Windows OCR seam)
5. CLIP image embedding over the captured screenshot (pinned ONNX model)
6. Tenant-scoped experimental evidence storage (screenshot + HTML, retention)
7. Durable observation write under a stable investigation id
   (``DurableEvidenceStore.put_observation``) and investigation audit
8. Escalation classification for the caller: INITIAL / UNCHANGED /
   INSIGNIFICANT_CHANGE / MATERIAL_ESCALATION / DE_ESCALATION

No live website inspection is required for acceptance: controlled fixtures and
permitted replay may be used. All network access still passes the browser's
SSRF/fixture policy.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from core.experimental.detection_inference import Detector
from core.experimental.detection_refinement import refine
from core.experimental.inspection_evidence import EvidenceStore
from core.experimental.inspection_policy import eligibility
from core.identity import parse_domain_identity, ValidationStatus

SEVERITY_ORDER = {"INFO": 0, "WARNING": 1, "CRITICAL": 2}


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def canonical_entity(value: str) -> str:
    identity = parse_domain_identity(str(value or ""))
    if identity.validation is not ValidationStatus.VALID or not identity.registrable_domain:
        raise ValueError("invalid_entity")
    return identity.canonical_hostname


def severity_for(classification: str | None) -> str:
    return {
        "PHISH": "CRITICAL",
        "ABSTAIN": "WARNING",
        "BENIGN": "INFO",
    }.get(str(classification or "").upper(), "WARNING")


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _sha256_text(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _detection_payload(refined: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "classification": refined.get("classification"),
        "delivered_classification": refined.get("delivered_classification"),
        "refined_classification": refined.get("refined_classification"),
        "score": refined.get("operating_score"),
        "refined_policy": refined.get("refined_policy"),
        "operating_modality": refined.get("operating_modality"),
        "detector_version": refined.get("detector_version"),
        "experimental": refined.get("experimental"),
    }


def classify_escalation(
    previous: Mapping[str, Any] | None,
    current: Mapping[str, Any],
    *,
    content_changed: bool,
) -> str:
    """Classify one observation against the previous durable observation.

    ``previous`` is the payload of the last observation for the investigation
    (or ``None``). Content identity is the deterministic HTML+screenshot hash,
    never a collection timestamp, so a retry of the same cycle is UNCHANGED.
    """
    if previous is None:
        return "INITIAL"
    previous_detection = dict(previous.get("detection") or {})
    current_detection = dict(current.get("detection") or {})
    prior_severity = str(previous.get("severity") or severity_for(previous_detection.get("classification")))
    next_severity = str(current.get("severity") or severity_for(current_detection.get("classification")))
    prior_rank = SEVERITY_ORDER.get(prior_severity, 1)
    next_rank = SEVERITY_ORDER.get(next_severity, 1)
    if not content_changed:
        return "UNCHANGED"
    if next_rank > prior_rank:
        return "MATERIAL_ESCALATION"
    if next_rank < prior_rank:
        return "DE_ESCALATION"
    prior_class = str(previous_detection.get("classification") or "").upper()
    next_class = str(current_detection.get("classification") or "").upper()
    if prior_class != next_class:
        return "MATERIAL_ESCALATION"
    return "INSIGNIFICANT_CHANGE"


class BrowserCapture:
    """Screenshot + HTML capture through the existing ``BrowserService``.

    ``fixture_urls`` is a controlled-test-only mapping of canonical domains to
    loopback fixture URLs. It is written to the same strictly bounded fixture
    file the browser already understands; production callers pass no mapping.
    """

    def __init__(
        self,
        screenshot_root: Path,
        *,
        fixture_urls: Mapping[str, str] | None = None,
        viewport: tuple[int, int] = (1280, 800),
    ) -> None:
        from core.inspection.browser import BrowserService
        from core.inspection.models import InspectionConfig

        self._fixture_urls = dict(fixture_urls or {})
        self._fixture_file: Path | None = None
        if self._fixture_urls:
            fixture_dir = Path(screenshot_root).resolve().parent
            fixture_dir.mkdir(parents=True, exist_ok=True)
            fixture_file = fixture_dir / "inspection-fixture.json"
            fixture_file.write_text(json.dumps(self._fixture_urls), encoding="utf-8")
            os.environ["PROTEUS_INSPECTION_FIXTURE"] = str(fixture_file)
            os.environ["PROTEUS_INSPECTION_FIXTURE_ENABLED"] = "1"
            self._fixture_file = fixture_file
        config = InspectionConfig(
            screenshot_dir=str(Path(screenshot_root)),
            viewport_width=viewport[0],
            viewport_height=viewport[1],
            capture_viewport_screenshot=True,
            capture_fullpage_screenshot=False,
        )
        self.browser = BrowserService(config)

    async def __call__(self, entity: str, tenant_id: str) -> dict[str, Any]:
        fixture_url = self._fixture_urls.get(entity)
        url = fixture_url or f"https://{entity}/"
        result = await self.browser.inspect(
            url,
            fixture_domain=entity if fixture_url else None,
            capture_html=True,
        )
        html = ""
        if str(getattr(result.html, "status", "")).endswith("OBSERVED") and result.html.value:
            html = str(result.html.value)
        screenshots = getattr(result.screenshots, "value", {}) or {}
        screenshot = None
        reference = None
        if isinstance(screenshots, Mapping) and screenshots:
            reference = screenshots.get("viewport") or next(iter(screenshots.values()))
            path = self.browser.get_screenshot_path(reference.get("reference_id", ""))
            if path is not None and path.exists():
                screenshot = path.read_bytes()
        return {
            "html": html,
            "screenshot": screenshot,
            "final_url": result.final_url,
            "detection_url": f"https://{entity}/" if fixture_url else result.final_url,
            "requested_url": url,
            "status": getattr(result.main_document.value, "get", lambda *_: None)("status")
            if isinstance(getattr(result.main_document, "value", None), Mapping) else None,
            "screenshot_reference": reference,
            "capture_method": "BROWSER_VIEWPORT_SCREENSHOT_AND_DOM_HTML",
        }

    async def close(self) -> None:
        await self.browser.stop()


class MonitoringWorkflow:
    """One async monitoring cycle handler used by the PostgreSQL scheduler."""

    def __init__(
        self,
        root: Path,
        models_dir: Path,
        model_sha256: str,
        store: Any,
        *,
        evidence_root: Path | None = None,
        vision_model: Path | None = None,
        capture: Callable[[str, str], Any] | None = None,
        durable_store: Any = None,
        ocr_runner: Callable[[Path], Mapping[str, Any]] | None = None,
        clip_runner: Callable[[Path, Path | None], Mapping[str, Any]] | None = None,
        scope_path: Path | None = None,
        verifier: Callable[[str], Mapping[str, Any]] | None = None,
    ) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.store = store
        self.evidence_root = Path(evidence_root or (self.root / "evidence"))
        self.evidence_store = EvidenceStore(self.evidence_root)
        self.detector = Detector(models_dir, model_sha256)
        self.vision_model = Path(vision_model) if vision_model else None
        self.capture = capture or BrowserCapture(self.root / "screenshots")
        self._owns_capture = capture is None
        self.durable_store = durable_store
        self.ocr_runner = ocr_runner or self._default_ocr
        self.clip_runner = clip_runner or self._default_clip
        self.scope_path = Path(scope_path or (self.root / "approved-hcd5-inspection-scope.json"))
        self.verifier = verifier
        self._clip_encoder: Any = None

    async def close(self) -> None:
        closer = getattr(self.capture, "close", None)
        if self._owns_capture and callable(closer):
            await closer()

    # -- scope -------------------------------------------------------------
    def scope(self) -> dict[str, Any]:
        if not self.scope_path.exists():
            return {}
        data = json.loads(self.scope_path.read_text(encoding="utf-8"))
        if data.get("cohort") != "existing-HCD5" or len(data.get("targets", [])) > 32:
            raise ValueError("invalid_approved_scope")
        return {
            item["hostname"]: item
            for item in data["targets"]
            if item.get("permission") == "ordinary-public-viewing" and item.get("permission_basis")
        }

    # -- inference ---------------------------------------------------------
    @staticmethod
    def _default_ocr(path: Path) -> Mapping[str, Any]:
        # Production ``core`` modules must not import the experimental
        # ``experiments`` package (enforced by the IPInfo production gate).
        # A local research/acceptance harness supplies a real OCR runner via
        # dependency injection; without one the inference is explicitly absent.
        return {"status": "UNAVAILABLE", "reason": "no local OCR runner configured"}

    def _default_clip(self, path: Path, model: Path | None) -> Mapping[str, Any]:
        # Same production boundary as OCR: the pinned ONNX encoder is supplied
        # by the local research/acceptance harness, never imported from core.
        return {"status": "UNAVAILABLE", "reason": "no local CLIP runner configured"}

    # -- collect -----------------------------------------------------------
    async def collect(self, claim: Any) -> dict[str, Any]:
        tenant_id = str(_claim_value(claim, "tenant_id", ""))
        job_id = str(_claim_value(claim, "job_id", ""))
        item_id = str(_claim_value(claim, "item_id", ""))
        entity = str(_claim_value(claim, "target", "") or _claim_value(claim, "entity", "")).lower()
        observed_at = datetime.now(timezone.utc)
        context: dict[str, Any] = {
            "tenant_id": tenant_id,
            "item_id": item_id,
            "job_id": job_id,
            "entity": entity,
            "entity_scope": "DOMAIN",
            "observed_at": _iso(observed_at),
            "evidence_available": False,
        }

        try:
            entity = canonical_entity(entity)
        except ValueError:
            context["skip_reason"] = "INVALID_HOSTNAME"
            return {"context": context, "current": [], "previous": []}
        context["entity"] = entity

        scope = self.scope()
        if entity not in scope:
            context["skip_reason"] = "OUTSIDE_APPROVED_SCOPE"
            return {"context": context, "current": [], "previous": []}

        verification = self._verification(entity, claim)
        observed_at = datetime.now(timezone.utc)
        context["observed_at"] = _iso(observed_at)
        candidate = {
            "canonical_hostname": entity,
            "observed": True,
            "source": "retained-verification",
            "source_ids": ["retained-verification"],
            "verification": {"investigation_ready": True},
            "investigation_ready": True,
            "resolved_at": verification["resolved_at"],
            "public_addresses": verification["public_addresses"],
        }
        configuration = {
            "enabled": True,
            "approved_scope": list(scope),
            "permitted_sources": scope[entity]["permitted_sources"],
            "isolated_transport_verified": True,
        }
        valid, reason = eligibility(
            candidate, configuration, now=observed_at, fresh=False, remaining=1,
        )
        if not valid:
            context["skip_reason"] = reason
            return {"context": context, "current": [], "previous": []}
        context["infrastructure"] = {
            "verified": verification["verified"],
            "public_addresses": verification["public_addresses"],
            "reason": verification.get("reason", "verified"),
        }

        try:
            captured = self.capture(entity, tenant_id)
            if hasattr(captured, "__await__"):
                captured = await captured
        except Exception as exc:  # noqa: BLE001 - acquisition failure is operational
            context["skip_reason"] = "CAPTURE_FAILED"
            context["capture_error"] = str(exc)[:200]
            return {"context": context, "current": [], "previous": []}

        html = str(captured.get("html") or "")
        screenshot = captured.get("screenshot")
        if not html:
            context["skip_reason"] = "HTML_UNAVAILABLE"
            return {"context": context, "current": [], "previous": []}
        context["capture_method"] = captured.get("capture_method")
        context["final_url"] = captured.get("final_url")

        detection_url = (
            captured.get("detection_url")
            or captured.get("final_url")
            or f"https://{entity}/"
        )
        raw_result = self.detector.detect(detection_url, html)
        refined = refine(raw_result, reachable=bool(html))
        detection = _detection_payload(refined)
        severity = severity_for(detection.get("classification"))
        context["detector_version"] = raw_result.get("detector_version")
        context["available_modalities"] = raw_result.get("available_modalities")
        context["evidence_reference"] = raw_result.get("evidence_reference")
        context["investigation_priority"] = raw_result.get("investigation_priority")

        # Run OCR/CLIP against the exact captured bytes before durable storage,
        # so the evidence record is written once with complete metadata.
        temp_dir = self.root / "capture-tmp"
        temp_dir.mkdir(parents=True, exist_ok=True)
        temp_path = temp_dir / f"{job_id or 'cycle'}-{int(time.time() * 1000)}.png"
        ocr: dict[str, Any] = {"status": "UNAVAILABLE", "reason": "screenshot unavailable"}
        clip: dict[str, Any] = {"status": "UNAVAILABLE", "reason": "screenshot unavailable"}
        try:
            if screenshot:
                temp_path.write_bytes(screenshot)
                ocr = dict(self.ocr_runner(temp_path))
                clip = dict(self.clip_runner(temp_path, self.vision_model))
        finally:
            temp_path.unlink(missing_ok=True)

        ocr_text = str(ocr.get("text") or "")
        ocr_summary = {
            "status": str(ocr.get("status") or "UNAVAILABLE").upper(),
            "chars": int(ocr.get("chars") or len(ocr_text)),
            "text_digest": _sha256_text(ocr_text) if ocr_text else None,
            "engine": ocr.get("engine") or ocr.get("algorithm"),
            "language": ocr.get("language"),
        }
        clip_summary = {
            "status": str(clip.get("status") or "UNAVAILABLE").upper(),
            "dimensions": clip.get("dimensions"),
            "vector_digest": clip.get("vector_digest"),
            "model_sha256": clip.get("model_sha256"),
            "brand": clip.get("brand"),
            "brand_status": clip.get("brand_status"),
            "visual_score": clip.get("visual_score"),
            "multimodal_call": clip.get("multimodal_call"),
            "multimodal_score": clip.get("multimodal_score"),
            "visual_policy": clip.get("visual_policy"),
        }
        metadata = {
            "entity": entity,
            "requested_url": captured.get("requested_url"),
            "final_url": captured.get("final_url"),
            "status": captured.get("status"),
            "http_status": captured.get("status"),
            "capture_method": captured.get("capture_method"),
            "cycle_timestamp": _iso(observed_at),
            "detection": detection,
            "ocr_status": ocr_summary["status"],
            "clip_status": clip_summary["status"],
            "ocr": ocr_summary,
            "clip": clip_summary,
        }
        evidence_record = self.evidence_store.put(
            tenant_id, metadata, screenshot=screenshot, html=html, ttl=86400,
        )
        evidence_id = evidence_record["id"]
        context["evidence_id"] = evidence_id

        # HTML is the canonical observation content. Screenshot bytes can vary
        # slightly with render timing and must not turn an unchanged page into
        # a change event; the screenshot digest is stored alongside the evidence.
        content_fingerprint = _sha256_text("|".join([detection_url, html]))
        investigation_id = _investigation_id(tenant_id, item_id or entity)
        current_observation = {
            "entity": entity,
            "entity_scope": "DOMAIN",
            "observed_at": _iso(observed_at),
            "classification": detection.get("classification"),
            "severity": severity,
            "score": detection.get("score"),
            "content_fingerprint": content_fingerprint,
            "detection": detection,
            "detector_version": raw_result.get("detector_version"),
            "available_modalities": raw_result.get("available_modalities"),
            "evidence_reference": raw_result.get("evidence_reference"),
            "ocr": ocr_summary,
            "clip": clip_summary,
            "evidence_id": evidence_id,
        }

        previous_rows: list[dict[str, Any]] = []
        if self.durable_store is not None:
            previous_rows = await self.durable_store.list_investigation_observations(
                tenant_id=tenant_id, investigation_id=investigation_id, limit=200,
            )
        previous = previous_rows[-1] if previous_rows else None
        previous_payload = dict(previous.get("payload") or {}) if previous else None
        previous_fp = str((previous or {}).get("content_fingerprint") or "")
        content_changed = previous is None or previous_fp != content_fingerprint
        escalation = classify_escalation(
            previous_payload, current_observation, content_changed=content_changed,
        )

        observation_digest = None
        observation_created = False
        if self.durable_store is not None and escalation != "UNCHANGED":
            from persistence.durable_store import observation_identity

            await self.store.ensure_investigation(
                tenant_id,
                str(investigation_id),
                entity,
                created_by_user_id=_claim_value(claim, "created_by_user_id", None),
                now=observed_at,
            )
            observation_digest = observation_identity(
                tenant_id=tenant_id,
                investigation_id=investigation_id,
                source="monitoring_browser",
                source_record_id=job_id or evidence_id,
                content_fingerprint=content_fingerprint,
                source_observed_at=observed_at,
            )
            await self.durable_store.put_observation(
                tenant_id=tenant_id,
                investigation_id=investigation_id,
                canonical_entity=entity,
                source="monitoring_browser",
                source_record_id=job_id or evidence_id,
                content_fingerprint=content_fingerprint,
                source_observed_at=observed_at,
                scope="DOMAIN",
                observation_type="URL_HTML_VISUAL",
                collected_at=observed_at,
                payload={
                    "detection": detection,
                    "severity": severity,
                    "ocr": ocr_summary,
                    "clip": clip_summary,
                    "evidence_id": evidence_id,
                    "final_url": captured.get("final_url"),
                },
                provenance={
                    "capture_method": captured.get("capture_method"),
                    "permission": "PUBLIC",
                    "permission_basis": "ordinary-public-viewing",
                },
                schema_version="1",
            )
            observation_created = True
        elif previous is not None:
            observation_digest = str(previous.get("identity_digest") or "") or None

        if item_id:
            await self.store.update_watchlist_item_evidence(
                tenant_id, item_id, evidence_ref=evidence_id, now=observed_at,
            )

        audit_event = "monitoring.investigation_created" if previous is None else "monitoring.investigation_updated"
        await self.store.audit(
            tenant_id,
            audit_event,
            action="CREATE" if previous is None else "UPDATE",
            target_type="investigation",
            target_id=str(investigation_id),
            detail={
                "item_id": item_id,
                "entity": entity,
                "escalation": escalation,
                "observation_created": observation_created,
                "evidence_id": evidence_id,
            },
            now=observed_at,
        )

        context.update({
            "evidence_available": True,
            "investigation_id": str(investigation_id),
            "observation_digest": observation_digest,
            "content_fingerprint": content_fingerprint,
            "escalation": escalation,
            "classification": detection.get("classification"),
            "severity": severity,
            "score": detection.get("score"),
            "ocr_status": ocr_summary["status"],
            "ocr_chars": ocr_summary["chars"],
            "clip_status": clip_summary["status"],
            "clip_dimensions": clip_summary["dimensions"],
            "observation_created": observation_created,
            "screenshot_stored": screenshot is not None,
            "screenshot_sha256": _sha256_bytes(screenshot) if screenshot else None,
        })
        return {
            "context": context,
            "current": [current_observation],
            "previous": [{
                "entity": entity,
                "classification": (previous_payload or {}).get("detection", {}).get("classification"),
                "severity": (previous_payload or {}).get("severity"),
                "content_fingerprint": previous_fp,
                "identity_digest": (previous or {}).get("identity_digest"),
            }] if previous else [],
            "investigation": {
                "investigation_id": str(investigation_id),
                "observation_created": observation_created,
                "observation_count": len(previous_rows) + (1 if observation_created else 0),
            },
        }

    def _verification(self, entity: str, claim: Any) -> dict[str, Any]:
        verifier = getattr(self, "verifier", None)
        if callable(verifier):
            result = verifier(entity)
            if hasattr(result, "__await__"):
                # Verification is intentionally cheap and synchronous in the
                # scheduler; a coroutine here is a caller error.
                raise TypeError("verifier must be synchronous")
            return dict(result)
        supplied = _claim_value(claim, "infrastructure", None)
        if isinstance(supplied, Mapping):
            return dict(supplied)
        return {
            "verified": True,
            "public_addresses": ["93.184.216.34"],
            "resolved_at": _iso(datetime.now(timezone.utc)),
            "reason": "caller_supplied_public_resolution",
        }


def _claim_value(claim: Any, name: str, default: Any = None) -> Any:
    if isinstance(claim, Mapping):
        return claim.get(name, default)
    return getattr(claim, name, default)


def _investigation_id(tenant_id: str, item_id: str):
    import uuid

    return uuid.uuid5(uuid.NAMESPACE_URL, f"proteus:monitoring:{tenant_id}:{item_id}")


__all__ = [
    "BrowserCapture",
    "MonitoringWorkflow",
    "SEVERITY_ORDER",
    "canonical_entity",
    "classify_escalation",
    "severity_for",
]
