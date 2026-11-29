"""Local, opt-in visual analysis (DIE-08).

The analyzer compares only data supplied by the caller: screenshot bytes, an
explicitly selected reference profile, static HTML, and form/redirect evidence.
It performs no network access, no HTML/JS execution, no filesystem lookups and
no production scoring changes. A method reports OBSERVED only when a value was
genuinely computed; otherwise it reports UNAVAILABLE, BLOCKED or FAILED with
``similarity=None``.
"""
from __future__ import annotations

import hashlib
import threading
import warnings
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from io import BytesIO
from typing import Any, Callable, Mapping

from PIL import Image, ImageStat, UnidentifiedImageError

from .config import METHOD_FLAGS, VisualConfig
from .dom import (
    AMBIGUOUS,
    BLOCKED,
    OBSERVED,
    UNAVAILABLE,
    DestinationFeatures,
    FormFeatures,
    SIGNATURE_VERSION,
    destination_features,
    dom_signature,
    form_features,
)
from .hashing import ahash, dhash, normalized_similarity, parse_hash, phash
from .ocr import OBSERVED as OCR_OBSERVED
from .ocr import OcrEngine, OcrResult, UnavailableOcrEngine
from .reference import ReferenceProfile, normalize_domain

ENGINE_VERSION = "die08-visual-1"
FAILED = "FAILED"

ALGORITHMS: Mapping[str, tuple[str, str]] = {
    "screenshot_hash": ("screenshot-sha256", "1"),
    "structural": ("perceptual-hash-comparison", "1"),
    "logo": ("logo-dhash", "1"),
    "favicon": ("favicon-sha256", "1"),
    "ocr": ("injectable-ocr", "1"),
    "dom_similarity": ("dom-signature-sha256", SIGNATURE_VERSION),
    "behavioral": ("static-form-and-destination-semantics", "1"),
}

_ALLOWED_FORMATS = frozenset({"PNG", "JPEG", "WEBP", "GIF", "BMP"})
_SVG_MARKERS = (b"<svg", b"<!doctype svg")
_DECODE_LOCK = threading.Lock()


@dataclass(frozen=True)
class MethodResult:
    """One method's honest outcome, including algorithm identity and lineage."""

    method: str
    enabled: bool
    status: str
    algorithm: str
    version: str
    similarity: float | None = None
    details: Mapping[str, Any] = field(default_factory=dict)
    reason: str = ""


@dataclass(frozen=True)
class VisualAnalysis:
    """Deterministic result bundle for one analysis call."""

    methods: Mapping[str, MethodResult]
    screenshot_sha256: str | None
    screenshot_status: str
    screenshot_source: str
    reference_identity: Mapping[str, Any] | None
    reference_lineage: Mapping[str, Any] | None
    canonical_domain: str | None
    canonical_status: str
    form_features: FormFeatures
    destination_features: DestinationFeatures
    uncertainty: tuple[str, ...]
    generated_at: datetime
    config_fingerprint: str
    engine_version: str = ENGINE_VERSION


def _result(
    method: str,
    *,
    enabled: bool = True,
    status: str,
    reason: str = "",
    similarity: float | None = None,
    details: Mapping[str, Any] | None = None,
) -> MethodResult:
    algorithm, version = ALGORITHMS[method]
    return MethodResult(
        method=method,
        enabled=enabled,
        status=status,
        algorithm=algorithm,
        version=version,
        similarity=similarity,
        details=dict(details or {}),
        reason=reason,
    )


def _looks_like_svg(data: bytes) -> bool:
    head = data[:4096].lstrip().lower()
    if head.startswith(b"<?xml") and b"?>" in head:
        head = head[head.index(b"?>") + 2:].lstrip()
    return any(marker in head for marker in _SVG_MARKERS)


@contextmanager
def _decoding_guard(config: VisualConfig):
    """Serialize decode and enforce Pillow's decompression-bomb ceiling."""
    with _DECODE_LOCK:
        previous = Image.MAX_IMAGE_PIXELS
        Image.MAX_IMAGE_PIXELS = config.max_pixels
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", Image.DecompressionBombWarning)
                yield
        finally:
            Image.MAX_IMAGE_PIXELS = previous


def _blank(image: Image.Image) -> bool:
    stats = ImageStat.Stat(image)
    return max(stats.stddev) < 1.0


def _load_image(data: bytes | None, config: VisualConfig) -> tuple[Image.Image | None, str, str]:
    """Validate and decode an in-memory image; never touch a path or URL."""
    if data is None:
        return None, UNAVAILABLE, "Screenshot not supplied"
    if not isinstance(data, (bytes, bytearray)):
        return None, BLOCKED, "Screenshot must be supplied as bytes"
    raw = bytes(data)
    if not raw:
        return None, BLOCKED, "Screenshot is empty"
    if len(raw) > config.max_image_bytes:
        return None, BLOCKED, "Screenshot byte bound exceeded"
    if _looks_like_svg(raw):
        return None, BLOCKED, "Active SVG rejected; no SVG rendering or execution"
    try:
        with _decoding_guard(config):
            with Image.open(BytesIO(raw)) as probe:
                if probe.format not in _ALLOWED_FORMATS:
                    return None, BLOCKED, "Unsupported image format"
                width, height = probe.size
                if width > config.max_dimension or height > config.max_dimension:
                    return None, BLOCKED, "Image dimension bound exceeded"
                if width * height > config.max_pixels:
                    return None, BLOCKED, "Image pixel bound exceeded"
                probe.verify()
            with Image.open(BytesIO(raw)) as decoded:
                image = decoded.convert("RGB")
        if _blank(image):
            return None, "BLANK", "Blank or uniform image; no similarity computed"
        return image, OBSERVED, ""
    except (
        UnidentifiedImageError,
        Image.DecompressionBombError,
        Image.DecompressionBombWarning,
        OSError,
        ValueError,
        SyntaxError,
    ):
        return None, BLOCKED, "Image could not be safely decoded"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_digest(text: Any, algorithm: str) -> str | None:
    if not isinstance(text, str):
        return None
    prefix = algorithm + ":"
    if not text.startswith(prefix):
        return None
    value = text[len(prefix):].strip().lower()
    if len(value) != 64 or any(char not in "0123456789abcdef" for char in value):
        return None
    return value


class VisualAnalyzer:
    """Analyze caller-supplied inputs under explicit opt-in flags."""

    def __init__(
        self,
        config: VisualConfig,
        *,
        ocr_engine: OcrEngine | None = None,
    ) -> None:
        if not isinstance(config, VisualConfig):
            raise TypeError("config must be a VisualConfig")
        self.config = config
        self.ocr_engine: OcrEngine = ocr_engine or UnavailableOcrEngine()

    @staticmethod
    def _guarded(method: str, action: Callable[[], MethodResult]) -> MethodResult:
        try:
            return action()
        except Exception:
            return _result(method, status=FAILED, reason="Method computation failed")

    def analyze(
        self,
        *,
        screenshot_bytes: bytes | None,
        reference: ReferenceProfile | None,
        html: str | None,
        forms: Any,
        redirects: Any,
        canonical_url: str,
        now: datetime,
    ) -> VisualAnalysis:
        """Produce a deterministic, provenance-explicit visual analysis."""
        if not isinstance(now, datetime):
            raise TypeError("now must be a datetime")
        config = self.config
        uncertainty: list[str] = []
        methods: dict[str, MethodResult] = {
            name: _result(
                name,
                enabled=False,
                status=BLOCKED,
                reason="Disabled by configuration",
            )
            for name in METHOD_FLAGS
        }

        sha: str | None = None
        if screenshot_bytes is None:
            screenshot_status = UNAVAILABLE
            screenshot_reason = "Screenshot not supplied"
        elif not isinstance(screenshot_bytes, (bytes, bytearray)):
            screenshot_status = BLOCKED
            screenshot_reason = "Screenshot must be supplied as bytes"
        elif len(screenshot_bytes) > config.max_image_bytes:
            screenshot_status = BLOCKED
            screenshot_reason = "Screenshot byte bound exceeded"
        elif not screenshot_bytes:
            screenshot_status = BLOCKED
            screenshot_reason = "Screenshot is empty"
        else:
            sha = _sha256_hex(bytes(screenshot_bytes))
            screenshot_status = OBSERVED
        if sha is None:
            uncertainty.append(screenshot_reason)

        image, image_status, image_reason = _load_image(screenshot_bytes, config)
        if sha is not None:
            screenshot_status = image_status
        if image_status != OBSERVED:
            uncertainty.append(image_reason)
        usable_image = image is not None

        def image_unavailable(method: str) -> MethodResult:
            status = BLOCKED if image_status == BLOCKED else UNAVAILABLE
            return _result(method, status=status, reason=image_reason)

        asset = (lambda key: reference.asset_hashes.get(key) if reference else None)

        if config.screenshot_hash:
            def screenshot_hash() -> MethodResult:
                if not usable_image:
                    return image_unavailable("screenshot_hash")
                expected = _parse_digest(asset("screenshot_sha256"), "sha256")
                if expected is None or sha is None:
                    return _result(
                        "screenshot_hash", status=UNAVAILABLE,
                        reason="No reference screenshot SHA-256 asset",
                    )
                match = expected == sha
                return _result(
                    "screenshot_hash", status=OBSERVED,
                    similarity=1.0 if match else 0.0,
                    details={"exact_match": match},
                )
            methods["screenshot_hash"] = self._guarded("screenshot_hash", screenshot_hash)

        if config.structural:
            def structural() -> MethodResult:
                if not usable_image:
                    return image_unavailable("structural")
                for name, fn in (("dhash", dhash), ("ahash", ahash), ("phash", phash)):
                    raw = asset(name)
                    if raw is None:
                        continue
                    expected = parse_hash(raw, name)
                    if expected is None:
                        return _result(
                            "structural", status=UNAVAILABLE,
                            reason="Reference perceptual hash format invalid",
                        )
                    actual = fn(image, 16)
                    if len(actual) != len(expected):
                        return _result(
                            "structural", status=UNAVAILABLE,
                            reason="Reference perceptual hash length mismatch",
                        )
                    return _result(
                        "structural", status=OBSERVED,
                        similarity=normalized_similarity(actual, expected),
                        details={"algorithm_used": name, "bits": len(actual)},
                    )
                return _result(
                    "structural", status=UNAVAILABLE,
                    reason="No comparable reference perceptual hash",
                )
            methods["structural"] = self._guarded("structural", structural)

        if config.logo:
            methods["logo"] = _result(
                "logo", status=UNAVAILABLE,
                reason="No logo crop was supplied; object detection is not performed",
                details={"reference_asset_required": "logo_dhash"},
            )

        if config.favicon:
            methods["favicon"] = _result(
                "favicon", status=UNAVAILABLE,
                reason="Favicon bytes were not supplied; remote asset fetches are disabled",
                details={"reference_asset_required": "favicon_sha256"},
            )

        if config.ocr:
            def ocr() -> MethodResult:
                if not usable_image:
                    return image_unavailable("ocr")
                result: OcrResult = self.ocr_engine.extract(image, config.max_ocr_chars)
                details = {
                    "chars": result.chars,
                    "engine": result.algorithm,
                    "engine_version": result.version,
                }
                if result.status != OCR_OBSERVED or not result.text:
                    return _result(
                        "ocr", status=UNAVAILABLE,
                        reason=result.detail or "OCR backend returned no text",
                        details=details,
                    )
                details["text_digest"] = _sha256_hex(result.text.encode("utf-8"))
                expected = _parse_digest(asset("ocr_text_sha256"), "sha256")
                similarity = None
                if expected is not None:
                    similarity = 1.0 if expected == details["text_digest"] else 0.0
                    details["exact_match"] = expected == details["text_digest"]
                else:
                    details["comparison"] = "no reference OCR digest"
                return _result(
                    "ocr", status=OBSERVED,
                    reason="OCR text collected but not compared",
                    similarity=similarity, details=details,
                )
            methods["ocr"] = self._guarded("ocr", ocr)

        if config.dom_similarity:
            def dom_similarity_method() -> MethodResult:
                if not isinstance(html, str) or not html.strip():
                    return _result("dom_similarity", status=UNAVAILABLE, reason="HTML not supplied")
                if len(html.encode("utf-8")) > config.max_dom_bytes:
                    return _result("dom_similarity", status=BLOCKED, reason="HTML size bound exceeded")
                signature = dom_signature(html, max_bytes=config.max_dom_bytes)
                expected = asset("dom_signature")
                if not isinstance(expected, str) or not expected:
                    return _result(
                        "dom_similarity", status=UNAVAILABLE,
                        reason="No reference DOM signature",
                        details={"signature": signature},
                    )
                match = signature == expected
                return _result(
                    "dom_similarity", status=OBSERVED,
                    similarity=1.0 if match else 0.0,
                    details={"exact_match": match, "signature": signature},
                    reason="Exact normalized signature equality; not a graded distance",
                )
            methods["dom_similarity"] = self._guarded("dom_similarity", dom_similarity_method)

        empty_forms = FormFeatures(status=UNAVAILABLE, detail="Behavioral analysis disabled")
        empty_destinations = DestinationFeatures(status=UNAVAILABLE, detail="Behavioral analysis disabled")
        canonical_domain: str | None = None
        canonical_status = UNAVAILABLE
        canonical_details: dict[str, Any] = {}

        if config.behavioral:
            form_data = form_features(html, max_bytes=config.max_dom_bytes)
            official = reference.official_domains if reference else ()
            destination = destination_features(forms, redirects, official)
            canonical_domain = normalize_domain(canonical_url) if isinstance(canonical_url, str) else ""
            if not canonical_domain:
                canonical_status = UNAVAILABLE
                canonical_details["reason"] = "Canonical URL has no usable host"
            elif not reference or not reference.official_domains:
                canonical_status = UNAVAILABLE
                canonical_details["reason"] = "Reference has no official domains"
            else:
                canonical_status = OBSERVED
                official_set = set(reference.official_domains)
                canonical_details["canonical_off_domain"] = canonical_domain not in official_set
                canonical_domain = canonical_domain or None
            if destination.status == AMBIGUOUS:
                uncertainty.append("Destination classification is ambiguous")
            if destination.status == BLOCKED or form_data.status == BLOCKED:
                behavioral_status = BLOCKED
            elif form_data.status == UNAVAILABLE and destination.status == UNAVAILABLE:
                behavioral_status = UNAVAILABLE
            else:
                behavioral_status = OBSERVED
            methods["behavioral"] = _result(
                "behavioral", status=behavioral_status,
                reason=(
                    "Static signals only; not proof of credential harvesting"
                    if behavioral_status == OBSERVED else
                    "No conclusive behavioral evidence"
                ),
                details={
                    "form_status": form_data.status,
                    "form_count": form_data.form_count,
                    "credential_form_count": form_data.credential_form_count,
                    "otp_field_count": form_data.otp_field_count,
                    "payment_field_count": form_data.payment_field_count,
                    "destination_status": destination.status,
                    "off_domain_form_count": destination.off_domain_form_count,
                    "off_domain_redirect_count": destination.off_domain_redirect_count,
                    "ambiguous_form_count": destination.ambiguous_form_count,
                    "ambiguous_redirect_count": destination.ambiguous_redirect_count,
                    "canonical_status": canonical_status,
                    **canonical_details,
                },
            )
            form_data_used, destination_used = form_data, destination
        else:
            form_data_used, destination_used = empty_forms, empty_destinations

        if reference is None:
            uncertainty.append("Reference profile missing")
            identity = None
            lineage = None
        else:
            identity = {
                "brand_id": reference.brand_id,
                "tenant_id": reference.tenant_id,
                "version": reference.version,
            }
            lineage = {
                "source": reference.source,
                "permission": reference.permission,
                "created_at": reference.created_at,
                "official_domain_count": len(reference.official_domains),
                "alias_count": len(reference.aliases),
                "asset_keys": tuple(sorted(reference.asset_hashes)),
            }

        for name in METHOD_FLAGS:
            result = methods[name]
            if result.status != OBSERVED:
                uncertainty.append(f"{name}: {result.reason or result.status}")

        return VisualAnalysis(
            methods=methods,
            screenshot_sha256=sha,
            screenshot_status=screenshot_status,
            screenshot_source="caller-supplied bytes; no filesystem path or remote fetch",
            reference_identity=identity,
            reference_lineage=lineage,
            canonical_domain=canonical_domain,
            canonical_status=canonical_status,
            form_features=form_data_used,
            destination_features=destination_used,
            uncertainty=tuple(dict.fromkeys(item for item in uncertainty if item)),
            generated_at=now,
            config_fingerprint=config.fingerprint,
        )
