"""Deterministic tests for the local DIE-08 visual engine.

Run with ``python -m pytest tests/visual --confcutdir=tests/visual`` so the
legacy application conftest (database fixtures) is not loaded.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from io import BytesIO

import pytest
from PIL import Image

from core.visual import (
    BoundedFakeOcrEngine,
    UnavailableOcrEngine,
    VisualAnalyzer,
    VisualConfig,
    ahash,
    destination_features,
    dhash,
    dom_signature,
    form_features,
    format_hash,
    hamming,
    normalized_similarity,
    parse_hash,
    phash,
)
from core.visual.ocr import UNAVAILABLE
from core.visual.reference import ReferenceProfile

NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)


def _picture(width: int = 96, height: int = 80, *, colour: bool = True) -> Image.Image:
    """Deterministic non-uniform test image (no randomness, no files)."""
    image = Image.new("RGB", (width, height))
    image.putdata([
        ((x * 7 + y * 13) % 256, (x * 3 + y * 11) % 256, (x * 5 + y * 17) % 256)
        if colour else ((x * 7 + y * 13) % 256,) * 3
        for y in range(height)
        for x in range(width)
    ])
    return image


def _png(image: Image.Image) -> bytes:
    buffer = BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def _jpeg(image: Image.Image, quality: int = 22) -> bytes:
    buffer = BytesIO()
    image.save(buffer, format="JPEG", quality=quality)
    return buffer.getvalue()


def _analyze(config: VisualConfig, **overrides) -> object:
    arguments = dict(
        screenshot_bytes=None,
        reference=None,
        html=None,
        forms=None,
        redirects=None,
        canonical_url="",
        now=NOW,
    )
    arguments.update(overrides)
    return VisualAnalyzer(config).analyze(**arguments)


def test_hashes_are_deterministic_and_fixed_width() -> None:
    image = _picture()
    for fn in (dhash, ahash, phash):
        first = fn(image)
        assert first == fn(image.copy())
        assert len(first) == 16 * 16
        assert set(first) <= {0, 1}
    assert dhash(image, hash_size=8) != dhash(image, hash_size=16)
    with pytest.raises(ValueError):
        dhash(image, hash_size=1)


def test_hashes_survive_resize_compression_and_colour_conversion() -> None:
    base = _picture(128, 128)
    variants = [
        base.resize((80, 80), Image.Resampling.LANCZOS),
        base.convert("L").convert("RGB"),
    ]
    for fn in (dhash, ahash, phash):
        expected = fn(base)
        assert normalized_similarity(expected, fn(variants[0])) >= 0.70
        assert normalized_similarity(expected, fn(variants[1])) >= 0.70
    jpeg = Image.open(BytesIO(_jpeg(base)))
    assert normalized_similarity(dhash(base), dhash(jpeg)) >= 0.70
    assert normalized_similarity(phash(base), phash(jpeg)) >= 0.70


def test_hamming_and_normalized_similarity_formula() -> None:
    bits = bytes(1 if index % 2 else 0 for index in range(256))
    inverted = bytes(1 - bit for bit in bits)
    assert hamming(bits, bits) == 0
    assert hamming(bits, inverted) == 256
    assert hamming(bits, bits[:255]) == 1
    assert normalized_similarity(bits, bits) == 1.0
    assert normalized_similarity(bits, inverted) == 0.0
    assert normalized_similarity(bits, bits[:-1]) == pytest.approx(255 / 256)
    assert normalized_similarity(b"", b"") == 1.0
    assert normalized_similarity(b"", b"\x01") == 0.0


def test_hash_text_format_roundtrip() -> None:
    bits = dhash(_picture())
    encoded = format_hash(bits, "dhash")
    assert encoded.startswith("dhash-1:")
    assert parse_hash(encoded, "dhash") == bits
    assert parse_hash(encoded, "phash") is None
    assert parse_hash("dhash-1:zz", "dhash") is None


def test_ocr_unavailable_default_and_bounded_fake() -> None:
    engine = UnavailableOcrEngine()
    result = engine.extract(_picture(), 100)
    assert result.status == UNAVAILABLE
    assert result.text is None
    assert result.chars == 0
    fake = BoundedFakeOcrEngine("  Sign   in\n now ", max_calls=1)
    observed = fake.extract(_picture(), 12)
    assert observed.status == "OBSERVED"
    assert observed.text == "Sign in now"
    assert observed.chars == 11
    assert fake.extract(_picture(), 12).status == UNAVAILABLE


def test_default_config_blocks_every_method_without_fabricating_scores() -> None:
    config = VisualConfig()
    assert not any((
        config.screenshot_hash, config.structural, config.logo, config.favicon,
        config.ocr, config.dom_similarity, config.behavioral,
    ))
    analysis = _analyze(config, screenshot_bytes=_png(_picture()))
    assert len(analysis.methods) == 7
    assert all(result.status == "BLOCKED" for result in analysis.methods.values())
    assert all(not result.enabled for result in analysis.methods.values())
    assert all(result.similarity is None for result in analysis.methods.values())
    assert analysis.screenshot_sha256 is not None
    assert analysis.generated_at == NOW


def test_missing_screenshot_and_reference_never_produce_similarity() -> None:
    config = VisualConfig(
        screenshot_hash=True, structural=True, ocr=True, dom_similarity=True,
        behavioral=True, logo=True, favicon=True,
    )
    analysis = _analyze(config)
    assert analysis.screenshot_sha256 is None
    assert analysis.screenshot_status == "UNAVAILABLE"
    assert all(result.similarity is None for result in analysis.methods.values())
    assert "Reference profile missing" in analysis.uncertainty


def test_exact_screenshot_hash_and_structural_comparison() -> None:
    image = _picture(120, 90)
    raw = _png(image)
    digest = hashlib.sha256(raw).hexdigest()
    reference = ReferenceProfile(
        brand_id="brand", tenant_id="tenant",
        asset_hashes={
            "screenshot_sha256": "sha256:" + digest,
            "dhash": format_hash(dhash(image), "dhash"),
        },
    )
    config = VisualConfig(screenshot_hash=True, structural=True)
    variant = _png(image.resize((90, 70), Image.Resampling.LANCZOS))
    analysis = _analyze(config, screenshot_bytes=variant, reference=reference)
    assert analysis.methods["screenshot_hash"].status == "OBSERVED"
    assert analysis.methods["screenshot_hash"].similarity == 0.0
    assert analysis.methods["structural"].status == "OBSERVED"
    assert analysis.methods["structural"].similarity >= 0.70
    assert analysis.methods["structural"].details["algorithm_used"] == "dhash"
    assert analysis.screenshot_sha256 == hashlib.sha256(variant).hexdigest()


def test_blank_error_and_oversized_images_are_rejected_without_scores() -> None:
    blank = _png(Image.new("RGB", (32, 32), (12, 12, 12)))
    config = VisualConfig(screenshot_hash=True, structural=True, ocr=True)
    for raw, expected_status in (
        (blank, "BLANK"),
        (b"not an image", "BLOCKED"),
        (_png(_picture(16, 16)), "BLOCKED"),
    ):
        settings = config
        if raw == _png(_picture(16, 16)):
            settings = VisualConfig(screenshot_hash=True, structural=True, max_image_bytes=10)
        analysis = _analyze(settings, screenshot_bytes=raw)
        assert analysis.screenshot_status == expected_status
        assert all(result.similarity is None for result in analysis.methods.values())

    bounded = VisualConfig(structural=True, max_dimension=8)
    assert _analyze(bounded, screenshot_bytes=_png(_picture(16, 16))).screenshot_status == "BLOCKED"
    pixels = VisualConfig(structural=True, max_pixels=100)
    assert _analyze(pixels, screenshot_bytes=_png(_picture(16, 16))).screenshot_status == "BLOCKED"


def test_dom_signature_normalizes_volatile_values_only() -> None:
    stable = (
        "<html><body><form data-csrf='abc' data-nonce='99' "
        "action='https://example.test/login' method='post'>"
        "<input name='username'><input type='password' name='pass'>"
        "</form><span class='ts-1699999999'>Sign in</span></body></html>"
    )
    noisy = (
        stable.replace("data-csrf='abc'", "data-csrf='zzz'")
        .replace("data-nonce='99'", "data-nonce='42'")
        .replace("ts-1699999999", "ts-1700000000")
    )
    assert dom_signature(stable) == dom_signature(noisy)
    assert dom_signature(stable).startswith("dom-sig-1:")
    assert dom_signature(stable) != dom_signature(stable.replace("username", "email"))
    with pytest.raises(ValueError):
        dom_signature(stable, max_bytes=10)


def test_form_features_are_static_counts() -> None:
    html = (
        "<form action='/login'><input name='user'>"
        "<input type='password' autocomplete='current-password'>"
        "<input name='otp' autocomplete='one-time-code'>"
        "<input type='hidden' name='csrf' value='abc'>"
        "<input autocomplete='cc-number'></form>"
    )
    features = form_features(html)
    assert features.status == "OBSERVED"
    assert features.form_count == 1
    assert features.credential_form_count == 1
    assert features.otp_field_count == 1
    assert features.payment_field_count == 1
    assert features.hidden_field_count == 1
    assert features.missing_action_count == 0
    assert form_features(None).status == "UNAVAILABLE"


def test_destination_features_distinguish_observed_from_ambiguous() -> None:
    official = ("https://bank.test/",)
    forms = [
        {"action": "https://evil.test/login", "destination_domain": "evil.test"},
        {"action": "/login"},
    ]
    redirects = [{"to_url": "https://cdn.other.test/x"}]
    result = destination_features(forms, redirects, official)
    assert result.status == "OBSERVED"
    assert result.off_domain_form_count == 1
    assert result.off_domain_redirect_count == 1
    assert result.ambiguous_form_count == 1
    assert result.observed_domains == ("cdn.other.test", "evil.test")
    assert destination_features([], [], official).status == "UNAVAILABLE"
    ambiguous = destination_features([{"action": "/local"}], [], official)
    assert ambiguous.status == "AMBIGUOUS"
    assert destination_features(
        [{"status": "unavailable", "value": None}], None, official
    ).unavailable_count == 1


def test_behavioral_method_has_no_similarity_and_respects_catalogue() -> None:
    html = "<form action='https://evil.test/login'><input type='password' name='pass'></form>"
    config = VisualConfig(behavioral=True, dom_similarity=True)
    reference = ReferenceProfile(
        brand_id="bank", tenant_id="tenant", official_domains=("bank.test",)
    )
    analysis = _analyze(
        config,
        html=html,
        forms=[{"action": "https://evil.test/login", "destination_domain": "evil.test"}],
        redirects=[],
        canonical_url="https://evil.test/login?q=1",
        reference=reference,
    )
    behavioral = analysis.methods["behavioral"]
    assert behavioral.status == "OBSERVED"
    assert behavioral.similarity is None
    assert behavioral.details["off_domain_form_count"] == 1
    assert behavioral.details["canonical_off_domain"] is True
    assert analysis.canonical_domain == "evil.test"
    assert analysis.destination_features.status == "OBSERVED"
    assert analysis.methods["dom_similarity"].status == "UNAVAILABLE"
    assert all(
        result.similarity is None or result.status == "OBSERVED"
        for result in analysis.methods.values()
    )


def test_analysis_is_deterministic_for_identical_inputs() -> None:
    raw = _png(_picture())
    config = VisualConfig(screenshot_hash=True, structural=True, behavioral=True)
    reference = ReferenceProfile(brand_id="b", tenant_id="t", asset_hashes={
        "screenshot_sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
        "phash": format_hash(phash(_picture()), "phash"),
    })
    first = _analyze(config, screenshot_bytes=raw, reference=reference, html="<p>x</p>")
    second = _analyze(config, screenshot_bytes=raw, reference=reference, html="<p>x</p>")
    assert first == second
