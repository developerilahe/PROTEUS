"""Security invariants for DIE-08 references and visual inputs."""
from __future__ import annotations

import ast
import hashlib
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path

import pytest
from PIL import Image

from core.visual import (
    ReferenceProfile,
    ReferenceRegistry,
    VisualAnalyzer,
    VisualConfig,
    format_hash,
    dhash,
)
from core.visual import config as config_module
from core.visual import reference as reference_module

NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
VISUAL_DIR = Path(reference_module.__file__).resolve().parent


def _profile(brand: str, tenant: str, **kwargs) -> ReferenceProfile:
    return ReferenceProfile(brand_id=brand, tenant_id=tenant, **kwargs)


def test_reference_selection_is_tenant_scoped() -> None:
    registry = ReferenceRegistry()
    registry.add(_profile("bank", "tenant-a", version="1"))
    registry.add(_profile("bank", "tenant-b", version="2"))
    selected = registry.select("bank", "tenant-a")
    assert selected is not None and selected.version == "1"
    assert registry.select("bank", "tenant-b").version == "2"
    assert registry.select("bank", "tenant-c") is None
    assert registry.brands_for_tenant("tenant-a") == ("bank",)
    assert registry.brands_for_tenant("tenant-c") == ()


def test_reference_version_and_alias_selection_are_deterministic() -> None:
    registry = ReferenceRegistry()
    old = _profile("bank", "tenant", version="1", created_at="2026-01-01T00:00:00")
    new = _profile("bank", "tenant", version="2", created_at="2026-02-01T00:00:00")
    for profile in (new, old):
        registry.add(profile)
    assert registry.select("bank", "tenant") is new
    registry.add(_profile("other", "tenant", aliases=("bank-alias",)))
    assert registry.select("bank-alias", "tenant").brand_id == "other"
    assert registry.select("bank-alias", "other-tenant") is None


def test_reference_json_seam_is_deterministic_and_has_no_database() -> None:
    registry = ReferenceRegistry()
    registry.add(_profile(
        "bank", "tenant", official_domains=("https://www.bank.test/",),
        aliases=("banking",), source="test fixture", permission="internal",
        asset_hashes={"dhash": format_hash(bytes(256), "dhash")},
    ))
    text = registry.to_json()
    assert text == ReferenceRegistry.from_json(text).to_json()
    assert "bank.test" in text
    for source in VISUAL_DIR.glob("*.py"):
        tree = ast.parse(source.read_text(encoding="utf-8"))
        imported = {
            node.module or ""
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
        } | {
            alias.name for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        }
        assert not {"sqlalchemy", "psycopg", "alembic", "requests", "httpx"} & imported


def test_json_file_seam_is_explicit(tmp_path: Path) -> None:
    registry = ReferenceRegistry()
    registry.add(_profile("brand", "tenant"))
    path = tmp_path / "references.json"
    registry.to_file(path)
    assert ReferenceRegistry.from_file(path).select("brand", "tenant") is not None


def test_svg_is_rejected_without_rendering_or_execution() -> None:
    svg = (
        b'<?xml version="1.0"?>\n<svg xmlns="http://www.w3.org/2000/svg" '
        b'onload="alert(1)"><script>alert(2)</script></svg>'
    )
    config = VisualConfig(screenshot_hash=True, structural=True, ocr=True)
    analysis = VisualAnalyzer(config).analyze(
        screenshot_bytes=svg,
        reference=None,
        html=None,
        forms=None,
        redirects=None,
        canonical_url="",
        now=NOW,
    )
    assert analysis.screenshot_status == "BLOCKED"
    assert analysis.screenshot_sha256 is not None
    assert all(result.similarity is None for result in analysis.methods.values())
    assert any("Active SVG rejected" in item for item in analysis.uncertainty)


def test_no_similarity_from_untrusted_blank_or_error_inputs() -> None:
    image = Image.new("RGB", (24, 24), (0, 0, 0))
    buffer = BytesIO()
    image.save(buffer, format="PNG")
    reference = ReferenceProfile(
        brand_id="b", tenant_id="t",
        asset_hashes={"dhash": format_hash(dhash(image), "dhash")},
    )
    config = VisualConfig(screenshot_hash=True, structural=True, ocr=True, dom_similarity=True)
    for raw in (buffer.getvalue(), b"garbage", b""):
        analysis = VisualAnalyzer(config).analyze(
            screenshot_bytes=raw,
            reference=reference,
            html="<script>alert(1)</script>",
            forms=None,
            redirects=None,
            canonical_url="file:///C:/secret/page",
            now=NOW,
        )
        assert all(result.similarity is None for result in analysis.methods.values())


def test_analysis_does_not_expose_paths_or_fetch_remote_assets() -> None:
    image = Image.new("RGB", (40, 40), (20, 40, 60))
    buffer = BytesIO()
    image.save(buffer, format="PNG")
    config = VisualConfig(screenshot_hash=True, behavioral=True)
    reference = _profile(
        "brand", "tenant", official_domains=("brand.test",),
        source="local fixture", permission="internal",
    )
    analysis = VisualAnalyzer(config).analyze(
        screenshot_bytes=buffer.getvalue(),
        reference=reference,
        html="<img src='https://cdn.example.test/logo.png'>",
        forms=[{"action": "https://evil.test/login"}],
        redirects=[],
        canonical_url="https://evil.test/login?next=/private",
        now=NOW,
    )
    rendered = repr(analysis)
    assert "file://" not in rendered
    assert "C:\\" not in rendered
    assert "cdn.example.test/logo.png" not in rendered
    assert "next=/private" not in rendered
    assert analysis.reference_identity["tenant_id"] == "tenant"
    assert analysis.screenshot_source.startswith("caller-supplied bytes")


def test_image_bounds_restore_pillow_decompression_guard() -> None:
    from PIL import Image as PillowImage

    original = PillowImage.MAX_IMAGE_PIXELS
    image = Image.new("RGB", (16, 16), (1, 2, 3))
    buffer = BytesIO()
    image.save(buffer, format="PNG")
    analysis = VisualAnalyzer(VisualConfig(structural=True, max_pixels=100)).analyze(
        screenshot_bytes=buffer.getvalue(),
        reference=None,
        html=None,
        forms=None,
        redirects=None,
        canonical_url="",
        now=NOW,
    )
    assert analysis.screenshot_status == "BLOCKED"
    assert PillowImage.MAX_IMAGE_PIXELS == original


def test_config_bounds_are_validated() -> None:
    with pytest.raises(ValueError):
        VisualConfig(max_dom_bytes=0)
    with pytest.raises(ValueError):
        VisualConfig(max_ocr_chars=-1)
    assert VisualConfig.from_env({"PROTEUS_VISUAL_OCR": "1"}).ocr is True
    assert VisualConfig.from_env({}).ocr is False
    assert hashlib.sha256(b"x").hexdigest() != config_module.VisualConfig().fingerprint
