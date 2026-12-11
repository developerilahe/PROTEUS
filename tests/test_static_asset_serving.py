"""DEMO-FINAL regression: the built SPA shell must never reference assets the
backend cannot serve as assets. A base-path regression shipped an index.html
whose script src pointed at /assets/... while only /static was mounted, so
the SPA fallback returned HTML for the JS bundle and every hosted page was
blank. These tests pin the serving contract, not the bundle filename."""
from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient

import app as app_module

STATIC_DIR = Path(app_module.STATIC_DIR)
INDEX = STATIC_DIR / "index.html"


def _asset_refs() -> list[str]:
    html = INDEX.read_text(encoding="utf-8")
    refs = re.findall(r'(?:src|href)="(/[^"]+\.(?:js|css))"', html)
    return sorted(set(refs))


def test_index_references_real_asset_files() -> None:
    refs = _asset_refs()
    assert refs, "built index.html must reference at least one JS/CSS asset"
    for ref in refs:
        rel = ref.lstrip("/")
        if rel.startswith(("static/", "assets/")):
            rel = rel.split("/", 1)[1]
        candidates = [STATIC_DIR / rel, STATIC_DIR / "assets" / rel]
        assert any(p.is_file() for p in candidates), f"{ref} has no file under static/"


def test_referenced_assets_are_served_as_assets_not_html() -> None:
    client = TestClient(app_module.app)
    for ref in _asset_refs():
        resp = client.get(ref)
        assert resp.status_code == 200, f"{ref} -> {resp.status_code}"
        ctype = resp.headers.get("content-type", "")
        assert "text/html" not in ctype, f"{ref} served as HTML (SPA fallback): {ctype}"
        assert not resp.content.lstrip().lower().startswith(b"<!doctype"), ref


def test_missing_asset_path_is_404_not_spa_html() -> None:
    client = TestClient(app_module.app)
    resp = client.get("/assets/definitely-missing-bundle.js")
    assert resp.status_code == 404
    assert "text/html" not in resp.headers.get("content-type", "")


def test_canonical_build_uses_static_base() -> None:
    """The /static/ base must come from the normal build command, not a
    one-off manual flag (DEMO-01 permanence requirement)."""
    import json

    pkg = json.loads((Path(app_module.__file__).resolve().parent / "frontend" / "package.json").read_text(encoding="utf-8"))
    assert "--base=/static/" in pkg["scripts"]["build"]
