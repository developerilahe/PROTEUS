"""REL-01: frontend dossier/cluster contract tests against the current architecture.

Replaces the retired static/app.js monolith contract (deleted in 8c5cc30c
when the build moved to hashed Vite bundles). Assertions now target:
- the entry bundle actually referenced by static/index.html (exists, built),
- the per-finding impact separation in the React dossier source,
- synthetic-evidence disclosure in the dossier,
- relationship/cluster rendering in the workbench source.
Behavioral coverage of the current UI lives in the frontend suite
(`npm test`, 218 tests); these pytest checks guard the served bundle.
"""
from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
INDEX_HTML = REPO / "static" / "index.html"
DOSSIER_SOURCE = REPO / "frontend" / "src" / "components" / "workbench" / "DossierPane.tsx"
WORKBENCH_SOURCE = REPO / "frontend" / "src" / "components" / "ProteusWorkbench.tsx"


def _entry_bundle() -> Path:
    html = INDEX_HTML.read_text(encoding="utf-8")
    match = re.search(r'src="/static/(assets/[^"]+\.js)"', html)
    assert match, "static/index.html must reference a built JS entry bundle"
    return REPO / "static" / match.group(1)


def test_entry_bundle_referenced_by_index_html_exists():
    bundle = _entry_bundle()
    assert bundle.is_file()
    assert bundle.stat().st_size > 100_000


def test_dossier_per_finding_impact_separation_in_source_and_bundle():
    source = DOSSIER_SOURCE.read_text(encoding="utf-8")
    # Per-finding impact is read from the active finding, not scan aggregate.
    assert "activeFinding.business_impact" in source
    assert "Impact assessment not calculated for this finding." in source
    assert "harm_categories" in source
    bundle = _entry_bundle().read_text(encoding="utf-8", errors="replace")
    assert "Impact assessment not calculated for this finding." in bundle
    assert "harm_categories" in bundle


def test_dossier_synthetic_disclosure_in_source_and_bundle():
    source = DOSSIER_SOURCE.read_text(encoding="utf-8")
    assert "Synthetic fixture evidence" in source
    assert "synthetic fixture sources, not live collection" in source
    bundle = _entry_bundle().read_text(encoding="utf-8", errors="replace")
    assert "Synthetic fixture evidence" in bundle


def test_cluster_relationship_rendering_in_workbench():
    source = WORKBENCH_SOURCE.read_text(encoding="utf-8")
    # Relationship level is rendered from cluster data (association semantics
    # preserved from backend; no ownership assertion introduced here).
    assert "relationship_level" in source
    assert "c.relationship_level" in source


def test_no_legacy_app_js_contract_remains():
    assert not (REPO / "static" / "app.js").exists()
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert "/static/app.js" not in html
