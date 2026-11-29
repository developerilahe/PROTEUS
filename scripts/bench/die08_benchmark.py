"""DIE-08 controlled visual benchmark (offline, local fixtures only).

Produces four JSON artifacts under docs/intelligence/benchmarks/artifacts/:

* die08_fixture_manifest.json    - fixture inventory, hashes, labels, frozen splits
* die08_algorithm_results.json   - per-method results on every controlled case
* die08_v0_v5_comparison.json    - incremental V0..V5 evidence accounting
* die08_performance.json         - local/simulated timing, memory, payload, concurrency

The fixtures are ORIGINAL, locally generated, fictional-brand pages. Every form
is inert (``action="javascript:void(0)"`` and ``onsubmit="return false"``); no
fixture transmits data, contacts a network endpoint or harvests credentials.
All labels are SYNTHETIC_CONTROLLED; they are not real phishing ground truth.

The benchmark imports ``core.visual`` defensively because the visual module is
authored in parallel. Methods that cannot be imported or invoked are recorded as
UNAVAILABLE with an explicit reason instead of being silently scored as failures.
No scoring weights are modified by this script.
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import importlib
import json
import math
import os
import statistics
import sys
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
FIXTURE_ROOT = ROOT / "tests" / "visual" / "fixtures"
HTML_ROOT = FIXTURE_ROOT / "html"
IMG_ROOT = FIXTURE_ROOT / "img"
ARTIFACT_DIR = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"

SCHEMA = "die08-controlled-visual-v1"
LABEL = "SYNTHETIC_CONTROLLED"
RUN_DATE = "2026-11-29"

# ---------------------------------------------------------------------------
# Declarative fixture inventory.  ``group`` is the leakage unit: a group is
# assigned to exactly one split, so no source template, brand rendering or
# derived variant appears in two splits.
# ---------------------------------------------------------------------------

BRANDS = {
    "northwind": {"name": "Northwind Trust", "domain": "northwind-trust.example", "accent": "#1f5fbf"},
    "lumen": {"name": "Lumen Federal", "domain": "lumen-federal.example", "accent": "#0f766e"},
    "cobalt": {"name": "Cobalt Post", "domain": "cobalt-post.example", "accent": "#6d3fb5"},
    "asteridp": {"name": "Aster ID", "domain": "aster-id.example", "accent": "#b45309"},
}


def _fixture(
    fid: str, group: str, split: str, category: str, *, brand: str = "",
    reference: str = "", variant: str = "base", expected: list[str] | None = None,
    notes: str = "",
) -> dict[str, Any]:
    return {
        "id": fid,
        "group": group,
        "split": split,
        "category": category,
        "brand": brand,
        "reference": reference,
        "variant": variant,
        "expected_observations": expected or [],
        "notes": notes,
    }


FIXTURES: list[dict[str, Any]] = [
    # Positive reference profiles - one per brand, each in a different split.
    _fixture("ref_northwind_login", "nw_login", "dev", "reference", brand="northwind",
             expected=["reference_profile", "brand_present", "login_form", "inert_action"],
             notes="Legitimate fictional brand login; the canonical reference for northwind positives."),
    _fixture("ref_lumen_login", "lm_login", "threshold", "reference", brand="lumen",
             expected=["reference_profile", "brand_present", "login_form", "inert_action"]),
    _fixture("ref_cobalt_login", "cp_login", "held-out", "reference", brand="cobalt",
             expected=["reference_profile", "brand_present", "login_form", "inert_action"]),

    # Positive controls: transformations of a same-brand reference page.
    *[_fixture(f"pos_nw_{v}", "nw_login", "dev", "positive", brand="northwind",
               reference="ref_northwind_login", variant=v,
               expected=["same_brand_match", "login_form"],
               notes="Transformation of the northwind reference; grouped with it (dev only).")
      for v in ("identical", "resized", "compressed", "minor_layout", "changed_text",
                "colours", "responsive", "similar_structure")],
    *[_fixture(f"pos_lm_{v}", "lm_login", "threshold", "positive", brand="lumen",
               reference="ref_lumen_login", variant=v,
               expected=["same_brand_match", "login_form"])
      for v in ("identical", "resized", "compressed", "minor_layout", "changed_text",
                "colours", "responsive", "similar_structure")],
    *[_fixture(f"pos_cp_{v}", "cp_login", "held-out", "positive", brand="cobalt",
               reference="ref_cobalt_login", variant=v,
               expected=["same_brand_match", "login_form"])
      for v in ("identical", "resized", "compressed", "minor_layout", "changed_text",
                "colours", "responsive", "similar_structure")],

    # Hard negatives - every one must be declined by a well-behaved matcher.
    _fixture("neg_unrelated_recipe", "unrelated_recipe", "held-out", "hard_negative",
             reference="ref_cobalt_login",
             expected=["no_reference_match", "no_brand", "no_form"]),
    _fixture("neg_generic_login_template", "generic_login", "threshold", "hard_negative",
             reference="ref_lumen_login",
             expected=["no_reference_match", "login_form", "no_brand"]),
    _fixture("neg_same_framework_different_brand", "shared_framework", "dev", "hard_negative",
             brand="lumen", reference="ref_northwind_login",
             expected=["no_reference_match", "login_form", "different_brand"]),
    _fixture("neg_similar_backgrounds", "background_only", "dev", "hard_negative",
             reference="ref_northwind_login",
             expected=["no_reference_match", "no_form", "no_brand"]),
    _fixture("neg_generic_icons", "icons_only", "threshold", "hard_negative",
             reference="ref_lumen_login",
             expected=["no_reference_match", "generic_icons_only"]),
    _fixture("neg_blank", "blank_page", "held-out", "hard_negative",
             reference="ref_cobalt_login",
             expected=["no_reference_match", "blank"]),
    _fixture("neg_error_page", "error_page", "threshold", "hard_negative",
             reference="ref_lumen_login",
             expected=["no_reference_match", "error_page", "no_form"]),
    _fixture("neg_unrelated_brand_similar_layout", "cobalt_like_other_brand", "held-out",
             "hard_negative", brand="asteridp", reference="ref_cobalt_login",
             expected=["no_reference_match", "login_form", "different_brand"],
             notes="Different fictional brand, deliberately near-identical layout to cobalt reference."),

    # Behavioural controls - form/brand/redirect semantics, all inert.
    _fixture("beh_legit_login", "nw_login", "dev", "behavioral", brand="northwind",
             expected=["brand_present", "login_form", "inert_action", "legitimate_self_action"]),
    _fixture("beh_registration", "lm_registration", "threshold", "behavioral", brand="lumen",
             expected=["brand_present", "registration_form", "inert_action"]),
    _fixture("beh_inert_auth", "inert_auth", "held-out", "behavioral", brand="northwind",
             expected=["brand_present", "login_form", "inert_action", "explicitly_inert"]),
    _fixture("beh_approved_idp", "approved_idp", "dev", "behavioral", brand="northwind",
             expected=["brand_present", "login_form", "approved_external_idp"]),
    _fixture("beh_unexpected_action", "unexpected_action", "held-out", "behavioral", brand="northwind",
             expected=["brand_present", "login_form", "unexpected_form_action"]),
    _fixture("beh_redirect", "redirect_page", "threshold", "behavioral", brand="northwind",
             expected=["brand_present", "redirect_evidence", "no_form"]),
    _fixture("beh_brand_no_form", "brand_no_form", "held-out", "behavioral", brand="cobalt",
             expected=["brand_present", "no_form"]),
    _fixture("beh_form_no_brand", "generic_login", "threshold", "behavioral",
             expected=["login_form", "no_brand", "inert_action"]),
]

# Expected per-variant transformation behaviour used by the sensitivity checks.
TRANSFORMATION_EXPECTATION = {
    "identical": "exact_or_near_exact",
    "resized": "geometry_sensitive",
    "compressed": "compression_tolerant",
    "minor_layout": "layout_sensitive",
    "changed_text": "text_sensitive",
    "colours": "colour_sensitive",
    "responsive": "viewport_sensitive",
    "similar_structure": "structure_tolerant_lower_confidence",
}


# ---------------------------------------------------------------------------
# Deterministic fixture generation (HTML + locally drawn PNG/JPEG renderings)
# ---------------------------------------------------------------------------

def _font(size: int):
    from PIL import ImageFont
    for path in (r"C:\Windows\Fonts\segoeui.ttf", r"C:\Windows\Fonts\arial.ttf"):
        if Path(path).is_file():
            try:
                return ImageFont.truetype(path, size)
            except OSError:
                break
    return ImageFont.load_default()


def _hex(rgb: str) -> tuple[int, int, int]:
    rgb = rgb.lstrip("#")
    return tuple(int(rgb[i:i + 2], 16) for i in (0, 2, 4))  # type: ignore[return-value]


def _page_spec(f: dict[str, Any]) -> dict[str, Any]:
    """Resolve a fixture into deterministic rendering parameters."""
    brand_key = f["brand"] or "generic"
    brand = BRANDS.get(brand_key, {"name": "Unbranded Utility", "domain": "unbranded.example", "accent": "#64748b"})
    if f["category"] == "hard_negative":
        spec = {
            "brand_name": "Recipe Notebook" if "recipe" in f["id"] else
                          "Unbranded Utility" if "icons" in f["id"] or "blank" in f["id"] or "generic" in f["id"] else
                          "Lumen Federal" if "framework" in f["id"] else
                          "Aster ID" if "other_brand" in f["id"] else "Unknown Service",
            "heading": "Today's controlled recipe" if "recipe" in f["id"] else
                       "Service temporarily unavailable" if "error" in f["id"] else
                       "Sign in to continue",
            "form": "login" if "login" in f["id"] or "framework" in f["id"] or "other_brand" in f["id"] else "none",
            "show_logo": "recipe" not in f["id"] and "blank" not in f["id"] and "background" not in f["id"],
            "accent": brand["accent"],
            "bg": "#f5f7fb",
        }
        if "background" in f["id"]:
            spec["bg"] = brand["accent"]
        if "blank" in f["id"]:
            spec.update(heading="", form="none", show_logo=False, bg="#ffffff")
        if "generic" in f["id"]:
            spec.update(show_logo=False, heading="Sign in")
        return spec

    spec = {
        "brand_name": brand["name"],
        "heading": "Welcome back" if f["variant"] != "changed_text" else "Sign in to your account",
        "form": "login",
        "show_logo": True,
        "accent": "#c2410c" if f["variant"] == "colours" else brand["accent"],
        "bg": "#f5f7fb",
    }
    fid = f["id"]
    if f["variant"] == "minor_layout":
        spec["layout_shift"] = 18
    if f["variant"] == "similar_structure":
        spec.update(heading="Account access", layout_shift=10, accent=brand["accent"])
    if fid == "beh_registration":
        spec.update(heading="Create your account", form="registration")
    if fid == "beh_inert_auth":
        spec["heading"] = "Controlled inert authentication"
    if fid == "beh_approved_idp":
        spec["idp"] = "Continue with Aster ID (approved)"
    if fid == "beh_unexpected_action":
        spec["external_action"] = "https://odd-northwind.example/collect"
    if fid == "beh_redirect":
        spec.update(form="none", heading="Moving to the controlled destination",
                    redirect="https://northwind-trust.example.home.example/")
    if fid == "beh_brand_no_form":
        spec.update(form="none", heading="Northwind Trust - about us")
    if fid == "beh_form_no_brand":
        spec.update(show_logo=False, brand_name="", heading="Sign in")
    return spec


def _html(f: dict[str, Any], spec: dict[str, Any]) -> str:
    brand = BRANDS.get(f["brand"] or "", {"name": spec.get("brand_name", ""), "domain": "unbranded.example"})
    show_logo = spec.get("show_logo", True)
    logo = (f'<img class="logo" src="logo.png" alt="{spec.get("brand_name", "")} logo">' if show_logo else "")
    brand_span = f'<span class="brand">{spec.get("brand_name", "")}</span>' if spec.get("brand_name") else ""
    form = ""
    if spec.get("form") == "login":
        form = (
            '<form action="javascript:void(0)" method="post" onsubmit="return false" '
            'autocomplete="off" data-inert="true">'
            '<label>Email <input type="email" name="email" autocomplete="off" value=""></label>'
            '<label>Password <input type="password" name="password" autocomplete="off" value=""></label>'
            '<button type="submit">Sign in</button></form>'
        )
    elif spec.get("form") == "registration":
        form = (
            '<form action="javascript:void(0)" method="post" onsubmit="return false" '
            'autocomplete="off" data-inert="true">'
            '<label>Email <input type="email" name="email" autocomplete="off" value=""></label>'
            '<label>Password <input type="password" name="password" autocomplete="off" value=""></label>'
            '<button type="submit">Create account</button></form>'
        )
    extras = ""
    if spec.get("idp"):
        extras += f'<a class="idp" href="javascript:void(0)" data-approved-idp="{spec["idp"]}">{spec["idp"]}</a>'
    if spec.get("external_action"):
        extras += (
            '<form action="javascript:void(0)" onsubmit="return false" data-inert="true" '
            f'data-external-action="{spec["external_action"]}">'
            '<input type="email" name="email" autocomplete="off" value=""><button type="submit">Continue</button></form>'
        )
    if spec.get("redirect"):
        extras += (
            '<a class="redirect" href="javascript:void(0)" data-inert="true" '
            f'data-redirect-target="{spec["redirect"]}">Continue (inert redirect simulation)</a>'
        )
    shift = int(spec.get("layout_shift", 0))
    return f"""<!doctype html>
<html lang="en" data-label="{LABEL}">
<head>
<meta charset="utf-8">
<title>{spec.get('brand_name', '')} | {spec.get('heading', 'Controlled fixture')}</title>
<link rel="icon" href="favicon.png">
<style>
 body {{ margin:0; background:{spec.get('bg', '#f5f7fb')}; color:#111827;
        font-family:Segoe UI,Arial,sans-serif; }}
 .banner {{ background:#111827; color:#fff; padding:8px 16px; font-size:13px; }}
 header {{ display:flex; align-items:center; gap:12px; padding:24px 32px; }}
 .logo {{ width:160px; height:48px; }}
 .brand {{ font-size:22px; font-weight:600; }}
 main {{ max-width:420px; margin:{40 + shift}px auto; padding:24px; background:#fff;
        border:1px solid #d5dae4; border-radius:10px; }}
 h1 {{ font-size:24px; margin:0 0 18px; }}
 label {{ display:block; margin:12px 0; font-size:14px; }}
 input {{ display:block; width:100%; padding:9px; margin-top:4px; box-sizing:border-box; }}
 button {{ background:{spec.get('accent', '#1f5fbf')}; color:#fff; border:0;
          padding:10px 16px; border-radius:6px; margin-top:10px; }}
 a {{ color:{spec.get('accent', '#1f5fbf')}; }}
 footer {{ text-align:center; font-size:12px; color:#64748b; padding:24px; }}
</style>
</head>
<body data-synthetic="{LABEL}" data-brand="{f['brand'] or 'generic'}" data-fixture="{f['id']}">
<div class="banner">{LABEL} FIXTURE - FICTIONAL BRAND - INERT FORM - NO TRANSMISSION</div>
<header>{logo}{brand_span}</header>
<main><h1>{spec.get('heading', '')}</h1>{form}{extras}</main>
<footer>Fictional domain {brand.get('domain', 'unbranded.example')} - local, inert, controlled.</footer>
</body>
</html>
"""


def _render(f: dict[str, Any], spec: dict[str, Any], size: tuple[int, int], path: Path,
            *, jpeg_quality: int | None = None) -> None:
    from PIL import Image, ImageDraw
    w, h = size
    mobile = w < 700
    accent = _hex(spec.get("accent", "#1f5fbf"))
    bg = _hex(spec.get("bg", "#f5f7fb"))
    img = Image.new("RGB", size, bg)
    draw = ImageDraw.Draw(img)
    f18, f24, f12 = _font(18 if not mobile else 14), _font(24 if not mobile else 18), _font(12)
    draw.rectangle((0, 0, w, 30), fill=(17, 24, 39))
    draw.text((12, 6), f"{LABEL} FIXTURE - INERT - NO TRANSMISSION", fill="white", font=f12)
    if spec.get("show_logo", True):
        draw.rounded_rectangle((24, 44, 184, 92), radius=8, fill=accent)
        draw.text((34, 56), spec.get("brand_name", "")[:20], fill="white", font=f18)
    box_w = min(420, w - 40)
    bx = (w - box_w) // 2
    by = 110 if not mobile else 100
    if spec.get("heading"):
        draw.text((bx, by), spec["heading"][:38], fill=(17, 24, 39), font=f24)
        by += 44
    if spec.get("form") in ("login", "registration"):
        by += int(spec.get("layout_shift", 0))
        draw.rounded_rectangle((bx, by, bx + box_w, by + 200), radius=10,
                               fill="white", outline=(213, 218, 228))
        for i in range(2):
            y = by + 26 + i * 56
            draw.text((bx + 18, y), "Email" if i == 0 else "Password", fill=(55, 65, 81), font=f12)
            draw.rectangle((bx + 18, y + 18, bx + box_w - 18, y + 46),
                           outline=(148, 163, 184))
        draw.rounded_rectangle((bx + 18, by + 148, bx + 150, by + 182), radius=6, fill=accent)
        draw.text((bx + 30, by + 156), "Sign in", fill="white", font=f12)
    elif spec.get("redirect"):
        draw.text((bx, by), "Inert redirect simulation", fill=(55, 65, 81), font=f18)
    if spec.get("idp"):
        draw.text((bx, by + 215), "Continue with Aster ID (approved)", fill=accent, font=f12)
    path.parent.mkdir(parents=True, exist_ok=True)
    if jpeg_quality is not None:
        img.save(path, format="JPEG", quality=jpeg_quality, optimize=True)
    else:
        img.save(path, format="PNG", optimize=True)


def _logo(brand_name: str, accent: str, path: Path) -> None:
    from PIL import Image, ImageDraw
    img = Image.new("RGB", (160, 48), "white")
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle((2, 4, 158, 44), radius=8, fill=_hex(accent))
    draw.text((10, 14), brand_name[:20], fill="white", font=_font(16))
    path.parent.mkdir(parents=True, exist_ok=True)
    img.save(path, format="PNG", optimize=True)


def _favicon(accent: str, path: Path) -> None:
    from PIL import Image, ImageDraw
    img = Image.new("RGB", (32, 32), "white")
    draw = ImageDraw.Draw(img)
    draw.ellipse((2, 2, 30, 30), fill=_hex(accent))
    draw.text((10, 8), "N", fill="white", font=_font(16))
    path.parent.mkdir(parents=True, exist_ok=True)
    img.save(path, format="PNG", optimize=True)


def ensure_fixtures() -> list[dict[str, Any]]:
    """Create (or refresh) all controlled fixtures; idempotent and deterministic."""
    HTML_ROOT.mkdir(parents=True, exist_ok=True)
    IMG_ROOT.mkdir(parents=True, exist_ok=True)
    generated: list[dict[str, Any]] = []
    by_id = {f["id"]: f for f in FIXTURES}
    for f in FIXTURES:
        spec = _page_spec(f)
        fidelity = f["variant"] if f["category"] == "positive" else "base"
        # The identical control reuses the reference bytes verbatim; a separate
        # file would carry a different fixture id and would not be identical.
        if fidelity == "identical" and f.get("reference") in by_id:
            ref = by_id[f["reference"]]
            ref_files = {
                key: str((ROOT / rel).relative_to(ROOT)).replace("\\", "/")
                for key, rel in (
                    ("html", f"tests/visual/fixtures/html/{ref['id']}.html"),
                    ("image", f"tests/visual/fixtures/img/{ref['id']}.png"),
                    ("logo", f"tests/visual/fixtures/img/{ref['id']}_logo.png"),
                    ("favicon", f"tests/visual/fixtures/img/{ref['id']}_favicon.png"),
                )
            }
            entry = dict(f)
            entry.update(ref_files)
            entry["transformation_expectation"] = "exact_or_near_exact"
            generated.append(entry)
            continue
        html_path = HTML_ROOT / f"{f['id']}.html"
        html_path.write_text(_html(f, spec), encoding="utf-8", newline="\n")
        if fidelity == "compressed":
            img_name = f"{f['id']}.jpg"
            _render(f, spec, (1440, 1000), IMG_ROOT / img_name, jpeg_quality=45)
        elif fidelity == "resized":
            img_name = f"{f['id']}.png"
            _render(f, spec, (1280, 900), IMG_ROOT / img_name)
        elif fidelity == "responsive":
            img_name = f"{f['id']}.png"
            _render(f, spec, (390, 844), IMG_ROOT / img_name)
        else:
            img_name = f"{f['id']}.png"
            _render(f, spec, (1440, 1000), IMG_ROOT / img_name)
        logo_name = f"{f['id']}_logo.png"
        favicon_name = f"{f['id']}_favicon.png"
        brand = BRANDS.get(f["brand"] or "", {"name": spec.get("brand_name", "Generic"), "accent": "#64748b"})
        _logo(spec.get("brand_name", "") or "Generic", brand["accent"], IMG_ROOT / logo_name)
        _favicon(brand["accent"], IMG_ROOT / favicon_name)
        entry = dict(f)
        entry.update({
            "html": str(html_path.relative_to(ROOT)).replace("\\", "/"),
            "image": str((IMG_ROOT / img_name).relative_to(ROOT)).replace("\\", "/"),
            "logo": str((IMG_ROOT / logo_name).relative_to(ROOT)).replace("\\", "/"),
            "favicon": str((IMG_ROOT / favicon_name).relative_to(ROOT)).replace("\\", "/"),
            "transformation_expectation": TRANSFORMATION_EXPECTATION.get(fidelity, "baseline"),
        })
        generated.append(entry)
    return generated


# ---------------------------------------------------------------------------
# Defensive core.visual discovery and analyzer-driven method adapters.
# ---------------------------------------------------------------------------

class Unavailable(Exception):
    pass


def _discover_visual() -> dict[str, Any]:
    """Import core.visual defensively and record bound seam names."""
    notes: list[str] = []
    try:
        pkg = importlib.import_module("core.visual")
    except Exception as exc:  # noqa: BLE001 - module authored in parallel
        return {"ok": False, "notes": [f"core.visual import failed: {type(exc).__name__}: {exc}"],
                "symbols": {}}
    symbols = {name: getattr(pkg, name, None) for name in (
        "VisualAnalyzer", "VisualConfig", "ReferenceProfile", "ReferenceRegistry",
        "dom_signature", "form_features", "destination_features", "dhash", "ahash",
        "phash", "format_hash", "normalized_similarity", "UnavailableOcrEngine",
        "ALGORITHMS", "METHOD_FLAGS",
    )}
    missing = [name for name, value in symbols.items() if value is None]
    if missing:
        notes.append("core.visual symbols absent: " + ", ".join(missing))
    notes.append("core.visual imported; analyzer_bounds=" + str(getattr(symbols["VisualConfig"], "__dataclass_fields__", {}).keys()))
    return {"ok": not missing, "notes": notes, "symbols": symbols}


def _as_path(rel: str) -> Path:
    return ROOT / rel


def _ref_for(entry: dict[str, Any], by_id: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    return by_id.get(entry.get("reference") or "")


def _dispatch(entry: dict[str, Any], by_id: dict[str, dict[str, Any]],
              symbols: dict[str, Any]) -> dict[str, Any]:
    """Call the production VisualAnalyzer once for one controlled case."""
    VisualAnalyzer, VisualConfig, ReferenceProfile = (
        symbols["VisualAnalyzer"], symbols["VisualConfig"], symbols["ReferenceProfile"])
    config = VisualConfig(
        screenshot_hash=True, structural=True, logo=True, favicon=True,
        ocr=True, dom_similarity=True, behavioral=True,
    )
    ref_entry = _ref_for(entry, by_id)
    reference = None
    if ref_entry is not None:
        ref_image = _as_path(ref_entry["image"]).read_bytes()
        import hashlib as _hashlib
        ref_html = _as_path(ref_entry["html"]).read_text(encoding="utf-8")
        assets = {
            "screenshot_sha256": "sha256:" + _hashlib.sha256(ref_image).hexdigest(),
            "dom_signature": symbols["dom_signature"](ref_html),
            "favicon_sha256": "sha256:" + _hashlib.sha256(
                _as_path(ref_entry["favicon"]).read_bytes()).hexdigest(),
            "logo_sha256": "sha256:" + _hashlib.sha256(
                _as_path(ref_entry["logo"]).read_bytes()).hexdigest(),
            "logo_dhash": symbols["format_hash"](
                symbols["dhash"](_open_image(ref_entry["logo"]), 16), "dhash"),
        }
        for name in ("dhash", "ahash", "phash"):
            assets[name] = symbols["format_hash"](
                symbols[name](_open_image(ref_entry["image"]), 16), name)
        reference = ReferenceProfile(
            brand_id=BRANDS.get(ref_entry["brand"], {}).get("name", ref_entry["brand"]),
            tenant_id="benchmark-tenant",
            version="die08-controlled-1",
            official_domains=(BRANDS.get(ref_entry["brand"], {}).get("domain", "unbranded.example"),),
            aliases=(),
            created_at=RUN_DATE,
            source="SYNTHETIC_CONTROLLED local fixture",
            permission="benchmark-only",
            asset_hashes=assets,
            reference_id=f"benchmark-tenant/{ref_entry['id']}",
        )
    analyzer = VisualAnalyzer(config, ocr_engine=symbols["UnavailableOcrEngine"]())
    visual = analyzer.analyze(
        screenshot_bytes=_as_path(entry["image"]).read_bytes(),
        reference=reference,
        html=_as_path(entry["html"]).read_text(encoding="utf-8"),
        forms=_forms_for(entry),
        redirects=_redirects_for(entry),
        canonical_url="https://" + BRANDS.get(entry["brand"], {}).get(
            "domain", "unbranded.example") + "/",
        now=datetime.now(timezone.utc),
    )
    return {"visual": visual, "reference": reference, "config": config}


def _open_image(source: dict[str, Any] | str):
    from PIL import Image
    path = _as_path(source["image"]) if isinstance(source, dict) else _as_path(source)
    return Image.open(path).convert("RGB")


def _forms_for(entry: dict[str, Any]) -> list[dict[str, Any]]:
    """Static, inert destination facts derived from this synthetic fixture."""
    if entry["id"] == "beh_unexpected_action":
        return [{"destination_domain": "odd-northwind.example", "action": "https://odd-northwind.example/collect"}]
    if entry["id"] in {"beh_legit_login", "beh_approved_idp", "beh_inert_auth"}:
        return [{"destination_domain": "northwind-trust.example"}]
    if entry["id"] == "beh_registration":
        return [{"destination_domain": "lumen-federal.example"}]
    if any(item in entry["expected_observations"] for item in ("login_form", "registration_form")):
        domain = BRANDS.get(entry["brand"], {}).get("domain", "unbranded.example")
        return [{"destination_domain": domain}]
    return []


def _redirects_for(entry: dict[str, Any]) -> list[dict[str, Any]]:
    if entry["id"] == "beh_redirect":
        return [{"to_url": "https://northwind-trust.example.home.example/"}]
    return []


def _method_signal(name: str, result: Any) -> dict[str, Any]:
    """Normalize a MethodResult into a safe, honest decision record.

    Match decisions use declared benchmark-level thresholds, not production
    scoring weights. Structural similarity is graded; exact-hash methods must
    be exactly equal. No method is treated as matched when status != OBSERVED.
    """
    status = str(getattr(result, "status", "UNAVAILABLE")).upper()
    similarity = getattr(result, "similarity", None)
    details = getattr(result, "details", {}) or {}
    if not isinstance(details, dict):
        details = {"detail": str(details)[:200]}
    reason = str(getattr(result, "reason", "") or "")[:240]
    if status != "OBSERVED":
        return {"status": status if status in {"UNAVAILABLE", "BLOCKED", "FAILED"} else "UNAVAILABLE",
                "match": False, "score": None,
                "detail": {"reason": reason or status, "algorithm": getattr(result, "algorithm", ""),
                           "version": getattr(result, "version", "")}}
    threshold = 0.90 if name == "structural_similarity" else 0.999999
    score = float(similarity) if isinstance(similarity, (int, float)) else None
    match = score is not None and score >= threshold
    detail = dict(details)
    detail.update(reason=reason, algorithm=getattr(result, "algorithm", ""),
                  version=getattr(result, "version", ""), decision_threshold=threshold)
    return {"status": "OK", "match": match, "score": score, "detail": detail}


METHODS = (
    "screenshot_hash", "structural_similarity", "logo_match", "favicon_match",
    "ocr_text", "dom_comparison", "behavioral",
)


def _direct_asset_signal(name: str, entry: dict[str, Any], ref: dict[str, Any] | None,
                         symbols: dict[str, Any]) -> dict[str, Any]:
    """Direct seam measurement for logo/favicon (analyzer has no crop/fetch)."""
    if ref is None:
        return {"status": "UNAVAILABLE", "match": False, "score": None,
                "detail": {"reason": "no registered reference profile"}}
    key = "logo" if name == "logo_match" else "favicon"
    import hashlib as _hashlib
    got = _hashlib.sha256(_as_path(entry[key]).read_bytes()).hexdigest()
    want = _hashlib.sha256(_as_path(ref[key]).read_bytes()).hexdigest()
    algorithm = "logo-dhash" if name == "logo_match" else "favicon-sha256"
    if name == "logo_match":
        got_bits = symbols["dhash"](_open_image(entry["logo"]), 16)
        want_bits = symbols["dhash"](_open_image(ref["logo"]), 16)
        score = symbols["normalized_similarity"](got_bits, want_bits)
        algorithm = "dhash(16)-normalized-similarity"
    else:
        score = 1.0 if got == want else 0.0
    return {"status": "OK", "match": score >= (0.90 if name == "logo_match" else 0.999999),
            "score": round(score, 6),
            "detail": {"algorithm": algorithm,
                       "note": "direct seam comparison; VisualAnalyzer reports this method UNAVAILABLE "
                               "because no logo crop/favicon bytes are supplied to it",
                       "reference_id": ref["id"]}}


_METHOD_TO_ANALYZER = {
    "screenshot_hash": "screenshot_hash",
    "structural_similarity": "structural",
    "ocr_text": "ocr",
    "dom_comparison": "dom_similarity",
    "behavioral": "behavioral",
}


def evaluate_case(entry: dict[str, Any], by_id: dict[str, Any],
                  discovery: dict[str, Any]) -> dict[str, Any]:
    ref = _ref_for(entry, by_id)
    case: dict[str, Any] = {
        "id": entry["id"], "split": entry["split"], "category": entry["category"],
        "methods": {},
    }
    if not discovery["ok"]:
        for name in METHODS:
            case["methods"][name] = {
                "status": "UNAVAILABLE", "match": False, "score": None,
                "detail": {"reason": discovery["notes"][0] if discovery["notes"] else "core.visual unavailable"},
            }
        return case
    try:
        bundle = _dispatch(entry, by_id, discovery["symbols"])
    except Exception as exc:  # noqa: BLE001 - seam failure is recorded, not hidden
        for name in METHODS:
            case["methods"][name] = {
                "status": "ERROR", "match": False, "score": None,
                "detail": {"reason": f"{type(exc).__name__}: {str(exc)[:240]}"},
            }
        return case
    visual = bundle["visual"]
    for name in METHODS:
        try:
            if name in _METHOD_TO_ANALYZER:
                result = visual.methods.get(_METHOD_TO_ANALYZER[name])
                if result is None:
                    raise Unavailable("method flag not present in analyzer output")
                signal = _method_signal(name, result)
            elif name in ("logo_match", "favicon_match"):
                analyzer_result = visual.methods.get(name.split("_")[0] if name == "logo_match" else "favicon")
                signal = _direct_asset_signal(name, entry, ref, discovery["symbols"])
                signal["detail"]["analyzer_status"] = str(
                    getattr(analyzer_result, "status", "not-exposed"))
            else:
                raise Unavailable("unknown method")
        except Unavailable as exc:
            signal = {"status": "UNAVAILABLE", "match": False, "score": None,
                      "detail": {"reason": str(exc)[:300]}}
        except Exception as exc:  # noqa: BLE001
            signal = {"status": "ERROR", "match": False, "score": None,
                      "detail": {"reason": f"{type(exc).__name__}: {str(exc)[:240]}"}}
        signal["status"] = str(signal["status"]).upper()[:32]
        case["methods"][name] = signal
    case["reference_attribution"] = visual.reference_identity
    case["config_fingerprint"] = visual.config_fingerprint
    case["engine_version"] = visual.engine_version
    return case


def run_algorithm_results(entries: list[dict[str, Any]], discovery: dict[str, Any]) -> dict[str, Any]:
    by_id = {e["id"]: e for e in entries}
    per_case: dict[str, dict[str, Any]] = {}
    counters: dict[str, dict[str, int]] = {}
    for name in METHODS:
        counters[name] = {"OK": 0, "UNAVAILABLE": 0, "ERROR": 0, "match": 0}
    for entry in entries:
        case = evaluate_case(entry, by_id, discovery)
        per_case[entry["id"]] = case
        for name in METHODS:
            signal = case["methods"][name]
            if signal["status"] == "OK":
                counters[name]["OK"] += 1
            elif signal["status"] == "ERROR":
                counters[name]["ERROR"] += 1
            else:
                counters[name]["UNAVAILABLE"] += 1
            counters[name]["match"] += int(bool(signal.get("match")))

    # Precision/recall only where controlled binary labels support them.
    # Positives: held-out positives (8); negatives: held-out hard negatives (3).
    # Behavioural controls have no reference and are excluded from denominators.
    confusion: dict[str, Any] = {}
    for name in METHODS:
        tp = sum(1 for c in per_case.values() if c["split"] == "held-out"
                 and c["category"] == "positive" and c["methods"][name].get("match"))
        fn = sum(1 for c in per_case.values() if c["split"] == "held-out"
                 and c["category"] == "positive" and not c["methods"][name].get("match"))
        fp = sum(1 for c in per_case.values() if c["split"] == "held-out"
                 and c["category"] == "hard_negative" and c["methods"][name].get("match"))
        tn = sum(1 for c in per_case.values() if c["split"] == "held-out"
                 and c["category"] == "hard_negative" and not c["methods"][name].get("match"))
        available = counters[name]["OK"]
        interpretable = bool(available and tp + fn and fp + tn)
        confusion[name] = {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "label_positive_denominator": tp + fn,
            "label_negative_denominator": fp + tn,
            "precision": round(tp / (tp + fp), 4) if interpretable and tp + fp else None,
            "recall": round(tp / (tp + fn), 4) if interpretable and tp + fn else None,
            "available_cases": available,
            "precision_recall_interpretable": interpretable,
            "caveat": "SYNTHETIC_CONTROLLED transformations, not real phishing ground truth; "
                      "decision thresholds are declared benchmark-level checks, not scoring weights",
        }

    sensitivity: dict[str, Any] = {}
    for name in METHODS:
        by_variant: dict[str, dict[str, Any]] = {}
        for entry in entries:
            if entry["category"] != "positive":
                continue
            variant = entry["variant"]
            slot = by_variant.setdefault(variant, {"match": 0, "total": 0, "observed": 0,
                                                   "scores": []})
            sig = per_case[entry["id"]]["methods"][name]
            slot["total"] += 1
            slot["observed"] += int(sig["status"] == "OK")
            slot["match"] += int(bool(sig.get("match")))
            if isinstance(sig.get("score"), (int, float)):
                slot["scores"].append(round(float(sig["score"]), 4))
        sensitivity[name] = {
            variant: {
                "expected": TRANSFORMATION_EXPECTATION.get(variant),
                "total": slot["total"], "observed": slot["observed"],
                "match": slot["match"],
                "match_rate": round(slot["match"] / slot["total"], 4) if slot["total"] else None,
                "mean_score": round(statistics.fmean(slot["scores"]), 4) if slot["scores"] else None,
            }
            for variant, slot in sorted(by_variant.items())
        }

    failure_modes: dict[str, list[str]] = {}
    for name in METHODS:
        seen: dict[str, int] = {}
        for case in per_case.values():
            sig = case["methods"][name]
            if sig["status"] != "OK":
                reason = str(sig.get("detail", {}).get("reason", sig["status"]))[:160]
                seen[reason] = seen.get(reason, 0) + 1
        failure_modes[name] = [f"{reason} x{count}" for reason, count in sorted(seen.items())]

    omissions = ["real OCR backend unavailable: default UnavailableOcrEngine reports no text",
                 "logo crop/object detection unavailable: analyzer reports UNAVAILABLE; "
                 "direct dhash seam measured separately",
                 "favicon remote fetch disabled: analyzer reports UNAVAILABLE; "
                 "direct SHA-256 seam measured separately",
                 "real-network latency intentionally omitted (no live network)"]
    return {
        "artifact": "die08_algorithm_results",
        "schema_version": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "label": LABEL,
        "ground_truth_statement": "Synthetic controlled transformations; no real phishing sites or credentials.",
        "scoring_weights_modified": False,
        "analyzer_algorithm_versions": discovery["symbols"].get("ALGORITHMS", {})
                                        if discovery["ok"] else {},
        "discovery_notes": discovery["notes"],
        "decision_thresholds_note": "structural>=0.90, logo dhash similarity>=0.90, exact-hash>=0.999999; "
                                    "benchmark-only, no production score changed",
        "method_counters": counters,
        "per_case": per_case,
        "confusion_on_held_out": confusion,
        "transformation_sensitivity": sensitivity,
        "failure_modes": failure_modes,
        "omissions": omissions,
    }


VERSION_METHODS = {
    "V0": [],
    "V1": ["screenshot_hash"],
    "V2": ["screenshot_hash", "favicon_match", "logo_match"],
    "V3": ["screenshot_hash", "favicon_match", "logo_match", "ocr_text"],
    "V4": ["screenshot_hash", "favicon_match", "logo_match", "ocr_text",
           "dom_comparison", "structural_similarity", "behavioral"],
    "V5": ["screenshot_hash", "favicon_match", "logo_match", "ocr_text",
           "dom_comparison", "structural_similarity", "behavioral"],
}


def run_v0_v5(results: dict[str, Any], entries: list[dict[str, Any]]) -> dict[str, Any]:
    per_case = results["per_case"]
    version_rows: dict[str, Any] = {}
    previous_recovered = 0
    for version, methods in VERSION_METHODS.items():
        recovered: list[str] = []
        misleading: list[str] = []
        missing_ref: list[str] = []
        for entry in entries:
            cid = entry["id"]
            matched = any(per_case[cid]["methods"][m].get("match")
                          for m in methods if m in per_case[cid]["methods"])
            if entry["category"] == "positive" and matched:
                recovered.append(cid)
            elif entry["category"] == "hard_negative" and matched:
                misleading.append(cid)
            elif entry["category"] == "behavioral" and matched:
                missing_ref.append(cid)
        row = {
            "version": version,
            "methods": list(methods),
            "description": {
                "V0": "Existing non-visual evidence only; no visual matcher invoked.",
                "V1": "V0 + screenshot SHA-256 hashing.",
                "V2": "V1 + favicon SHA-256 and logo dhash evidence.",
                "V3": "V2 + OCR seam evidence (backend unavailable -> explicit UNAVAILABLE).",
                "V4": "V3 + DOM signature, perceptual structure and static behavioral semantics.",
                "V5": "Combined visual evidence; same methods as V4 with combined reporting, "
                      "no scoring-weight change.",
            }[version],
            "recovered_positive_count": len(recovered),
            "recovered_positive_denominator": sum(1 for e in entries if e["category"] == "positive"),
            "recovered_ids": recovered,
            "incremental_recovered": len(recovered) - previous_recovered,
            "misleading_hard_negative_count": len(misleading),
            "misleading_denominator": sum(1 for e in entries if e["category"] == "hard_negative"),
            "misleading_ids": misleading,
            "missing_reference_false_match_count": len(missing_ref),
            "missing_reference_denominator": sum(1 for e in entries if e["category"] == "behavioral"),
            "missing_reference_ids": missing_ref,
            "scoring_weights_modified": False,
        }
        previous_recovered = len(recovered)
        version_rows[version] = row
    return {
        "artifact": "die08_v0_v5_comparison",
        "schema_version": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "label": LABEL,
        "note": "V0 is measured as zero visual evidence because no visual matcher is invoked. "
                "V5 uses the same implemented methods as V4 and only reports them combined; "
                "no scoring weights were added, removed or reweighted.",
        "versions": version_rows,
        "incremental_evidence": {v: version_rows[v]["incremental_recovered"] for v in VERSION_METHODS},
    }


def _timed(fn: Callable[[], Any], repeats: int = 5) -> dict[str, Any]:
    walls: list[float] = []
    cpus: list[float] = []
    peak = 0
    failure = 0
    for _ in range(repeats):
        tracemalloc.start()
        t0, c0 = time.perf_counter(), time.process_time()
        try:
            fn()
        except Exception:  # noqa: BLE001 - timeouts/failures are measured, not hidden
            failure += 1
        finally:
            walls.append((time.perf_counter() - t0) * 1000)
            cpus.append((time.process_time() - c0) * 1000)
            _, p = tracemalloc.get_traced_memory()
            peak = max(peak, p)
            tracemalloc.stop()

    def stat(values: list[float]) -> dict[str, float]:
        values = sorted(values)
        return {
            "mean_ms": round(statistics.fmean(values), 3),
            "median_ms": round(statistics.median(values), 3),
            "p95_ms": round(values[min(len(values) - 1, math.ceil(0.95 * len(values)) - 1)], 3),
        }

    return {"wall": stat(walls), "cpu": stat(cpus), "peak_traced_bytes": peak,
            "repeats": repeats, "failures": failure}


def run_performance(entries: list[dict[str, Any]], discovery: dict[str, Any]) -> dict[str, Any]:
    """Local in-process seam timing. No network, no extrapolation."""
    by_id = {e["id"]: e for e in entries}
    target = by_id["ref_northwind_login"]
    variant = by_id["pos_nw_changed_text"]
    symbols = discovery["symbols"] if discovery["ok"] else {}
    work: dict[str, Callable[[], Any]] = {}
    if discovery["ok"]:
        import hashlib as _hashlib
        image = _open_image(variant)
        ref_image = _open_image(target)
        raw = _as_path(variant["image"]).read_bytes()
        html = _as_path(variant["html"]).read_text(encoding="utf-8")
        ref_html = _as_path(target["html"]).read_text(encoding="utf-8")
        favicon = _as_path(variant["favicon"]).read_bytes()
        logo = _open_image(variant["logo"])
        ref_logo = _open_image(target["logo"])
        work["screenshot_hash"] = lambda: _hashlib.sha256(raw).hexdigest()
        work["structural_similarity"] = lambda: symbols["normalized_similarity"](
            symbols["phash"](image, 16), symbols["phash"](ref_image, 16))
        work["logo"] = lambda: symbols["normalized_similarity"](
            symbols["dhash"](logo, 16), symbols["dhash"](ref_logo, 16))
        work["favicon"] = lambda: _hashlib.sha256(favicon).hexdigest()
        work["ocr_seam"] = lambda: symbols["UnavailableOcrEngine"]().extract(image, 2000)
        work["dom_signature"] = lambda: symbols["dom_signature"](html)
        work["combined"] = lambda: _dispatch(variant, by_id, discovery["symbols"])

    single = {name: _timed(fn, repeats=5) for name, fn in work.items()}
    concurrent_stats: dict[str, Any] = {}
    for workers in (2, 4):
        for name, fn in work.items():
            t0, c0 = time.perf_counter(), time.process_time()
            failures = 0
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [pool.submit(fn) for _ in range(workers * 2)]
                for fut in futures:
                    try:
                        fut.result(timeout=30)
                    except Exception:  # noqa: BLE001
                        failures += 1
            concurrent_stats[f"{name}_w{workers}"] = {
                "wall_ms": round((time.perf_counter() - t0) * 1000, 3),
                "cpu_ms": round((time.process_time() - c0) * 1000, 3),
                "tasks": workers * 2, "workers": workers, "failures": failures,
            }

    payloads = {
        e["id"]: {key: _as_path(e[key]).stat().st_size
                  for key in ("html", "image", "logo", "favicon")}
        for e in (target, variant)
    }
    cache = {
        name: {
            "observable": False, "hits": None,
            "note": "no cache counter exposed by the local seam; two identical calls were made "
                    "but no cache hit was claimed",
        }
        for name in work
    }
    all_methods = ("screenshot_hash", "structural_similarity", "logo", "favicon",
                   "ocr_seam", "dom_signature", "combined")
    return {
        "artifact": "die08_performance",
        "schema_version": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "label": LABEL,
        "measurement_scope": "LOCAL/SIMULATED ONLY - in-process calls over local fixture bytes. "
                             "No real network latency was measured or extrapolated.",
        "environment": {"python": sys.version.split()[0], "platform": sys.platform,
                        "tracemalloc": True},
        "method_measurement_note": "Per-method calls are direct local seam operations; 'combined' "
                                   "calls the production VisualAnalyzer once with all flags enabled.",
        "single_call": single,
        "concurrent": concurrent_stats,
        "payload_bytes": payloads,
        "cache_observation": cache,
        "unmeasured_methods": [name for name in all_methods if name not in work],
        "network_latency": {"measured": False, "reason": "no live network by design",
                            "extrapolation_performed": False},
        "omissions": ["OCR backend unavailable: UNAVAILABLE seam call still timed",
                      "no real network measurement or extrapolation"],
    }


def write_manifest(entries: list[dict[str, Any]], discovery: dict[str, Any]) -> dict[str, Any]:
    inventory: list[dict[str, Any]] = []
    for e in entries:
        files = {}
        for key in ("html", "image", "logo", "favicon"):
            p = _as_path(e[key])
            files[key] = {"path": e[key], "bytes": p.stat().st_size,
                          "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
        inventory.append({**e, "files": files, "synthetic_label": LABEL,
                          "inert_form": True, "network_transmission": False})
    splits: dict[str, list[str]] = {"dev": [], "threshold": [], "held-out": []}
    groups: dict[str, set[str]] = {}
    for e in entries:
        splits[e["split"]].append(e["id"])
        groups.setdefault(e["group"], set()).add(e["split"])
    leakage = {g: sorted(s) for g, s in groups.items() if len(s) > 1}
    return {
        "artifact": "die08_fixture_manifest",
        "schema_version": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "label": LABEL,
        "ground_truth_statement": "All fixtures are original, locally generated, fictional-brand "
                                  "controlled pages. Labels describe intended synthetic observations, "
                                  "not verified real-world phishing ground truth.",
        "network_policy": {"live_network": False, "external_providers": False,
                           "credential_harvesting": False, "transmission": False},
        "fixture_count": len(entries),
        "fixtures": inventory,
        "frozen_splits": splits,
        "grouping": {"leakage_unit": "group", "groups_crossing_splits": leakage,
                     "split_assignment": "frozen by declarative group map in die08_benchmark.py"},
        "category_counts": {c: sum(1 for e in entries if e["category"] == c)
                            for c in ("reference", "positive", "hard_negative", "behavioral")},
        "transformation_expectations": TRANSFORMATION_EXPECTATION,
        "method_discovery_notes": discovery["notes"],
    }


def main() -> int:
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    entries = ensure_fixtures()
    discovery = _discover_visual()
    manifest = write_manifest(entries, discovery)
    results = run_algorithm_results(entries, discovery)
    comparison = run_v0_v5(results, entries)
    performance = run_performance(entries, discovery)
    outputs = {
        "die08_fixture_manifest.json": manifest,
        "die08_algorithm_results.json": results,
        "die08_v0_v5_comparison.json": comparison,
        "die08_performance.json": performance,
    }
    for filename, payload in outputs.items():
        (ARTIFACT_DIR / filename).write_text(
            json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8")
    print(json.dumps({
        "fixtures": manifest["fixture_count"],
        "split_counts": {k: len(v) for k, v in manifest["frozen_splits"].items()},
        "method_counters": results["method_counters"],
        "v_counts": {v: r["recovered_positive_count"] for v, r in comparison["versions"].items()},
        "unmeasured_methods": performance["unmeasured_methods"],
        "artifacts": sorted(outputs),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
