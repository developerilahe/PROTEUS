"""PIC-06 visual correctness harness (offline, synthetic inert images).

    python -m evaluation.pic06_visual --phase before
    python -m evaluation.pic06_visual --phase after
"""
from __future__ import annotations

import hashlib
import io
import json
import sys
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from PIL import Image, ImageDraw  # noqa: E402

from core.inspection.orchestrator import VisualMethodResult, VisualObservationSet  # noqa: E402
from core.intelligence.adapters import observations_from_visual  # noqa: E402
from core.intelligence.evidence import correlate  # noqa: E402
from core.visual.analyzer import VisualAnalyzer  # noqa: E402
from core.visual.config import VisualConfig  # noqa: E402
from core.visual.hashing import dhash, format_hash  # noqa: E402
from core.visual.ocr import BoundedFakeOcrEngine, UnavailableOcrEngine  # noqa: E402
from core.visual.reference import ReferenceProfile, ReferenceRegistry  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "validation" / "pic-06"
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
TENANT = "pic06-tenant"


def make_image(kind: str, size=(320, 200)) -> bytes:
    """Deterministic synthetic 'screenshot' per fictional brand pattern."""
    palettes = {
        "alpha": ((20, 40, 160), (240, 200, 40)),
        "beta": ((160, 30, 30), (240, 240, 240)),
        "gamma": ((20, 120, 70), (20, 20, 20)),
        "noise": ((90, 90, 90), (10, 10, 10)),
    }
    bg, fg = palettes[kind]
    image = Image.new("RGB", size, bg)
    draw = ImageDraw.Draw(image)
    if kind == "alpha":
        draw.rectangle([30, 30, 150, 90], fill=fg)
        draw.ellipse([190, 60, 280, 150], fill=fg)
    elif kind == "beta":
        draw.ellipse([40, 40, 160, 160], fill=fg)
        draw.rectangle([190, 80, 290, 120], fill=fg)
    elif kind == "gamma":
        draw.polygon([(30, 170), (160, 30), (290, 170)], fill=fg)
    else:
        for x in range(0, size[0], 17):
            draw.line([(x, 0), (x, size[1])], fill=fg)
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    return buf.getvalue()


def _ref_profile(brand: str, kind: str, tenant: str = TENANT) -> ReferenceProfile:
    image = Image.open(io.BytesIO(make_image(kind))).convert("RGB")
    return ReferenceProfile(
        brand_id=brand, tenant_id=tenant, version="1",
        official_domains=(f"official-{brand}.example",),
        source="pic06 synthetic controlled fixture",
        permission="synthetic test asset",
        asset_hashes={
            "dhash": format_hash(dhash(image, 16), "dhash"),
            "sha256": "sha256:" + hashlib.sha256(make_image(kind)).hexdigest(),
        },
    )


def _analyze(kind_bytes, reference, *, config=None, ocr_engine=None, html="<html></html>",
             forms=(), redirects=(), url="https://candidate.example/login", now=NOW):
    cfg = config or VisualConfig(screenshot_hash=True, structural=True, ocr=True,
                                 dom_similarity=True, behavioral=True, logo=True, favicon=True)
    analyzer = VisualAnalyzer(cfg, ocr_engine=ocr_engine)
    return analyzer.analyze(screenshot_bytes=kind_bytes, reference=reference, html=html,
                            forms=forms, redirects=redirects, canonical_url=url, now=now)


def _to_visual_set(analysis, when: datetime = NOW) -> VisualObservationSet:
    return VisualObservationSet(
        canonical_url="https://candidate.example/login",
        source_group="pic06-group",
        methods=tuple(
            VisualMethodResult(
                method=m.method, status=m.status, outcome=m.status,
                value=dict(m.details), algorithm_version=m.version,
                comparison_parameters={
                    str(k)[:64]: str(v)[:128] for k, v in m.details.items()
                    if isinstance(v, (str, int, float, bool)) or v is None},
                reason=m.reason)
            for m in analysis.methods.values()),
        enabled=True, tenant_id=TENANT, observed_at=when.isoformat(),
        collected_at=when.isoformat())


def scenarios() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def add(name, passed, detail):
        out.append({"scenario": name, "passed": bool(passed), "detail": detail})

    ref_alpha = _ref_profile("alpha-bank", "alpha")
    ref_beta = _ref_profile("beta-bank", "beta")
    alpha_png, beta_png, noise_png = make_image("alpha"), make_image("beta"), make_image("noise")

    # 01 correct reference identity
    r = _analyze(alpha_png, ref_alpha)
    add("01_correct_reference_identity",
        r.methods["structural"].status == "OBSERVED" and (r.methods["structural"].similarity or 0) >= 0.99,
        f"structural={r.methods['structural'].similarity}")
    # 02 missing visual evidence
    r = _analyze(None, ref_alpha)
    add("02_missing_visual_evidence",
        r.screenshot_status == "UNAVAILABLE"
        and all(m.similarity is None for m in r.methods.values()),
        f"screenshot_status={r.screenshot_status}")
    # 03 unrelated visual content (beta image vs alpha reference: low similarity)
    r = _analyze(beta_png, ref_alpha)
    sim = r.methods["structural"].similarity
    add("03_unrelated_visual_content",
        r.methods["structural"].status == "OBSERVED" and sim is not None and sim < 0.9,
        f"structural similarity={sim}")
    # 04 ambiguous: near-identical (one small rectangle changed) -> observed but not exact
    img = Image.open(io.BytesIO(alpha_png)).convert("RGB")
    ImageDraw.Draw(img).rectangle([250, 160, 262, 172], fill=(255, 0, 0))
    buf = io.BytesIO(); img.save(buf, format="PNG")
    r = _analyze(buf.getvalue(), ref_alpha)
    sim = r.methods["structural"].similarity
    add("04_ambiguous_visual_identity",
        r.methods["structural"].status == "OBSERVED" and sim is not None and sim < 1.0,
        f"structural similarity={sim} (not exact, not forced)")
    # 05 multiple brand identities: tenant-scoped selection, exact wins
    registry = ReferenceRegistry()
    registry.add(ref_alpha)
    registry.add(ref_beta)
    registry.add(_ref_profile("alpha-bank", "beta", tenant="other-tenant"))
    selected = registry.select("alpha-bank", TENANT)
    cross = registry.select("alpha-bank", "other-tenant")
    add("05_multiple_brand_identities_tenant_scoped",
        selected is not None and selected.official_domains == ref_alpha.official_domains
        and cross is not None and cross.tenant_id == "other-tenant",
        f"selected tenant={getattr(selected,'tenant_id',None)} cross-tenant={getattr(cross,'tenant_id',None)}")
    # 06 unknown brand: no reference -> unavailable, similarity None
    r = _analyze(noise_png, None)
    add("06_unknown_brand_no_reference",
        r.reference_identity is None
        and r.methods["structural"].status == "UNAVAILABLE"
        and r.methods["structural"].similarity is None,
        f"structural={r.methods['structural'].status}")
    # 07 OCR/text vs visual disagreement: OCR digest (fake) names beta, structure matches alpha ref
    ref_beta_digest = dict(ref_alpha.asset_hashes)
    ref_beta_digest["ocr_text_sha256"] = "sha256:" + hashlib.sha256(b"BETA BANK").hexdigest()
    ref_mixed = ReferenceProfile(
        brand_id="alpha-bank", tenant_id=TENANT, version="1",
        official_domains=ref_alpha.official_domains, source="pic06 fixture",
        permission="synthetic", asset_hashes=ref_beta_digest)
    r = _analyze(alpha_png, ref_mixed, ocr_engine=BoundedFakeOcrEngine("ALPHA BANK"))
    add("07_ocr_visual_disagreement_recorded",
        r.methods["ocr"].status == "OBSERVED"
        and r.methods["ocr"].details.get("exact_match") is False
        and (r.methods["structural"].similarity or 0) >= 0.99,
        f"ocr exact={r.methods['ocr'].details.get('exact_match')} structural={r.methods['structural'].similarity}")
    # 08 duplicate visual observations collapse (same set converted twice)
    r = _analyze(alpha_png, ref_alpha)
    vs = _to_visual_set(r)
    obs1 = observations_from_visual(vs, domain="candidate.example", tenant_id=TENANT,
                                    collected_at=NOW.isoformat())
    obs2 = observations_from_visual(vs, domain="candidate.example", tenant_id=TENANT,
                                    collected_at=NOW.isoformat())
    corr = correlate(obs1 + obs2)
    add("08_duplicate_visual_observations_collapsed",
        corr.duplicates_collapsed >= 1,
        f"collapsed={corr.duplicates_collapsed} kept={len(corr.observations)} of {len(obs1)+len(obs2)}")
    # 09 invalid image input
    r = _analyze(b"not an image at all", ref_alpha)
    add("09_invalid_image_input",
        r.screenshot_status == "BLOCKED"
        and all(m.similarity is None for m in r.methods.values()),
        f"screenshot_status={r.screenshot_status}")
    r_svg = _analyze(b"<svg xmlns='http://www.w3.org/2000/svg'><script>1</script></svg>", ref_alpha)
    add("09b_svg_rejected",
        r_svg.screenshot_status == "BLOCKED", f"svg status={r_svg.screenshot_status}")
    # 10 unavailable OCR component (default engine)
    r = _analyze(alpha_png, ref_alpha, ocr_engine=UnavailableOcrEngine())
    add("10_unavailable_ocr_component",
        r.methods["ocr"].status == "UNAVAILABLE" and r.methods["ocr"].similarity is None,
        f"ocr={r.methods['ocr'].status} reason={r.methods['ocr'].reason[:60]}")
    # 11 legitimate resemblance without behavioral evidence: structural high,
    #    behavioral unavailable contributes nothing; observations inconclusive.
    cfg = VisualConfig(structural=True)
    r = _analyze(alpha_png, ref_alpha, config=cfg)
    vs = _to_visual_set(r)
    obs = observations_from_visual(vs, domain="candidate.example", tenant_id=TENANT)
    add("11_resemblance_without_behavioral_evidence",
        r.methods["behavioral"].status == "BLOCKED"
        and all(o.evidence_polarity.value == "INCONCLUSIVE" for o in obs),
        "structural observed; behavioral disabled; all visual observations INCONCLUSIVE polarity")
    # 12 behavioral evidence independent of visual: password form observed while screenshot missing
    cfg = VisualConfig(behavioral=True)
    forms = [{"action": "https://collector.example/login"}]
    form_html = ('<html><form action="https://collector.example/login" method="post">'
                 '<input type="text" name="user">'
                 '<input type="password" name="password"></form></html>')
    r = _analyze(None, ref_alpha, config=cfg, forms=forms, html=form_html)
    beh = r.methods["behavioral"]
    add("12_behavioral_independent_of_visual",
        beh.status == "OBSERVED" and beh.details.get("credential_form_count") == 1
        and beh.details.get("off_domain_form_count") == 1,
        f"behavioral={beh.status} details={ {k: beh.details.get(k) for k in ('credential_form_count','off_domain_form_count')} }")
    # 13 historical visual evidence: observed_at preserved, freshness not upgraded
    hist = datetime(2025, 1, 1, tzinfo=timezone.utc)
    r = _analyze(alpha_png, ref_alpha, now=hist)
    vs = _to_visual_set(r, when=hist)
    obs = observations_from_visual(vs, domain="candidate.example", tenant_id=TENANT)
    add("13_historical_visual_evidence",
        bool(obs) and all(str(o.observed_at).startswith("2025-01-01") for o in obs),
        f"observed_at sample={obs[0].observed_at if obs else None}")
    # 14 synthetic evidence cannot become live: fake OCR must not yield OBSERVED/DERIVED
    r = _analyze(alpha_png, ref_alpha, ocr_engine=BoundedFakeOcrEngine("ACME BANK"))
    vs = _to_visual_set(r)
    obs = observations_from_visual(vs, domain="candidate.example", tenant_id=TENANT)
    ocr_obs = [o for o in obs if o.transform_id == "VISUAL_OCR"]
    add("14_synthetic_visual_not_live",
        bool(ocr_obs) and all(o.provenance.value == "FIXTURE" for o in ocr_obs),
        f"ocr observations={[(o.status.value, o.provenance.value) for o in ocr_obs]}")
    # 15 conflicting interpretations: structural matches alpha, OCR digest matches beta ref
    r = _analyze(alpha_png, ref_mixed, ocr_engine=BoundedFakeOcrEngine("BETA BANK"))
    add("15_conflicting_model_interpretations",
        (r.methods["structural"].similarity or 0) >= 0.99
        and r.methods["ocr"].details.get("exact_match") is True,
        "both recorded independently; no winner forced by analyzer")
    # 16 ground-truth label independence: predicted-input fingerprints invariant to brand label
    r_a = _analyze(alpha_png, ref_alpha)
    ref_relabeled = _ref_profile("gamma-bank", "alpha")
    r_b = _analyze(alpha_png, ref_relabeled)
    add("16_prediction_inputs_independent_of_label",
        r_a.screenshot_sha256 == r_b.screenshot_sha256
        and r_a.methods["structural"].similarity == r_b.methods["structural"].similarity,
        "screenshot sha + structural similarity unchanged when reference brand label changes "
        "(monitored-brand context is explicit reference selection, not a prediction input)")
    return out


def resource_profile() -> dict[str, Any]:
    ref = _ref_profile("alpha-bank", "alpha")
    png = make_image("alpha")
    tracemalloc.start()
    start = time.perf_counter()
    for _ in range(20):
        _analyze(png, ref)
    elapsed_ms = (time.perf_counter() - start) * 1000
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {"runs": 20, "total_ms": round(elapsed_ms, 1), "per_run_ms": round(elapsed_ms / 20, 2),
            "tracemalloc_peak_mib": round(peak / 1048576, 3),
            "note": "synthetic 320x200 PNG, all methods enabled; comparative only"}


def main(argv: list[str] | None = None) -> dict[str, Any]:
    args = argv if argv is not None else sys.argv[1:]
    phase = args[args.index("--phase") + 1] if "--phase" in args else "after"
    OUT.mkdir(parents=True, exist_ok=True)
    result_scenarios = scenarios()
    passed = sum(1 for s in result_scenarios if s["passed"])
    payload = {"checkpoint": "PIC-06", "phase": phase, "scenarios": result_scenarios,
               "passed": passed, "total": len(result_scenarios)}
    if phase == "before":
        (OUT / "baseline-results.json").write_text(json.dumps(payload, indent=1, sort_keys=True), encoding="utf-8")
    else:
        (OUT / "controlled-correctness-results.json").write_text(json.dumps(payload, indent=1, sort_keys=True), encoding="utf-8")
        (OUT / "before-after-results.json").write_text(json.dumps(payload, indent=1, sort_keys=True), encoding="utf-8")
        (OUT / "resource-profile.json").write_text(json.dumps(
            {"checkpoint": "PIC-06", **resource_profile()}, indent=1, sort_keys=True), encoding="utf-8")
        (OUT / "attribution-contract-results.json").write_text(json.dumps({
            "checkpoint": "PIC-06",
            "production_independent_attribution": "none implemented in core/visual (single monitored-reference comparison only)",
            "brand_conditioned_context": "explicit ReferenceProfile selection via tenant-scoped registry",
            "label_leakage_test": "scenario 16 (screenshot fingerprint + similarity invariant to brand label)",
            "passed": passed == len(result_scenarios),
        }, indent=1, sort_keys=True), encoding="utf-8")
    return {"phase": phase, "passed": passed, "total": len(result_scenarios)}


if __name__ == "__main__":
    print(json.dumps(main(), indent=1, sort_keys=True))
