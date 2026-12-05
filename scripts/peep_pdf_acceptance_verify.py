"""Automated artifact acceptance verification for PEEP-05C-FINAL-ACCEPTANCE.

Verifies actual exported PDF bytes and extracted content against expected
values. Fails on any inconsistency. Does not trust manifests alone.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

import pymupdf

ROOT = Path(__file__).resolve().parents[1]
FINAL = ROOT / "docs" / "peep" / "artifacts" / "peep05c_pdf" / "final"

EXPECTED_PDFS = {
    "A_brand_impersonation_executive.pdf": {
        "report_id": "RPT-2026-0142", "version": 1, "mode": "executive",
        "scenario": "A",
    },
    "A_brand_impersonation_detailed.pdf": {
        "report_id": "RPT-2026-0142", "version": 1, "mode": "detailed",
        "scenario": "A",
    },
    "B_incomplete_investigation_executive.pdf": {
        "report_id": "RPT-2026-0143", "version": 1, "mode": "executive",
        "scenario": "B",
    },
    "B_incomplete_investigation_detailed.pdf": {
        "report_id": "RPT-2026-0143", "version": 1, "mode": "detailed",
        "scenario": "B",
    },
    "C_legitimate_ambiguous_executive.pdf": {
        "report_id": "RPT-2026-0144", "version": 1, "mode": "executive",
        "scenario": "C",
    },
    "C_legitimate_ambiguous_detailed.pdf": {
        "report_id": "RPT-2026-0144", "version": 1, "mode": "detailed",
        "scenario": "C",
    },
    "D_long_content_stress_detailed.pdf": {
        "report_id": "RPT-2026-0146", "version": 1, "mode": "detailed",
        "scenario": "D",
    },
    "E_ai_replay_demonstration_detailed.pdf": {
        "report_id": "RPT-2026-0145", "version": 1, "mode": "detailed",
        "scenario": "E",
    },
}

FAILURES = []


def fail(msg: str) -> None:
    FAILURES.append(msg)
    print(f"  FAIL: {msg}")


def pass_check(msg: str) -> None:
    print(f"  ok: {msg}")


def extract_text(path: Path) -> str:
    doc = pymupdf.open(path)
    text = "\n".join(page.get_text() for page in doc)
    doc.close()
    return text


def verify_pdf(fname: str, expected: dict) -> None:
    path = FINAL / fname
    print(f"\n=== {fname} ===")

    if not path.exists():
        fail(f"file missing: {fname}")
        return

    data = path.read_bytes()
    actual_sha = hashlib.sha256(data).hexdigest()

    manifest = json.loads((FINAL / "manifest.json").read_text())
    man_entry = next((p for p in manifest["pdfs"] if p["file"] == fname), None)
    if man_entry is None:
        fail(f"not in manifest.json: {fname}")
        return

    # SHA-256
    if actual_sha != man_entry["sha256"]:
        fail(f"SHA-256 mismatch: manifest={man_entry['sha256'][:16]}... actual={actual_sha[:16]}...")
    else:
        pass_check("SHA-256 matches manifest")

    # File size
    if len(data) != man_entry["bytes"]:
        fail(f"size mismatch: manifest={man_entry['bytes']} actual={len(data)}")
    else:
        pass_check(f"file size {len(data)} bytes matches manifest")

    # Page count and dimensions
    doc = pymupdf.open(path)
    actual_pages = len(doc)
    if actual_pages != man_entry["pages"]:
        fail(f"page count mismatch: manifest={man_entry['pages']} actual={actual_pages}")
    else:
        pass_check(f"page count {actual_pages} matches manifest")

    for i, page in enumerate(doc):
        w, h = page.rect.width, page.rect.height
        if abs(w - 595.28) > 1 or abs(h - 841.89) > 1:
            fail(f"page {i+1} not A4: {w:.0f}x{h:.0f}")
    doc.close()

    text = extract_text(path)

    # Report ID
    expected_rid = expected["report_id"]
    if expected_rid not in text:
        fail(f"report ID {expected_rid} not found in PDF text")
    else:
        pass_check(f"report ID {expected_rid} present")

    # Version
    if str(expected["version"]) in text:
        pass_check(f"version {expected['version']} reference present")
    else:
        fail(f"version {expected['version']} not found")

    # No unresolved EVID placeholders
    unresolved = re.findall(r"\[EVID:[^\]]+\]", text)
    if unresolved:
        fail(f"unresolved EVID placeholders: {unresolved}")
    else:
        pass_check("no unresolved [EVID:...] placeholders")

    # Scenario-specific checks
    scenario = expected["scenario"]
    mode = expected["mode"]
    if scenario == "A":
        _verify_scenario_a(text, mode)
    elif scenario == "B":
        _verify_scenario_b(text)
    elif scenario == "C":
        _verify_scenario_c(text)
    elif scenario == "D":
        _verify_scenario_d(text)
    elif scenario == "E":
        _verify_scenario_e(text)


def _verify_scenario_a(text: str, mode: str) -> None:
    """Scenario A: Brand impersonation evidence grounding."""
    # DNS (E1) should NOT be cited as evidence of brand similarity
    brand_similarity_mentions = [
        m for m in re.findall(r".{0,60}brand.similar.{0,60}", text, re.IGNORECASE)
    ]
    for m in brand_similarity_mentions:
        if "E1" in m:
            fail(f"A: brand similarity claim cites E1 (DNS): '{m.strip()}'")

    # Visual similarity (E7) should be cited for brand similarity claims
    if "E7" not in text and "ev-a-visual" not in text:
        fail("A: visual similarity claim missing E7 (visual evidence) reference")

    # TLS certificate (E5) should be cited for TLS claims
    if "E5" not in text and "ev-a-tls" not in text:
        fail("A: TLS certificate claim missing E5 (TLS evidence) reference")

    # Historical observations should be present in detailed mode
    if mode == "detailed":
        if "historical" not in text.lower() and "2026-11-20" not in text:
            fail("A: historical observations missing from detailed report")

    # Provider metadata should be labeled as illustrative/synthetic
    provider_text = ""
    for line in text.split("\n"):
        if "Provider" in line or "provider" in line.lower():
            provider_text += line
    if "Illustrative" not in provider_text and "synthetic" not in provider_text.lower():
        fail("A: provider metadata not labeled as illustrative/synthetic")


def _verify_scenario_b(text: str) -> None:
    """Scenario B: Incomplete investigation."""
    # Registration evidence is missing, not stale or redacted
    reg_mentions = re.findall(r".{0,80}registration.{0,80}", text, re.IGNORECASE)
    for m in reg_mentions:
        if "stale" in m.lower() or "redacted" in m.lower():
            fail(f"B: registration described as stale/redacted: '{m.strip()}'")

    # DNS verification recommendation should reference E1
    if "E1" not in text and "ev-b-dns" not in text:
        fail("B: DNS verification recommendation missing E1 (ev-b-dns) reference")

    # No TLS observations should be referenced as existing
    # Scenario B explicitly states "No TLS certificate observations were recorded"
    # in infrastructure_findings, so any TLS mention is about collecting TLS
    # evidence, not TLS evidence existing.
    tls_mentions = re.findall(r".{0,100}TLS certificate.{0,100}", text, re.IGNORECASE | re.DOTALL)
    tls_present = [
        m for m in tls_mentions
        if not re.search(r"\bno\b.{0,100}TLS certificate", m, re.IGNORECASE | re.DOTALL)
    ]
    if tls_present:
        fail(f"B: TLS certificate presented as existing evidence: '{tls_present[0].strip()}'")

    # UNDETERMINED classification
    if "UNDETERMINED" not in text:
        fail("B: UNDETERMINED classification not found")


def _verify_scenario_c(text: str) -> None:
    """Scenario C: Ambiguous domain."""
    # TLS certificate should mention SAN somewhere in the document
    if "SAN" not in text:
        fail("C: TLS certificate claim missing SAN reference in document")
    # TLS should be mentioned alongside SAN
    if not re.search(r"TLS.*SAN|SAN.*TLS", text, re.IGNORECASE | re.DOTALL):
        fail("C: TLS certificate claim missing SAN reference near TLS mention")

    # Website should mention forms count
    if "form" not in text.lower():
        fail("C: website inspection missing forms observation")

    # Threat intel should reference E3
    if "E3" not in text and "ev-c-ti" not in text:
        fail("C: threat intelligence reassessment missing E3 (ev-c-ti) reference")

    # Content comparison should reference E5/E6
    if not ("E5" in text or "ev-c-visual" in text):
        fail("C: content comparison missing E5 (visual) reference")
    if not ("E6" in text or "ev-c-web" in text):
        fail("C: content comparison missing E6 (website) reference")

    # No claim of TLS validity establishing legitimacy
    legitimacy_claims = re.findall(
        r".{0,80}(legitimate|safety|safe).{0,80}", text, re.IGNORECASE
    )
    for m in legitimacy_claims:
        if "TLS" in m and "not" not in m.lower():
            fail(f"C: TLS validity used as proof of legitimacy: '{m.strip()}'")


def _verify_scenario_d(text: str) -> None:
    """Scenario D: Stress test integrity."""
    # Distinct report ID
    if "RPT-2026-0142" in text and "RPT-2026-0146" not in text:
        fail("D: stress test uses wrong report ID RPT-2026-0142 instead of RPT-2026-0146")

    # Distinct snapshot ID
    if "snap-a1b2c3d4" in text and "snap-stress-0146" not in text:
        fail("D: stress test uses wrong snapshot ID snap-a1b2c3d4")

    # No header-only tables
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if "Priority" in line and "Recommended action" in line:
            j = i + 1
            while j < len(lines) and not lines[j].strip():
                j += 1
            if j < len(lines):
                next_line = lines[j].strip()
                if next_line.startswith(tuple(str(n) + "." for n in range(1, 18))):
                    fail(f"D: header-only recommendation table at line {i+1}: next is '{next_line[:60]}'")

    # No bare E1-E8 references (should be suffixed like E1-0)
    bare_refs = re.findall(r"\bE[1-8]\b(?![-\d])", text)
    if bare_refs:
        fail(f"D: stress test uses unprefixed E-references: {set(bare_refs)}")


def _verify_scenario_e(text: str) -> None:
    """Scenario E: AI replay provenance."""
    # Provider should be mentioned
    if "Kilo" not in text:
        fail("E: Kilo provider not mentioned in replay PDF")

    # Request ID should be present
    if "gen-1796452069-e8783S7j85WraUEijR95" not in text:
        fail("E: original request ID not found")

    # Model should be nvidia/nemotron-3.5-super-vl:free
    if "nvidia/nemotron-3.5-super-vl:free" not in text:
        fail("E: model identifier nvidia/nemotron-3.5-super-vl:free not found")

    # Should NOT have separate requested/returned model fields both set to 3.5
    if "Requested:" in text and "Returned:" in text:
        req_line = ret_line = ""
        for line in text.split("\n"):
            if "Requested:" in line:
                req_line = line
            if "Returned:" in line:
                ret_line = line
        if req_line and ret_line:
            req_val = req_line.split("Requested:")[-1].strip()
            ret_val = ret_line.split("Returned:")[-1].strip()
            if req_val == ret_val and req_val != "Not recorded":
                fail(f"E: requested and returned model both set to {req_val} without source basis")

    # Stale DNS language: should say "was observed" not "resolves"
    if "resolves to 192.0.2.10" in text:
        fail("E: stale DNS described as current resolution ('resolves to')")

    # Should say "was observed at" or similar past-tense
    if "was observed at the recorded timestamp" not in text:
        fail("E: missing freshness-aware language for stale observation")

    # Controlled replay disclosure
    if "Controlled replay" not in text and "controlled replay" not in text.lower():
        fail("E: controlled replay disclosure missing")

    # No unresolved evidence references
    if "[EVID:" in text:
        fail("E: unresolved [EVID:...] placeholder in replay PDF")


def main() -> int:
    print("PEEP-05C-FINAL-ACCEPTANCE: Automated Artifact Verification")
    print("=" * 60)

    manifest_path = FINAL / "manifest.json"
    if not manifest_path.exists():
        print("FAIL: manifest.json not found")
        return 1
    manifest = json.loads(manifest_path.read_text())

    for fname, expected in EXPECTED_PDFS.items():
        verify_pdf(fname, expected)

    print("\n" + "=" * 60)
    if FAILURES:
        print(f"ACCEPTANCE VERIFICATION FAILED: {len(FAILURES)} issue(s)")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print("ACCEPTANCE VERIFICATION PASSED: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
