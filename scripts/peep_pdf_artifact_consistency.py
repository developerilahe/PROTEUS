"""Automated artifact consistency check for PEEP-05C-PDF-CLOSURE.

Fails if any PDF hash, page count, report identity, or review record
disagrees with the authoritative portfolio. All records are derived from
the exact delivered files under docs/peep/artifacts/peep05c_pdf/final/.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pymupdf

ROOT = Path(__file__).resolve().parents[1]
FINAL = ROOT / "docs" / "peep" / "artifacts" / "peep05c_pdf" / "final"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    issues: list[str] = []

    manifest = _load(FINAL / "manifest.json")
    visual_review = _load(FINAL / "visual-review.json")

    manifest_pdfs = {p["file"]: p for p in manifest["pdfs"]}
    review_pdfs = {p["file"]: p for p in visual_review["pdfs"]}

    # Every PDF in the manifest must exist and match its hash/page count.
    for entry in manifest["pdfs"]:
        fname = entry["file"]
        path = FINAL / fname
        if not path.exists():
            issues.append(f"{fname}: missing from artifact directory")
            continue
        data = path.read_bytes()
        actual_sha = hashlib.sha256(data).hexdigest()
        if actual_sha != entry["sha256"]:
            issues.append(
                f"{fname}: manifest SHA mismatch "
                f"(manifest={entry['sha256'][:12]}... actual={actual_sha[:12]}...)"
            )
        doc = pymupdf.open(path)
        actual_pages = len(doc)
        if actual_pages != entry["pages"]:
            issues.append(
                f"{fname}: manifest page count mismatch "
                f"(manifest={entry['pages']} actual={actual_pages})"
            )
        doc.close()

    # Every PDF in the visual review must exist and match.
    for entry in visual_review["pdfs"]:
        fname = entry["file"]
        path = FINAL / fname
        if not path.exists():
            issues.append(f"{fname}: missing from artifact directory (visual review)")
            continue
        data = path.read_bytes()
        actual_sha = hashlib.sha256(data).hexdigest()
        if actual_sha != entry["sha256"]:
            issues.append(
                f"{fname}: visual review SHA mismatch "
                f"(review={entry['sha256'][:12]}... actual={actual_sha[:12]}...)"
            )
        doc = pymupdf.open(path)
        actual_pages = len(doc)
        if actual_pages != entry["pages"]:
            issues.append(
                f"{fname}: visual review page count mismatch "
                f"(review={entry['pages']} actual={actual_pages})"
            )
        doc.close()

    # Manifest and visual review must cover the same set of files.
    only_in_manifest = set(manifest_pdfs) - set(review_pdfs)
    only_in_review = set(review_pdfs) - set(manifest_pdfs)
    if only_in_manifest:
        issues.append(f"PDFs in manifest but not visual review: {sorted(only_in_manifest)}")
    if only_in_review:
        issues.append(f"PDFs in visual review but not manifest: {sorted(only_in_review)}")

    # Report IDs and versions must match between manifest and visual review.
    for fname in set(manifest_pdfs) & set(review_pdfs):
        m = manifest_pdfs[fname]
        v = review_pdfs[fname]
        if m.get("report_id") != v.get("report_id"):
            issues.append(
                f"{fname}: report ID mismatch "
                f"(manifest={m.get('report_id')} review={v.get('report_id')})"
            )
        if m.get("version") != v.get("version"):
            issues.append(
                f"{fname}: version mismatch "
                f"(manifest={m.get('version')} review={v.get('version')})"
            )
        if m.get("mode") != v.get("mode"):
            issues.append(
                f"{fname}: mode mismatch "
                f"(manifest={m.get('mode')} review={v.get('mode')})"
            )

    if issues:
        print("ARTIFACT CONSISTENCY CHECK FAILED:")
        for issue in issues:
            print(f"  - {issue}")
        return 1
    print(
        f"ARTIFACT CONSISTENCY CHECK PASSED: "
        f"{len(manifest['pdfs'])} PDFs, all records consistent."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
