"""Programmatic QA across every page: bounds, header/footer, page numbers."""
import json
import sys
import hashlib
from pathlib import Path
import pymupdf

ROOT = Path(__file__).parent
OUT = ROOT / "docs" / "peep" / "artifacts" / "peep05c_pdf"
if "--final" in sys.argv:
    OUT = OUT / "final"
man = json.loads((OUT / "manifest.json").read_text())
issues = []
for entry in man["pdfs"]:
    path = ROOT / entry["path"] if "path" in entry else OUT / entry["file"]
    entry["path"] = str(path.relative_to(ROOT))
    if hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
        issues.append(f"{entry['path']}: hash mismatch")
    doc = pymupdf.open(path)
    for i, page in enumerate(doc, 1):
        text = page.get_text()
        if abs(page.rect.width - 595.28) > 1 or abs(page.rect.height - 841.89) > 1:
            issues.append(f"{entry['path']} p{i}: not A4")
        if "PROTEUS" not in text:
            issues.append(f"{entry['path']} p{i}: missing PROTEUS header")
        if f"Page {i}" not in text:
            issues.append(f"{entry['path']} p{i}: missing page number")
        # bounds check: text blocks beyond page edges
        for b in page.get_text("blocks"):
            x0, y0, x1, y1 = b[:4]
            if x0 < 20 or x1 > page.rect.width - 15 or y0 < 15 or y1 > page.rect.height - 15:
                issues.append(f"{entry['path']} p{i}: text block out of bounds {x0:.0f},{y0:.0f},{x1:.0f},{y1:.0f}")
print("Pages checked:", sum(e["pages"] for e in man["pdfs"]))
print("Issues:", len(issues))
for x in issues[:20]: print(" -", x)
(OUT / "automated_qa.json").write_text(json.dumps({
    "pages_checked": sum(e["pages"] for e in man["pdfs"]),
    "issues": issues,
    "checks": ["SHA-256", "A4", "page-edge text bounds", "PROTEUS header", "page number"],
    "limitations": "Does not detect cell overlap, truncation, evidence integrity or visual quality.",
}, indent=2))
raise SystemExit(bool(issues))
