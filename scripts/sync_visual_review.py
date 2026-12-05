"""Sync visual-review.json with manifest.json after PDF regeneration."""
import json
from pathlib import Path

root = Path(__file__).resolve().parents[1]
final = root / "docs/peep/artifacts/peep05c_pdf" / "final"

manifest = json.loads((final / "manifest.json").read_text(encoding="utf-8"))
review = json.loads((final / "visual-review.json").read_text(encoding="utf-8"))

# Build review pdfs from manifest, preserving review-only fields
review_pdfs = []
for m in manifest["pdfs"]:
    entry = {
        "file": m["file"],
        "pages": len(m.get("page_sizes", [])),
        "sha256": m["sha256"],
        "report_id": m.get("report_id", ""),
        "version": m.get("version", 1),
        "mode": m["mode"],
        "page_sizes": m.get("page_sizes", []),
    }
    review_pdfs.append(entry)

review["pdfs"] = review_pdfs
review["passes"][0]["pages"] = sum(p["pages"] for p in review_pdfs)
review["passes"][1]["pages"] = sum(p["pages"] for p in review_pdfs)

(final / "visual-review.json").write_text(
    json.dumps(review, indent=2), encoding="utf-8"
)
print("Synced visual-review.json with manifest.json")
