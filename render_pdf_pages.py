"""Render every page of every PEEP-05C-PDF PDF to PNG for visual QA."""
import json
import hashlib
import sys
from pathlib import Path
import pymupdf

ROOT = Path(__file__).parent
OUT = ROOT / "docs" / "peep" / "artifacts" / "peep05c_pdf"
if "--final" in sys.argv:
    OUT = OUT / "final"
PREV = OUT / "previews"
PREV.mkdir(exist_ok=True)

manifest = json.loads((OUT / "manifest.json").read_text())
for entry in manifest["pdfs"]:
    path = ROOT / entry["path"] if "path" in entry else OUT / entry["file"]
    doc = pymupdf.open(path)
    entry["pages"] = len(doc)
    entry["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    entry["page_sizes"] = [f"{p.rect.width:.0f}x{p.rect.height:.0f}" for p in doc]
    base = path.stem
    for previous in PREV.glob(f"{base}_p*.png"):
        previous.unlink()
    for i, page in enumerate(doc):
        pix = page.get_pixmap(matrix=pymupdf.Matrix(2, 2), alpha=False)
        pix.save(PREV / f"{base}_p{i+1}.png")
    print(f"{path.name}: {len(doc)} page(s), rendered")
manifest["previews_dir"] = str(PREV.relative_to(ROOT))
(OUT / "manifest.json").write_text(json.dumps(manifest, indent=2))
