"""Make numbered visual review sheets from final PNGs, without changing PDFs."""
import json
from pathlib import Path
from PIL import Image, ImageDraw

root = Path(__file__).resolve().parents[1] / "docs/peep/artifacts/peep05c_pdf/final"
manifest = json.loads((root / "manifest.json").read_text())
pages = [(entry["file"], n) for entry in manifest["pdfs"]
         for n in range(1, entry["pages"] + 1)]
for start in range(0, len(pages), 4):
    sheet = Image.new("RGB", (1600, 2320), "#cbd5e1")
    draw = ImageDraw.Draw(sheet)
    for i, (name, number) in enumerate(pages[start:start + 4]):
        image = Image.open(root / "previews" / f"{Path(name).stem}_p{number}.png")
        image.thumbnail((790, 1118))
        x, y = (i % 2) * 800 + 5, (i // 2) * 1160 + 32
        sheet.paste(image, (x, y))
        draw.text((x, y - 22), f"{start+i+1}: {name} / page {number}", fill="black")
    sheet.save(root / "previews" / f"review-sheet-{start // 4 + 1}.png")
