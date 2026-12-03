"""Local OCR brand evidence. Appearance never establishes authorization."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import unicodedata

from PIL import Image


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", text).casefold()).strip()


def identify_text(text: str, aliases: dict[str, list[str]], common_words=()) -> dict:
    text = normalize(text)
    common = {normalize(word) for word in common_words}
    matches = []
    for brand, names in aliases.items():
        found = []
        for alias in names:
            name = normalize(alias)
            if len(name) < 3 or name in common:
                continue
            if re.search(r"(?<!\w)" + re.escape(name) + r"(?!\w)", text):
                found.append(name)
        if found:
            matches.append({"brand": brand, "matched_aliases": sorted(set(found))})
    matches.sort(key=lambda item: (-max(len(a) for a in item["matched_aliases"]), item["brand"]))
    # Multiple brands may be payment or SSO providers: never force a unique target.
    return {"status": "MATCH" if len(matches) == 1 else "AMBIGUOUS" if matches else "UNKNOWN",
            "brand": matches[0]["brand"] if len(matches) == 1 else None,
            "top3": matches[:3], "authorization": "UNKNOWN",
            "phishing_classification": "NOT_COMPUTABLE", "source": "local_ocr_text"}


def ocr_image(path: Path) -> dict:
    path = path.resolve()
    if os.name != "nt":
        return {"status": "UNAVAILABLE", "reason": "Windows local OCR runtime required"}
    if str(path).startswith("\\\\") or path.stat().st_size > 12_000_000:
        raise ValueError("bounded local image required")
    with Image.open(path) as image:
        if image.width * image.height > 10_000_000 or max(image.size) > 4096:
            raise ValueError("OCR image dimensions exceed bounds")
        image.verify()
    script = Path(__file__).resolve().parents[2] / "scripts/eval/peep04_windows_ocr.ps1"
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-File", str(script), "-ImagePath", str(path)],
        capture_output=True, text=True, encoding="utf-8-sig", timeout=30, check=False,
    )
    if result.returncode:
        return {"status": "UNAVAILABLE", "reason": "Local OCR failed"}
    payload = json.loads(result.stdout)
    return {"status": "AVAILABLE", **payload}


def combine_brand_evidence(ocr: dict, image_match: dict) -> dict:
    brands = {item["brand"] for item in (ocr, image_match)
              if item.get("status") == "MATCH" and item.get("brand")}
    conflict = len(brands) > 1 or ocr.get("status") == "AMBIGUOUS"
    return {
        "status": "CONFLICTING" if conflict else "MATCH" if brands else "UNKNOWN",
        "brand": next(iter(brands)) if len(brands) == 1 and not conflict else None,
        "authorization": "UNKNOWN", "phishing_classification": "NOT_COMPUTABLE",
        "ocr": ocr, "image_reference_match": image_match,
    }
