"""Fetch two checksum-pinned passive artifacts, with bounded request accounting."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
import urllib.request

ARTIFACTS = [
    {
        "name": "onnxruntime-1.32.0-cp314-cp314-win_amd64.whl",
        "url": "https://files.pythonhosted.org/packages/da/50/bcc038601b4c044f07925ac11dc04e8ad4bbea87db9b4b3a2ac0823c6ddb/onnxruntime-1.32.0-cp314-cp314-win_amd64.whl",
        "bytes": 17123630,
        "sha256": "2b08ee990d00ab2ee129c5e039f7339963335a4d76f5bd22bfb4f896ae1cec0a",
        "source": "PyPI published release metadata; ONNX Runtime 1.32.0",
        "license": "MIT",
    },
    {
        "name": "vision_model_quantized.onnx",
        "url": "https://huggingface.co/Xenova/clip-vit-base-patch32/resolve/main/onnx/vision_model_quantized.onnx",
        "bytes": 89117001,
        "sha256": "583fd1110a514667812fee7d684952aaf82a99b959760c8d7dca7e0ab9839299",
        "source": "Xenova ONNX conversion of openai/clip-vit-base-patch32; pinned LFS SHA256",
        "license": "MIT (publisher model card); one pretrained family",
    },
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    ledger = {"attempts": [], "artifacts": [], "transferred_bytes": 0,
              "financial_expenditure_usd": 0, "remote_code_executed": False}

    class Audit(urllib.request.BaseHandler):
        def https_request(self, request):
            parsed = urlsplit(request.full_url)
            host = parsed.hostname or ""
            if not any(host == suffix or host.endswith("." + suffix) for suffix in
                       ("pythonhosted.org", "huggingface.co", "hf.co")):
                raise ValueError("unapproved artifact host")
            if len(ledger["attempts"]) >= 10:
                raise ValueError("visual acquisition request cap reached")
            ledger["attempts"].append(urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", "")))
            return request

    opener = urllib.request.build_opener(Audit())
    try:
        for artifact in ARTIFACTS:
            path = args.output / artifact["name"]
            if path.exists():
                raise ValueError("artifact already exists; verify and reuse rather than downloading again")
            sha = hashlib.sha256()
            size = 0
            with opener.open(artifact["url"], timeout=60) as response, path.open("wb") as stream:
                while chunk := response.read(1024*1024):
                    size += len(chunk)
                    ledger["transferred_bytes"] += len(chunk)
                    if size > artifact["bytes"] or ledger["transferred_bytes"] > 110_000_000:
                        raise ValueError("visual transfer cap exceeded")
                    sha.update(chunk)
                    stream.write(chunk)
            if size != artifact["bytes"] or sha.hexdigest() != artifact["sha256"]:
                raise ValueError("artifact checksum or length mismatch")
            ledger["artifacts"].append({**artifact, "verified": True})
    finally:
        (args.output / "acquisition.json").write_text(json.dumps(ledger, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(ledger, indent=2))


if __name__ == "__main__":
    main()
