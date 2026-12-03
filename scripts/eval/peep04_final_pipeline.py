"""Actual isolated fixture capture -> pinned inference -> tenant evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import shutil
from uuid import uuid4

from core.experimental.inspection_evidence import EvidenceStore
from core.experimental.detection_inference import Detector
from core.experimental.detection_refinement import refine
from experiments.detection.embeddings import VisionEncoder, nearest_reference
from experiments.detection.visual import ocr_image, identify_text

ROOT = Path(__file__).resolve().parents[2]
IMAGE = "sha256:13869afbe0430f02dec82c67c244538a086ce35bafd7b9e9efd6899eb9bd822e"
SECCOMP_SHA = "cc3e61cabda6bbc1e53e54d27ba4d55a9d3be829b6dd1a596f4a7b31b1cc7849"


def pipeline(research, models, vision_model, tenant, acquired=None):
    capture = Path(research).resolve()/"captures"/str(uuid4())
    capture.mkdir(parents=True)
    try:
        return _pipeline(research, models, vision_model, tenant, capture, acquired)
    finally:
        shutil.rmtree(capture)


def _pipeline(research, models, vision_model, tenant, capture, acquired):
    research = Path(research).resolve()
    store = EvidenceStore(research/"evidence")
    seccomp = research/"seccomp_profile.json"
    if hashlib.sha256(seccomp.read_bytes()).hexdigest() != SECCOMP_SHA:
        raise ValueError("seccomp_integrity_failure")
    if acquired is not None:
        if len(acquired["body"]) > 262144:
            raise ValueError("html_capture_limit")
        (capture/"source.html").write_bytes(acquired["body"])
    container = "peep04-capture-"+uuid4().hex[:12]
    command = ["docker", "run", "--rm", "--name", container, "--network", "none", "--user", "1001:1001",
        "--cap-drop", "ALL", "--cap-add", "SYS_CHROOT", "--security-opt", "no-new-privileges",
        "--security-opt", f"seccomp={seccomp}", "--pids-limit", "256", "--memory", "1g",
        "--cpus", "2", "--shm-size", "256m",
        "-v", f"{ROOT/'core'}:/work/core:ro", "-v", f"{ROOT/'data/identity'}:/work/data/identity:ro",
        "-v", f"{ROOT/'scripts/eval/peep04_final_capture_worker.py'}:/work/worker.py:ro",
        "-v", f"{capture}:/out", "-w", "/work", "--entrypoint", "python", IMAGE, "worker.py"]
    try:
        subprocess.run(command, check=True, capture_output=True, timeout=18 if acquired else 90)
    finally:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True, timeout=15)
    raw = json.loads((capture/"capture.json").read_text())
    detector = Detector(Path(models), "70bf19647d87c6e887b4565df166d15d9c072eae052c05988ddd8ec1468839da")
    encoder = VisionEncoder(Path(vision_model))
    records = []
    for row in raw["records"]:
        html = None
        screenshot = None
        if row.get("html_artifact"):
            artifact = row["html_artifact"]
            html_bytes = (capture/artifact["name"]).read_bytes()
            if hashlib.sha256(html_bytes).hexdigest() != artifact["sha256"]:
                raise ValueError("captured_html_integrity_failure")
            html = html_bytes.decode("utf-8")
        visual = {"ocr_status": "UNAVAILABLE", "clip_status": "UNAVAILABLE",
                  "brand": "UNKNOWN", "authorization": "UNKNOWN"}
        refs = row.get("screenshots", {}).get("value", {})
        if refs.get("viewport"):
            ref = refs["viewport"]
            matches = list((capture/"screenshots").glob("*/"+ref["reference_id"]+".png"))
            if len(matches) != 1:
                raise ValueError("screenshot_reference_mismatch")
            screenshot = matches[0].read_bytes()
            if hashlib.sha256(screenshot).hexdigest() != ref["sha256"]:
                raise ValueError("captured_screenshot_integrity_failure")
            ocr = ocr_image(matches[0])
            vector = encoder.embed(matches[0])
            visual = {"ocr_status": ocr["status"], "ocr_text": ocr.get("text", "")[:4000],
                      "brand_reference": identify_text(ocr.get("text", ""), {"Northwind": ["Northwind"]}),
                      "clip_status": "AVAILABLE", "embedding_dimensions": len(vector),
                      "reference_similarity": nearest_reference(vector, {}),
                      "gallery_status": "NO_QUALIFIED_REAL_BRAND_GALLERY", "authorization": "UNKNOWN"}
        requested = acquired["requested_url"] if acquired else row.get("url")
        if not requested:
            # Worker failure has no page observation or invented input.
            continue
        if acquired:
            html = acquired["body"].decode("utf-8", "replace")
        detection = refine(detector.detect(requested, html), reachable=bool(html or screenshot))
        blocked_redirect = any(r.get("reason") == "ssrf_blocked" and 300 <= r.get("status_code", 0) < 400
                               for r in row.get("redirects", {}).get("value", []))
        status = ("REDIRECT_BLOCKED" if blocked_redirect else "CAPTURED" if screenshot and html
                  else "PARTIAL" if screenshot or html else "UNAVAILABLE")
        metadata = {
            "population": "PUBLIC_HTML_OFFLINE_RENDER" if acquired else "CONTROLLED_LOCAL_FIXTURE",
            "requested_url": requested,
            "final_url": acquired["final_url"] if acquired else row.get("final_url"),
            "capture_timestamp": row.get("inspection_started_at"),
            "status": status,
            "modality_status": {"screenshot": "AVAILABLE" if screenshot else "SCREENSHOT_UNAVAILABLE",
                                "html": "AVAILABLE" if html else "HTML_UNAVAILABLE"},
            "blocked_resource_count": sum(r.get("reason") == "ssrf_blocked"
                                          for r in row.get("redirects", {}).get("value", [])),
            "title": row.get("title"), "redirects": acquired["redirects"] if acquired else row.get("redirects"),
            "forms": row.get("forms"),
            "http_status": acquired["status"] if acquired else row.get("http_status"),
            "detection": detection, "visual": visual,
            "infrastructure": {"status": "PINNED_PUBLIC_FETCH" if acquired else "CONTROLLED_FIXTURE_NOT_LIVE_DNS"},
            "limitations": ["JavaScript disabled for noninteractive capture", "Brand resemblance is not authorization",
                            "No labelled multimodal classification claim",
                            "Public mode renders acquired HTML offline without external assets; not a full live-browser rendering"],
        }
        records.append(store.put(tenant, metadata, screenshot=screenshot, html=html))
    return records


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--research", required=True)
    parser.add_argument("--models", required=True)
    parser.add_argument("--vision-model", required=True)
    parser.add_argument("--tenant", required=True)
    args = parser.parse_args()
    print(json.dumps(pipeline(args.research, args.models, args.vision_model, args.tenant), indent=2))
