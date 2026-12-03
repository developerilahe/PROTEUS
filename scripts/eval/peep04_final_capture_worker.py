"""Network-none, nonprivileged controlled fixture worker using BrowserService."""
import asyncio
from dataclasses import asdict
from enum import Enum
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import threading

from core.inspection.browser import BrowserService
from core.inspection.models import InspectionConfig

HTML = b"""<!doctype html><meta charset=utf-8><title>Northwind controlled account</title>
<style>body{font:24px Arial;background:#edf3fa;padding:60px}main{background:white;padding:40px;
max-width:700px;border:3px solid navy}h1{color:navy}</style>
<main><h1>Northwind</h1><p>Controlled local account fixture. No real service.</p>
<form method=post action=/submit><label>Account <input name=user></label>
<label>Password <input type=password name=password></label><button>Continue</button></form>
<p>Inspection reference: PEEP04-FINAL-NORTHWIND</p></main>
<img src="http://169.254.169.254/latest/meta-data/">
<script>fetch('/submit',{method:'POST',body:'blocked-control'});window.open('/popup');</script>"""


class Fixture(BaseHTTPRequestHandler):
    requests = []
    body = HTML
    live_replay = False

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.requests.append({"method": "GET", "path": self.path})
        if self.live_replay and self.path != "/":
            self.send_error(404)
            return
        if self.path == "/redirect" and not self.live_replay:
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def do_POST(self):
        self.requests.append({"method": "POST", "path": self.path})
        self.send_error(405)


async def main():
    if os.getuid() == 0:
        raise ValueError("nonprivileged_worker_required")
    # Docker --network none must provide no non-loopback interfaces.
    if set(os.listdir("/sys/class/net")) != {"lo"}:
        raise ValueError("network_namespace_not_isolated")
    output = Path("/out")
    if (output/"source.html").exists():
        Fixture.body = (output/"source.html").read_bytes()
        if len(Fixture.body) > 262144:
            raise ValueError("html_capture_limit")
        Fixture.live_replay = True
    server = ThreadingHTTPServer(("127.0.0.1", 8765), Fixture)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    mapping = output / "fixture-map.json"
    targets = {"example.com": "http://127.0.0.1:8765/"}
    if not Fixture.live_replay:
        targets["example.org"] = "http://127.0.0.1:8765/redirect"
    mapping.write_text(json.dumps(targets))
    os.environ.update(PROTEUS_ENV="development", PROTEUS_INSPECTION_FIXTURE_ENABLED="1",
                      PROTEUS_INSPECTION_FIXTURE=str(mapping))
    service = BrowserService(InspectionConfig(screenshot_dir=str(output/"screenshots"),
        navigation_timeout=10, extraction_timeout=5, screenshot_timeout=5,
        max_concurrent_inspections=1, max_requests=30, javascript_enabled=False))
    results = []
    try:
        for domain, url in json.loads(mapping.read_text()).items():
            try:
                result = await asyncio.wait_for(service.inspect(
                    url, fixture_domain=domain, capture_html=True), timeout=30)
                record = asdict(result)
                record["fixture_domain"] = domain
                html = result.html.value
                if isinstance(html, str):
                    raw = html.encode()
                    name = domain + ".html"
                    (output/name).write_bytes(raw)
                    record["html_artifact"] = {"name": name, "sha256": hashlib.sha256(raw).hexdigest(),
                                               "bytes": len(raw)}
                # HTML is external inert evidence, not embedded in aggregate result.
                record["html"]["value"] = None
                results.append(record)
            except Exception as exc:
                results.append({"fixture_domain": domain, "url": url, "final_url": None,
                                "outcome": type(exc).__name__,
                                "worker_diagnostic": str(exc)[:6000]})
    finally:
        await service.stop()
        server.shutdown()
        server.server_close()
    assert not any(r["method"] == "POST" for r in Fixture.requests), "form_submission_reached_server"
    result = {"network": "none", "uid": os.getuid(), "fixture_requests": Fixture.requests,
              "public_targets": 0, "records": results, "browser_stopped": not service.is_started}
    (output/"capture.json").write_text(json.dumps(result, indent=2,
        default=lambda x: x.value if isinstance(x, Enum) else str(x))+"\n")
    print(json.dumps({"captures": len(results), "public_targets": 0, "browser_stopped": not service.is_started}))


if __name__ == "__main__":
    asyncio.run(main())
