"""Stage 3 remediation: sandbox, sequential inspections, orchestrator, cleanup
(DEFECT-3-001/004)."""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import pytest_asyncio

import core.inspection.browser as browser_module
from core.inspection.browser import BrowserService
from core.inspection.models import InspectionConfig
from core.inspection.orchestrator import create_inspection_orchestrator
from core.models import Candidate, DnsFacts, Finding, Signal

PAGE = b"<html><head><title>Sequential Page</title></head><body><h1>seq</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: A003
        pass

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)


def _free_port() -> int:
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start_server(port: int) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def _snapshot() -> list[dict]:
    if os.name == "nt":
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine | ConvertTo-Json -Compress"],
            capture_output=True, text=True, timeout=30,
        )
        data = json.loads(out.stdout or "[]")
        return data if isinstance(data, list) else [data]
    procs: list[dict] = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as handle:
                cmd = handle.read().replace(b"\0", b" ").decode("latin-1").strip()
            with open(f"/proc/{entry}/stat") as handle:
                parts = handle.read().split()
            procs.append({
                "ProcessId": int(entry),
                "ParentProcessId": int(parts[3]),
                "Name": parts[1].strip("()"),
                "CommandLine": cmd,
            })
        except (OSError, ValueError, IndexError):
            continue
    return procs


def _descendants(pid: int, procs: list[dict]) -> list[dict]:
    by_parent: dict[int, list[dict]] = {}
    for proc in procs:
        by_parent.setdefault(proc.get("ParentProcessId") or 0, []).append(proc)
    found: list[dict] = []
    stack = [pid]
    while stack:
        current = stack.pop()
        for child in by_parent.get(current, []):
            found.append(child)
            stack.append(child["ProcessId"])
    return found


def _own_browser_processes() -> list[dict]:
    return [
        proc for proc in _descendants(os.getpid(), _snapshot())
        if "chrome" in (proc.get("Name") or "").lower()
        and proc.get("CommandLine")
    ]


def _alive_linux(pids: list[int]) -> set[int]:
    """Return only non-zombie processes from /proc.

    A zombie state Z has already exited; it remains visible until its parent
    reaps it and cannot run browser code. State follows the final ')' because
    comm may contain spaces or parentheses.
    """
    live: set[int] = set()
    for pid in pids:
        proc = Path(f"/proc/{pid}")
        if not proc.exists():
            continue
        try:
            stat = (proc / "stat").read_text(encoding="utf-8")
            state = stat.rsplit(")", 1)[1].split()[0]
        except (OSError, IndexError):
            continue
        if state not in {"Z", "X", "x"}:
            live.add(pid)
    return live


def _alive(pids: list[int]) -> set[int]:
    if not pids:
        return set()
    if os.name == "nt":
        joined = ",".join(str(pid) for pid in pids)
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             f"Get-Process -Id {joined} -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id"],
            capture_output=True, text=True, timeout=30,
        )
        return {int(line) for line in out.stdout.split() if line.strip().isdigit()}
    return _alive_linux(pids)


def test_alive_ignores_zombie_processes(monkeypatch: pytest.MonkeyPatch) -> None:
    """A reaped-pending zombie is not a live orphan browser process."""
    monkeypatch.setattr(Path, "exists", lambda self: True)
    monkeypatch.setattr(
        Path, "read_text", lambda self, **kwargs: "4242 (chrome) Z 1 2 3"
    )
    assert _alive_linux([4242]) == set()


def test_alive_detects_running_processes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "exists", lambda self: True)
    monkeypatch.setattr(
        Path, "read_text", lambda self, **kwargs: "4242 (chrome) S 1 2 3"
    )
    assert _alive_linux([4242]) == {4242}


@pytest.fixture(autouse=True)
def loopback_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    real = browser_module.is_destination_allowed

    def policy(url: str) -> bool:
        host = urlsplit(url).hostname or ""
        if host in ("127.0.0.1", "localhost"):
            return True
        return real(url)

    monkeypatch.setattr(browser_module, "is_destination_allowed", policy)
    monkeypatch.setattr(browser_module, "is_redirect_destination_allowed", policy)


@pytest.fixture(scope="module")
def server():
    port = _free_port()
    httpd = _start_server(port)
    yield port
    httpd.shutdown()
    httpd.server_close()


def _config(tmp_path) -> InspectionConfig:
    return InspectionConfig(
        navigation_timeout=10.0,
        extraction_timeout=5.0,
        capture_viewport_screenshot=False,
        screenshot_dir=str(tmp_path / "shots"),
    )


@pytest.mark.asyncio
async def test_effective_browser_launch_has_no_no_sandbox(server, tmp_path):
    service = BrowserService(_config(tmp_path))
    try:
        await service.start()
        processes = _own_browser_processes()
        assert processes, "no browser process found for this test"
        for proc in processes:
            assert "--no-sandbox" not in proc["CommandLine"]
        result = await service.inspect(f"http://127.0.0.1:{server}/")
        assert result.title.value == "Sequential Page"
    finally:
        await service.stop()


@pytest.mark.asyncio
async def test_three_sequential_inspections_share_one_browser(server, tmp_path, monkeypatch):
    service = BrowserService(_config(tmp_path))
    contexts = []
    await service.start()
    original = service._browser.new_context

    async def recording(*args, **kwargs):
        context = await original(*args, **kwargs)
        contexts.append(context)
        return context

    monkeypatch.setattr(service._browser, "new_context", recording)
    try:
        for _ in range(3):
            result = await service.inspect(f"http://127.0.0.1:{server}/")
            assert result.title.value == "Sequential Page"
            assert service._browser.is_connected()
    finally:
        await service.stop()

    assert len(contexts) == 3
    assert len({id(context) for context in contexts}) == 3
    assert service._browser is None
    assert service._playwright is None


@pytest.mark.asyncio
async def test_failed_inspection_then_successful_inspection(server, tmp_path):
    service = BrowserService(_config(tmp_path))
    await service.start()
    try:
        dead = _free_port()
        with pytest.raises(Exception):
            await service.inspect(f"http://127.0.0.1:{dead}/")
        result = await service.inspect(f"http://127.0.0.1:{server}/")
        assert result.title.value == "Sequential Page"
        assert service._browser.is_connected()
    finally:
        await service.stop()


@pytest.mark.asyncio
async def test_orchestrator_three_sequential_findings(tmp_path):
    ports = [_free_port() for _ in range(3)]
    servers = [_start_server(port) for port in ports]
    orchestrator = create_inspection_orchestrator(
        config=_config(tmp_path), max_inspections=3)
    try:
        findings = [
            Finding(
                brand="acme.test",
                candidate=Candidate(
                    domain=f"127.0.0.1:{port}", ascii_form=f"127.0.0.1:{port}",
                    registrable=f"127.0.0.1:{port}", family="homoglyph",
                    rule="test", technique="homoglyph", importance="High", weight=80,
                ),
                facts=DnsFacts(a_records=("127.0.0.1",), source="LIVE PUBLIC"),
                signals=(Signal("x", "x", 10),),
                tier="HIGH", similarity_pct=90, mutation_type="test",
            )
            for port in ports
        ]
        results = await orchestrator.inspect_findings(findings, brand="Acme")
        assert set(results) == {f"127.0.0.1:{port}" for port in ports}
        for schema in results.values():
            assert schema.title == "Sequential Page"
            assert schema.errors == []
    finally:
        await orchestrator._browser.stop()  # noqa: SLF001
        for httpd in servers:
            httpd.shutdown()
            httpd.server_close()


@pytest.mark.asyncio
async def test_shutdown_leaves_no_orphan_browser_processes(server, tmp_path):
    service = BrowserService(_config(tmp_path))
    # Earlier tests in a full-suite run may still own browser descendants of
    # this pytest process; only the processes launched by THIS service are
    # this test's shutdown responsibility.
    preexisting = {
        proc["ProcessId"] for proc in _own_browser_processes()
    }
    await service.start()
    await service.inspect(f"http://127.0.0.1:{server}/")
    await service.inspect(f"http://127.0.0.1:{server}/")
    browser_pids = [
        proc["ProcessId"] for proc in _own_browser_processes()
        if proc["ProcessId"] not in preexisting
    ]
    assert browser_pids
    await service.stop()

    # GitHub-hosted runners have shown browser processes in S state beyond 10s
    # after stop(); wait on actual process state for a longer bounded period.
    deadline = time.monotonic() + 30
    remaining = _alive(browser_pids)
    while remaining and time.monotonic() < deadline:
        await asyncio.sleep(0.25)
        remaining = _alive(browser_pids)
    states = {}
    for pid in remaining:
        if os.name == "nt":
            states[pid] = "windows"
            continue
        try:
            stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
            states[pid] = stat.rsplit(")", 1)[1].split()[0]
        except (OSError, IndexError):
            states[pid] = "unknown"
    assert not remaining, f"orphan browser processes: {remaining} states={states}"
    assert service._browser is None
    assert service._playwright is None
