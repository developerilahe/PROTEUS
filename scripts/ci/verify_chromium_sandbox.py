"""CI-only fail-closed verification that Chromium is actually sandboxed.

This script deliberately launches Chromium with ``chromium_sandbox=True`` and
checks Linux runtime evidence. It never passes ``--no-sandbox`` and never
falls back to an unsandboxed browser. A missing or ambiguous indicator fails.
"""
from __future__ import annotations

import asyncio
import contextlib
import io
import os
import sys
from pathlib import Path

if not sys.platform.startswith("linux"):
    raise SystemExit("sandbox verification requires Linux (/proc inspection)")

if os.geteuid() == 0:
    raise SystemExit("Chromium must run as a non-root user for sandbox verification")


def _cmdline(pid: int) -> str:
    try:
        return (Path("/proc") / str(pid) / "cmdline").read_bytes().replace(b"\0", b" ").decode(
            "utf-8", errors="replace"
        )
    except OSError:
        return ""


def _status(pid: int) -> dict[str, str]:
    result: dict[str, str] = {}
    try:
        text = (Path("/proc") / str(pid) / "status").read_text(encoding="utf-8")
    except OSError:
        return result
    for line in text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            result[key] = value.strip()
    return result


def _userns_inode(pid: int) -> int | None:
    try:
        return os.stat(f"/proc/{pid}/ns/user").st_ino
    except OSError:
        return None


def collect_evidence() -> dict:
    """Inspect live Chromium processes after a sandboxed launch."""
    browser_pid = None
    renderers: list[int] = []
    all_cmds: list[str] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        cmd = _cmdline(pid)
        if "chrome" not in cmd and "chromium" not in cmd:
            continue
        all_cmds.append(cmd)
        if "--type=renderer" in cmd:
            renderers.append(pid)
        elif "--type=" not in cmd and "remote-debugging-pipe" in cmd:
            browser_pid = pid

    if browser_pid is None:
        raise SystemExit("SANDBOX_VERIFY_FAIL: browser process not found")
    if not renderers:
        raise SystemExit("SANDBOX_VERIFY_FAIL: no sandboxed renderer process found")

    browser_ns = _userns_inode(browser_pid)
    browser_status = _status(browser_pid)
    if browser_ns is None:
        raise SystemExit("SANDBOX_VERIFY_FAIL: browser user namespace unavailable")

    renderer_evidence = []
    for pid in renderers:
        status = _status(pid)
        renderer_ns = _userns_inode(pid)
        renderer_evidence.append(
            {
                "pid": pid,
                "no_new_privs": status.get("NoNewPrivs"),
                "seccomp": status.get("Seccomp"),
                "cap_eff": status.get("CapEff"),
                "uid": status.get("Uid"),
                "user_ns": renderer_ns,
                "separate_userns": renderer_ns is not None and renderer_ns != browser_ns,
            }
        )

    if any("--no-sandbox" in cmd for cmd in all_cmds):
        raise SystemExit("SANDBOX_VERIFY_FAIL: --no-sandbox present in Chromium arguments")

    # A sandboxed renderer has no effective capabilities (common when the
    # browser itself is unprivileged) or strictly fewer than the browser.
    browser_caps = browser_status.get("CapEff") or ""
    sane = [
        item
        for item in renderer_evidence
        if item["separate_userns"]
        and item["no_new_privs"] == "1"
        and item["seccomp"] == "2"
        and item["cap_eff"]
        and (
            item["cap_eff"].strip("0") == ""
            or (browser_caps and item["cap_eff"] != browser_caps)
        )
    ]
    if not sane:
        raise SystemExit(
            "SANDBOX_VERIFY_FAIL: no renderer with namespace separation, "
            "NoNewPrivs, seccomp and reduced capabilities: " + repr(renderer_evidence)
        )

    return {
        "browser_pid": browser_pid,
        "browser_cap_eff": browser_status.get("CapEff"),
        "renderers": renderer_evidence,
        "verified_renders": len(sane),
    }


async def _probe(stderr_sink: io.StringIO) -> dict:
    from playwright.async_api import async_playwright

    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(chromium_sandbox=True, headless=True)
        try:
            page = await browser.new_page()
            await page.goto("data:text/html,<title>sandbox-probe</title>")
            if await page.title() != "sandbox-probe":
                raise SystemExit("SANDBOX_VERIFY_FAIL: browser navigation failed")
            # Open an extra page so at least one renderer is live at inspection time.
            await browser.new_page()
            return collect_evidence()
        finally:
            await browser.close()


def main() -> None:
    sink = io.StringIO()
    with contextlib.redirect_stderr(sink):
        evidence = asyncio.run(_probe(sink))
    logs = sink.getvalue()
    if "No usable sandbox" in logs:
        raise SystemExit("SANDBOX_VERIFY_FAIL: Chromium reported 'No usable sandbox'")
    if "chromium_sandbox=True" not in Path(__file__).read_text(encoding="utf-8"):
        raise SystemExit("SANDBOX_VERIFY_FAIL: sandbox request not present in verifier")
    print("SANDBOX_VERIFY_OK")
    print("UID=" + str(os.geteuid()))
    print("BROWSER_PID=" + str(evidence["browser_pid"]))
    print("VERIFIED_RENDERS=" + str(evidence["verified_renders"]))
    print("RENDERER_EVIDENCE=" + repr(evidence["renderers"]))


if __name__ == "__main__":
    main()
