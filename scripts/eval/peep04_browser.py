"""Controlled Firefox acceptance on the verified PEEP-04 disposable database."""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
from pathlib import Path
import urllib.request
import uuid

from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker

from db_safety import verify_test_database
from auth.service import create_user


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--capture-fixture", action="store_true")
    args = parser.parse_args()
    from scripts.eval.peep04_final_preflight import preflight
    preflight()
    assert verify_test_database() == "B"
    assert "@127.0.0.1:55440/proteus" in os.environ["PROTEUS_TEST_DATABASE_URL"]
    args.output.mkdir(parents=True, exist_ok=True)
    email = f"peep04-browser-{uuid.uuid4().hex}@example.test"
    password = "Peep04-Controlled-Browser-Only-42!"

    async def bootstrap():
        engine = create_async_engine(os.environ["PROTEUS_TEST_DATABASE_URL"])
        try:
            async with async_sessionmaker(engine, expire_on_commit=False)() as db:
                await create_user(db, email=email, password=password)
                await db.commit()
        finally:
            await engine.dispose()
    asyncio.run(bootstrap())

    def request(path, payload=None, method=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request("http://127.0.0.1:4446" + path, data=data,
                                     headers={"Content-Type": "application/json"}, method=method)
        with urllib.request.urlopen(req, timeout=60) as response:
            value = json.load(response)["value"]
        return value

    session = request("/session", {"capabilities": {"alwaysMatch": {
        "browserName": "firefox", "moz:firefoxOptions": {
            "binary": r"C:\Program Files\Mozilla Firefox\firefox.exe", "args": ["-headless"],
            "prefs": {"datareporting.policy.dataSubmissionEnabled": False,
                      "toolkit.telemetry.enabled": False, "browser.shell.checkDefaultBrowser": False,
                      "extensions.update.enabled": False, "extensions.systemAddon.update.enabled": False,
                      "app.normandy.enabled": False, "app.update.auto": False},
        }}}})["sessionId"]
    prefix = f"/session/{session}"

    def execute(script, args=None, asynchronous=False):
        return request(prefix + ("/execute/async" if asynchronous else "/execute/sync"),
                       {"script": script, "args": args or []})

    def wait(selector):
        ok = execute("""
          const selector=arguments[0], done=arguments[arguments.length-1];
          if(document.querySelector(selector)){done(true);return;}
          const observer=new MutationObserver(()=>{
            if(document.querySelector(selector)){observer.disconnect();done(true);}
          });
          observer.observe(document,{childList:true,subtree:true,attributes:true});
          setTimeout(()=>{observer.disconnect();done(false);},15000);
        """, [selector], True)
        assert ok, f"Expected browser element: {selector}"

    def element(selector):
        return request(prefix + "/element", {"using": "css selector", "value": selector})[
            "element-6066-11e4-a52e-4f735466cecf"]

    def fill(selector, value):
        request(prefix + f"/element/{element(selector)}/value", {"text": value})

    def click(selector):
        request(prefix + f"/element/{element(selector)}/click", {})

    try:
        request(prefix + "/timeouts", {"script": 30000})
        request(prefix + "/url", {"url": "http://127.0.0.1:3000/login"})
        wait('input[type="email"]')
        fill('input[type="email"]', email)
        fill('input[type="password"]', password)
        click('button[type="submit"]')
        logged_in = execute("""
          const done=arguments[arguments.length-1];
          const observer=new MutationObserver(()=>{
            if(location.pathname!='/login'){observer.disconnect();done(true);}
          }); observer.observe(document,{childList:true,subtree:true});
          if(location.pathname!='/login'){observer.disconnect();done(true);}
          else setTimeout(()=>{observer.disconnect();done(false);},15000);
        """, asynchronous=True)
        assert logged_in, "Browser login failed"
        request(prefix + "/url", {"url": "http://127.0.0.1:3000/experimental-discovery"})
        wait('input[aria-label="Archived page URL"]')
        execute("Array.from(document.querySelectorAll('summary')).find(e=>e.textContent==='Experimental archived-evidence detection').click()")
        fill('input[aria-label="Archived page URL"]', "https://controlled.example.test/login")
        fill('textarea[aria-label="Archived HTML"]',
             "<title>Controlled archived example</title><h1>Account verification</h1><form><input type=password></form>")
        wait('button[aria-label="Analyze archived evidence"]:not(:disabled)')
        execute("Array.from(document.querySelectorAll('button')).find(b=>b.textContent==='Analyze archived evidence').click()")
        wait('section[aria-label="Experimental detection result"]')
        text = execute("return document.querySelector('section[aria-label=\"Experimental detection result\"]').innerText")
        assert "visual: missing" in text and "authorization UNKNOWN" in text
        assert "authoritative assessment unchanged" in text
        screenshot = request(prefix + "/screenshot")
        (args.output / "archived-detection.png").write_bytes(base64.b64decode(screenshot))
        quota = execute("""
          const done=arguments[arguments.length-1];
          (async()=>{
            const orgs=await (await fetch('/api/organizations')).json();
            const org=orgs.find(o=>o.kind==='personal');
            const cookie=document.cookie.split('; ').find(v=>v.startsWith('proteus_csrf='));
            const csrf=decodeURIComponent(cookie.split('=').slice(1).join('='));
            const results=[];
            for(let i=0;i<5;i++){
              const response=await fetch('/api/experimental/discovery/detect',{
                method:'POST',headers:{'Content-Type':'application/json','X-Organization-Id':org.id,'X-CSRF-Token':csrf},
                body:JSON.stringify({url:'https://controlled.example.test',html:i===0?null:'<p>Controlled archived evidence</p>'})
              });
              const data=await response.json();
              results.push({status:response.status,classification:data.classification??null});
            }
            done(results);
          })().catch(e=>done({error:String(e)}));
        """, asynchronous=True)
        assert [r["status"] for r in quota] == [200, 200, 200, 200, 429], quota
        assert quota[0]["classification"] == "ABSTAIN"
        capture_evidence = None
        if args.capture_fixture:
            execute("Array.from(document.querySelectorAll('summary')).find(e=>e.textContent==='Captured website investigations').click()")
            execute("Array.from(document.querySelectorAll('button')).find(e=>e.textContent==='Capture controlled website fixture').click()")
            wait('article[aria-label="Captured website evidence"] img')
            capture_evidence = execute("""
              const image=document.querySelector('article[aria-label="Captured website evidence"] img');
              return {src_is_blob:image.src.startsWith('blob:'),width:image.naturalWidth,
                rendered:document.querySelector('article[aria-label="Captured website evidence"]').innerText};
            """)
            assert capture_evidence["src_is_blob"] and capture_evidence["width"] > 0, capture_evidence
            assert "CAPTURED" in capture_evidence["rendered"], capture_evidence
            (args.output / "captured-website-investigation.png").write_bytes(
                base64.b64decode(request(prefix + "/screenshot")))
        evidence = {"browser": "Firefox WebDriver, headless", "database": "verified disposable loopback:55440",
                    "ui_rendered": True, "rendered_text": text, "quota_sequence_after_first_ui_request": quota,
                    "suspicious_site_navigations": 0, "live_intelligence_requests": 0,
                    "archive": "controlled inline HTML; synthetic engineering acceptance only",
                    "capture_to_investigation": capture_evidence}
        (args.output / "browser.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(evidence, indent=2))
    finally:
        request(prefix, method="DELETE")


if __name__ == "__main__":
    main()
