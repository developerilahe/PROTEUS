from __future__ import annotations

import json
import re
from typing import Any, Awaitable, Callable, Iterable
from urllib.parse import urlparse

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


def normalize_domain(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    val = raw.strip().lower()
    if "://" in val:
        val = urlparse(val).hostname or ""
    val = val.split("/")[0].split(":")[0].strip(".")
    if val.startswith("*."):
        val = val[2:]
    return val if DOMAIN_RE.match(val) else None


def _extract_json_object(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    match = re.search(r"\{[\s\S]*\}", cleaned)
    if not match:
        return {}
    try:
        parsed = json.loads(match.group(0))
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


async def curate_and_expand_threat_map(
    *,
    seed_domain: str,
    candidates: Iterable[dict[str, Any]],
    ai_complete: Callable[[str, str], Awaitable[str]],
    probe_domain: Callable[[str], Awaitable[dict[str, Any] | None]],
    max_hops: int = 2,
    max_extra_searches: int = 6,
) -> dict[str, Any]:
    root_dom = normalize_domain(seed_domain) or seed_domain.strip().lower()
    known: dict[str, dict[str, Any]] = {}
    searched: set[str] = set()
    search_trace: list[dict[str, Any]] = []

    for item in candidates:
        dom = normalize_domain(str(item.get("domain") or item.get("host") or item.get("value") or ""))
        if dom:
            known[dom] = {
                "domain": dom,
                "risk_score": item.get("risk_score", 0),
                "reasons": list(item.get("reasons") or []),
                "source": item.get("source", "initial_scan"),
            }

    if root_dom and root_dom not in known:
        known[root_dom] = {
            "domain": root_dom,
            "risk_score": 0,
            "reasons": ["seed_target"],
            "source": "seed",
        }

    system_prompt = (
        "You are a threat-topology analyst. Given a seed domain and observed candidate domains, "
        "decide which domains belong on the threat map, how they connect, and up to 3 follow-up "
        "domains to search next. Return STRICT JSON only with keys: "
        "selected_domains (list of {domain, tier, reason}), "
        "edges (list of {source, target, relation, confidence}), "
        "search_queries (list of domain strings)."
    )

    curation: dict[str, Any] = {"selected_domains": [], "edges": [], "search_queries": []}
    remaining_searches = max_extra_searches

    for hop in range(max(1, max_hops)):
        user_prompt = json.dumps({
            "seed_domain": root_dom,
            "hop": hop + 1,
            "remaining_search_budget": remaining_searches,
            "already_searched": sorted(searched),
            "known_domains": list(known.values())[:40],
        })
        raw_reply = await ai_complete(system_prompt, user_prompt)
        parsed = _extract_json_object(raw_reply)

        if isinstance(parsed.get("selected_domains"), list):
            curation["selected_domains"] = parsed["selected_domains"]
        if isinstance(parsed.get("edges"), list):
            curation["edges"] = parsed["edges"]

        next_queries: list[str] = []
        for q in (parsed.get("search_queries") or []):
            dom = normalize_domain(str(q))
            if dom and dom not in searched and len(next_queries) < min(3, remaining_searches):
                next_queries.append(dom)

        if not next_queries or remaining_searches <= 0:
            break

        for dom in next_queries:
            searched.add(dom)
            remaining_searches -= 1
            print(f"[ai_map_curator] probing {dom}...", flush=True)
            hit = await probe_domain(dom)
            search_trace.append({"hop": hop + 1, "query": dom, "found": hit is not None})
            if hit:
                merged_dom = normalize_domain(str(hit.get("domain") or dom)) or dom
                existing = known.get(merged_dom, {"domain": merged_dom, "reasons": []})
                existing["risk_score"] = max(
                    float(existing.get("risk_score") or 0),
                    float(hit.get("risk_score") or 0),
                )
                reasons = set(existing.get("reasons") or [])
                reasons.update(hit.get("reasons") or ["ai_follow_up_search"])
                existing["reasons"] = sorted(reasons)
                existing["source"] = "ai_search"
                known[merged_dom] = existing

    return {
        "seed_domain": root_dom,
        "selected_domains": curation["selected_domains"],
        "edges": curation["edges"],
        "searched_domains": sorted(searched),
        "search_trace": search_trace,
        "all_known_domains": list(known.values()),
    }


async def probe_domain_dns(domain: str, timeout_seconds: float = 1.5) -> dict[str, Any] | None:
    import asyncio
    import socket

    dom = normalize_domain(domain)
    if not dom:
        return None

    def _resolve() -> list[str]:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout_seconds)
        try:
            infos = socket.getaddrinfo(dom, None, type=socket.SOCK_STREAM)
            ips: list[str] = []
            for info in infos:
                addr = info[4][0]
                if addr and addr not in ips:
                    ips.append(addr)
            return ips
        except OSError:
            return []
        finally:
            socket.setdefaulttimeout(old_timeout)

    ips = await asyncio.to_thread(_resolve)
    if not ips:
        return None
    return {
        "domain": dom,
        "resolved_ips": ips,
        "risk_score": 65.0,
        "reasons": ["dns_resolves", "ai_follow_up_probe"],
    }


async def gemini_complete(
    system_prompt: str,
    user_prompt: str,
    *,
    api_key: str | None = None,
    model: str | None = None,
    timeout_seconds: float = 8.0,
    max_retries: int = 2,
) -> str:
    import asyncio
    import os
    import time
    import urllib.error
    import urllib.request

    key = (api_key or os.environ.get("GEMINI_API_KEY") or "").strip()
    if not key:
        raise RuntimeError("GEMINI_API_KEY is not set")

    primary = (
        model
        or os.environ.get("PROTEUS_GEMINI_MODEL")
        or os.environ.get("GEMINI_MODEL")
        or "gemini-3.5-flash-lite"
    ).strip()
    models = [primary] if primary == "gemini-3.5-flash-lite" else [primary, "gemini-3.5-flash-lite"]

    def _post_with_retries() -> str:
        last_err: Exception | None = None
        for mdl in models:
            print(f"[ai_map_curator] calling {mdl}...", flush=True)
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{mdl}:generateContent?key={key}"
            payload = json.dumps({
                "system_instruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
            }).encode("utf-8")

            for attempt in range(max_retries):
                req = urllib.request.Request(
                    url,
                    data=payload,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
                        body = json.loads(resp.read().decode("utf-8"))
                    candidates = body.get("candidates") or []
                    if not candidates:
                        return "{}"
                    parts = ((candidates[0].get("content") or {}).get("parts")) or []
                    return "".join(str(part.get("text") or "") for part in parts if isinstance(part, dict))
                except urllib.error.HTTPError as exc:
                    detail = exc.read().decode("utf-8", errors="replace")
                    last_err = RuntimeError(f"Gemini ({mdl}) HTTP {exc.code}: {detail}")
                    if exc.code in (429, 500, 502, 503, 504) and attempt < max_retries - 1:
                        time.sleep(1.0 * (2 ** attempt))
                        continue
                    break
                except (urllib.error.URLError, TimeoutError, OSError) as exc:
                    last_err = RuntimeError(f"Gemini ({mdl}) network error: {exc}")
                    if attempt < max_retries - 1:
                        time.sleep(1.0 * (2 ** attempt))
                        continue
                    break

        raise last_err or RuntimeError("Gemini request failed")

    return await asyncio.to_thread(_post_with_retries)


def _heuristic_curate_json(user_prompt: str) -> str:
    data = json.loads(user_prompt)
    seed = str(data.get("seed_domain") or "").strip().lower()
    known = data.get("known_domains") or []
    already = set(data.get("already_searched") or [])

    selected = []
    edges = []
    queries = []

    if seed:
        selected.append({"domain": seed, "tier": "seed", "reason": "Primary seed target."})

    for entry in known:
        if not isinstance(entry, dict):
            continue
        dom = normalize_domain(str(entry.get("domain") or ""))
        if not dom or dom == seed:
            continue
        score = float(entry.get("risk_score") or 0)
        reasons = entry.get("reasons") or []
        is_sub = dom.endswith("." + seed) if seed else False
        selected.append({
            "domain": dom,
            "tier": "infrastructure" if is_sub and score < 50 else ("threat" if score >= 50 else "candidate"),
            "reason": f"Fallback heuristic classification (score={score}, reasons={','.join(str(r) for r in reasons)}).",
        })
        edges.append({
            "source": seed,
            "target": dom,
            "relation": "subdomain" if is_sub else "lookalike",
            "confidence": 0.75 if score >= 50 else 0.85,
        })

    if seed and "." in seed:
        parts = seed.rsplit(".", 1)
        base, tld = parts[0], parts[1]
        for cand in (f"{base}-login.{tld}", f"{base}-auth.{tld}", f"secure-{base}.{tld}"):
            norm = normalize_domain(cand)
            if norm and norm not in already:
                queries.append(norm)

    return json.dumps({
        "selected_domains": selected,
        "edges": edges,
        "search_queries": queries[:3],
    })


async def resilient_ai_complete(system_prompt: str, user_prompt: str) -> str:
    import os

    primary_key = (os.environ.get("GEMINI_API_KEY") or "").strip()
    backup_key = (
        os.environ.get("BACKUP_GEMINI_API_KEY")
        or os.environ.get("SECONDARY_GEMINI_API_KEY")
        or ""
    ).strip()

    errors: list[str] = []
    if primary_key:
        try:
            return await gemini_complete(system_prompt, user_prompt, api_key=primary_key)
        except Exception as exc:
            errors.append(f"primary:{exc}")

    if backup_key and backup_key != primary_key:
        try:
            return await gemini_complete(
                system_prompt,
                user_prompt,
                api_key=backup_key,
                model=os.environ.get("BACKUP_GEMINI_MODEL") or "gemini-3.5-flash-lite",
            )
        except Exception as exc:
            errors.append(f"backup:{exc}")

    return _heuristic_curate_json(user_prompt)


def _daily_cache_path(day_str: str | None = None) -> Path:
    from datetime import datetime, timezone
    from pathlib import Path

    stamp = (day_str or datetime.now(timezone.utc).strftime("%Y-%m-%d")).strip()
    base_dir = Path(__file__).resolve().parent.parent / "data" / "daily_threat_map"
    base_dir.mkdir(parents=True, exist_ok=True)
    return base_dir / f"{stamp}.json"


def build_country_news_briefing(
    curated: dict[str, Any],
    geo_points: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    from urllib.parse import quote

    countries: list[dict[str, Any]] = []
    seen_codes: set[str] = set()

    for item in geo_points or []:
        if not isinstance(item, dict):
            continue
        code = str(item.get("country_code") or item.get("code") or "").strip().upper()
        name = str(item.get("country") or item.get("country_name") or code or "Unknown").strip()
        key = code or name.lower()
        if not key or key in seen_codes:
            continue
        seen_codes.add(key)
        query = quote(f"{name} cyber threat OR phishing OR infrastructure")
        countries.append({
            "country_code": code,
            "country": name,
            "risk_score": item.get("risk_score", 0),
            "domain_count": item.get("domain_count", item.get("count", 1)),
            "details": item.get("details") or f"Observed activity in {name}.",
            "news_links": [
                {
                    "title": f"{name} cyber & phishing headlines",
                    "url": f"https://news.google.com/search?q={query}",
                    "source": "Google News",
                }
            ],
        })

    if not countries:
        seed = str(curated.get("seed_domain") or "global").strip()
        for dom_entry in curated.get("selected_domains") or []:
            if not isinstance(dom_entry, dict):
                continue
            dom = str(dom_entry.get("domain") or "").strip()
            if not dom or dom.lower() in seen_codes:
                continue
            seen_codes.add(dom.lower())
            q = quote(f"{dom} phishing OR domain threat")
            countries.append({
                "country_code": "",
                "country": dom,
                "tier": dom_entry.get("tier"),
                "details": dom_entry.get("reason") or f"Curated node linked to {seed}.",
                "news_links": [
                    {
                        "title": f"News for {dom}",
                        "url": f"https://news.google.com/search?q={q}",
                        "source": "Google News",
                    }
                ],
            })

    return {
        "countries": countries,
        "news_links": [link for c in countries for link in (c.get("news_links") or [])][:12],
    }


async def get_or_build_daily_threat_map(
    *,
    seed_domain: str,
    candidates: list[dict[str, Any]] | None = None,
    geo_points: list[dict[str, Any]] | None = None,
    ai_complete: Any = None,
    probe_domain: Any = None,
    max_hops: int = 2,
    max_extra_searches: int = 3,
    day: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    from datetime import datetime, timezone

    stamp = (day or datetime.now(timezone.utc).strftime("%Y-%m-%d")).strip()
    cache_file = _daily_cache_path(stamp)

    if not force and cache_file.exists():
        try:
            cached = json.loads(cache_file.read_text(encoding="utf-8"))
            if isinstance(cached, dict):
                cached["cached"] = True
                cached["cache_date"] = stamp
                return cached
        except Exception:
            pass

    ai_fn = ai_complete or resilient_ai_complete
    probe_fn = probe_domain if probe_domain is not None else probe_domain_dns

    curated = await curate_and_expand_threat_map(
        seed_domain=seed_domain,
        candidates=candidates or [],
        ai_complete=ai_fn,
        probe_domain=probe_fn,
        max_hops=max_hops,
        max_extra_searches=max_extra_searches,
    )
    briefing = build_country_news_briefing(curated, geo_points=geo_points)

    result = {
        **curated,
        "countries": briefing["countries"],
        "news_links": briefing["news_links"],
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "cache_date": stamp,
        "cached": False,
    }
    cache_file.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result
