"""Local experimental discovery execution; production scanning is not called."""
from __future__ import annotations

import json
import os
import threading
import uuid
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from .acquisition import Acquisition
from .authenticated import ProviderBlocked, ProviderFailure
from .discovery import (
    _dnsniffer_observation, build_brand_profiles, eligible_terms,
    match_observations, now_utc,
)
from .evaluator import _generated_pool, _merge, _observed_registry
from .indicators import parse_indicators
from .records import load_observations
from .config import load_environment
from .evidence import evidence_fields
from .retention import RetentionStore, retained_json, content_deadline
from .mail import funnel, evidence_rank
from .registry import OBSERVED_DOMAIN, THREAT_INDICATOR, NRD_OBSERVATION, rank, source_neutral_score
from .registry import Attribution, HCDBrandCandidate

LOCK = threading.Lock()
SOURCES = ("DNSniffer", "WhoisFreaks", "OTX", "Pulsedive", "abuse.ch", "Predictive")
REPO = Path(__file__).resolve().parents[2]


@contextmanager
def exclusive_execution(external):
    """Fail closed across local server workers; never race checkpoint budgets."""
    with LOCK:
        lock = external / ".execution-lock"
        try:
            lock.mkdir()
        except FileExistsError:
            raise ValueError("Research execution busy; retry after the current run") from None
        try:
            yield
        finally:
            lock.rmdir()


def profiles():
    return build_brand_profiles(REPO / "docs/peep/manifests/peep02_cgo3_brand_profiles.json")


def source_options():
    checkpoint = os.environ.get("PROTEUS_HCD_CHECKPOINT", "HCD3")
    extra = ("WhoisDS",) if checkpoint == "HCD4" else ("Verification",) if checkpoint == "HCD5" else ()
    return SOURCES + extra


def acquisition(external):
    checkpoint = os.environ.get("PROTEUS_HCD_CHECKPOINT", "HCD3")
    if checkpoint == "HCD4":
        from .hcd4 import HCD4Acquisition
        return HCD4Acquisition(external)
    if checkpoint == "HCD5":
        from .hcd5 import HCD5Acquisition
        return HCD5Acquisition(external)
    return Acquisition(external, REPO / "docs/peep/manifests/peep02_hcd3_acquisition_ledger.json")


def verification_map(external):
    """Identity -> HCD5 verification row; expired evidence is physically purged."""
    path = external / "verification-evidence.json"
    if not path.exists():
        return {}
    try:
        rows = retained_json(path).get("results", [])
    except ValueError:
        return {}
    return {r["identity"]: r for r in rows}


def verification_progress(external):
    vm = verification_map(external)
    cohort_path = external / "cohort.json"
    total = len(retained_json(cohort_path)["candidates"]) if cohort_path.exists() else 0
    return {"checkpoint": "HCD5", "cohort": total, "evaluated": len(vm),
            "fresh_dns": sum(r.get("fresh_dns") for r in vm.values()),
            "registration": sum(r.get("registration_evidence") for r in vm.values()),
            "investigation_ready": sum(r.get("investigation_ready") for r in vm.values())}


def allowed_attribution(attribution, now=None):
    if not attribution.display_allowed:
        return False
    if attribution.source_id == "predictive_generation":
        return True
    try:
        acquired = datetime.fromisoformat(attribution.acquired_at.replace("Z", "+00:00"))
        return 0 <= ((now or datetime.now(timezone.utc)) - acquired).total_seconds() < (
            attribution.retention_days * 86400)
    except (ValueError, TypeError):
        return False


def execute(external: Path, tenant_id: str, brand: str, sources: list[str],
            mode: str, limit: int):
    profile = next((p for p in profiles() if p.brand_id == brand), None)
    if profile is None or not sources or set(sources) - set(source_options()):
        raise ValueError("select an existing profile and qualified sources")
    if mode not in {"LIVE", "REPLAY"}:
        raise ValueError("invalid discovery mode")
    observations = []
    states = []
    with exclusive_execution(external):
        if mode == "LIVE":
            load_environment(REPO, providers_only=True)
        a = acquisition(external)
        for source in dict.fromkeys(sources):
            if source in {"Predictive", "Verification"}:
                continue
            try:
                hits_before = a.cache_hits
                if mode == "REPLAY":
                    path = external / ("dnsniffer-observations.json" if source == "DNSniffer"
                                       else "nrd-observations.json" if source == "WhoisDS" else "observations.json")
                    rows = load_observations(path)
                    rows = [o for o in rows if (
                        o.source_id == "dnsniffer_public_keyword" if source == "DNSniffer"
                        else o.source_id == source)]
                elif source == "WhoisDS":
                    raise ProviderBlocked("NRD requires a separately bounded snapshot acquisition")
                elif source == "DNSniffer":
                    term = eligible_terms([profile]).get(brand)
                    if not term:
                        raise ProviderBlocked("no eligible independent alias")
                    payload = a.request("dnsniffer.public", params={"q": term})
                    rows = [replace(o, collected_at=a.acquired_at) for row in payload.get("data", [])
                            if (o := _dnsniffer_observation(row, term, 1))]
                elif source == "WhoisFreaks":
                    payload = a.request("whoisfreaks.reverse", params={
                        "searchType": "keyword", "keyword": profile.aliases[0],
                        "mode": "mini", "page": "1"})
                    rows = parse_indicators(source, payload, a.acquired_at)
                elif source == "Pulsedive":
                    payload = a.request("pulsedive.explore", params={
                        "q": f"type=domain and ioc=*{profile.aliases[0]}*", "limit": "10"})
                    rows = parse_indicators(source, payload, a.acquired_at)
                elif source == "abuse.ch":
                    payload = a.request("abusech.recent")
                    rows = parse_indicators(source, payload, a.acquired_at)
                else:
                    payload = a.request("otx.subscribed", params={"limit": "5", "page": "1"})
                    rows = [o for p in payload.get("results", [])
                            for o in parse_indicators("OTX", p, a.acquired_at, pulse=p)]
                if mode == "REPLAY" or a.cache_hits > hits_before:
                    rows = [replace(o, source_metadata={
                        **o.source_metadata, "replay": True,
                    }) for o in rows]
                observations.extend(rows)
                states.append({"source": source, "state": "PARSED" if rows else "ZERO_YIELD",
                               "records": len(rows), "mode": "CACHE" if a.cache_hits > hits_before
                               else mode})
            except (ProviderBlocked, ProviderFailure, OSError, ValueError) as exc:
                states.append({"source": source, "state": "UNAVAILABLE",
                               "reason": type(exc).__name__, "records": 0, "mode": mode})
        baseline, _ = _generated_pool([profile], capacity=2000)
        pools = [baseline] if "Predictive" in sources else []
        for source in set(o.source_id for o in observations):
            rows = [o for o in observations if o.source_id == source]
            category = (NRD_OBSERVATION if source == "WhoisDS" else OBSERVED_DOMAIN
                        if source in {"dnsniffer_public_keyword", "WhoisFreaks"} else THREAT_INDICATOR)
            pools.append(_observed_registry(
                match_observations(rows, [profile], contextual=True), category, "LOCAL_RESEARCH_ONLY"))
        combined = _merge(*pools)
        displayable = []
        for candidate in combined.candidates():
            candidate.attributions = [a for a in candidate.attributions if allowed_attribution(a)]
            if candidate.attributions:
                displayable.append(candidate)
        candidates = []
        evidence = {}
        evidence_path = external / "selective-evidence.json"
        if evidence_path.exists():
            try:
                for row in retained_json(evidence_path).get("results", []):
                    evidence.setdefault(row["identity"], []).append(row)
            except ValueError:
                pass
        checkpoint = os.environ.get("PROTEUS_HCD_CHECKPOINT", "HCD3")
        vmap = verification_map(external) if checkpoint == "HCD5" else {}
        if checkpoint == "HCD5":
            # HCD5 surfaces the frozen verified cohort for the brand directly;
            # the acquisition cache does not contain the original observations.
            cohort_path = external / "cohort.json"
            cohort = retained_json(cohort_path)["candidates"] if cohort_path.exists() else []
            brand_rows = [r for r in cohort if brand in r["brands"]]
            brand_rows.sort(key=lambda r: (r["identity"] not in vmap,
                                           -r.get("resemblance", 0), r["identity"]))
            for r in brand_rows[:limit]:
                atts = [Attribution(**a) for a in r["attributions"]]
                atts = [a for a in atts if allowed_attribution(a)]
                cand = HCDBrandCandidate(brand, r["identity"], r["registrable_domain"], atts)
                candidates.append({
                    **cand.as_dict(), "observed": True,
                    "new_vs_baseline": r.get("absent_predictive", True),
                    "score": source_neutral_score(cand)[0],
                    "human_reviewed": False, "authorization": "UNKNOWN",
                    "investigation_path": "/cases",
                    "evidence_summary": funnel(cand, evidence.get(r["identity"], [])),
                    "verification": vmap.get(r["identity"]),
                })
        else:
            selected = (evidence_rank(displayable, evidence, limit)
                        if checkpoint == "HCD4" else rank(displayable, k=limit))
            for candidate in selected:
                candidates.append({
                    **candidate.as_dict(), "observed": candidate.observed,
                    "new_vs_baseline": candidate.canonical_hostname not in baseline.identities(),
                    "score": source_neutral_score(candidate)[0],
                    "human_reviewed": False, "authorization": "UNKNOWN",
                    "investigation_path": "/cases",
                    "evidence_summary": funnel(candidate, evidence.get(candidate.canonical_hostname, [])),
                    "verification": vmap.get(candidate.canonical_hostname),
                })
        result = {
            "schema": "hcd3-product-v1", "run_id": str(uuid.uuid4()), "brand": brand,
            "mode": mode, "label": "EXPERIMENTAL / RESEARCH ONLY",
            "created_at": now_utc(), "sources": states, "candidates": candidates,
            "budget_scope": "per selected brand", "limit": limit,
            "quota": {"attempted": a.ledger.attempted, "bytes": a.ledger.bytes_transferred,
                      "documented_credit_units": a.ledger.credits_consumed,
                      "cache_hits": a.cache_hits, "provider_caps": a.ledger.provider_limits},
            "threat_verdict": "NO_THREAT_VERDICT",
            "checkpoint": os.environ.get("PROTEUS_HCD_CHECKPOINT", "HCD3"),
            "source_contributions": {source: sum(source in c["source_ids"] for c in candidates)
                                     for source in {s for c in candidates for s in c["source_ids"]}},
        }
        tenant_dir = external / "runs" / str(uuid.UUID(tenant_id))
        tenant_dir.mkdir(parents=True, exist_ok=True)
        path = tenant_dir / f"{result['run_id']}.json"
        deadline = content_deadline(result, datetime.now(timezone.utc).timestamp() + 30 * 86400)
        RetentionStore(external).write(path.relative_to(external).as_posix(), result, expires=deadline,
                                       parents=["selective-evidence.json"] if evidence else [])
        return result


def load_run(external: Path, tenant_id: str, run_id: str):
    path = external / "runs" / str(uuid.UUID(tenant_id)) / f"{uuid.UUID(run_id)}.json"
    result = retained_json(path)
    created = datetime.fromisoformat(result["created_at"].replace("Z", "+00:00"))
    if (datetime.now(timezone.utc) - created).days >= 30:
        raise FileNotFoundError("run expired")
    kept = []
    for candidate in result.get("candidates", []):
        candidate["attributions"] = [
            a for a in candidate["attributions"] if allowed_attribution(Attribution(**a))]
        if candidate["attributions"]:
            current = HCDBrandCandidate(
                candidate["brand_id"], candidate["canonical_hostname"],
                candidate["registrable_domain"],
                [Attribution(**a) for a in candidate["attributions"]])
            candidate.update(current.as_dict())
            candidate["observed"] = current.observed
            candidate["score"] = source_neutral_score(current)[0]
            kept.append(candidate)
    result["candidates"] = kept
    return result


def selective_evidence(external: Path, identity: str):
    """Two bounded existing-record operations; no target navigation or DNS."""
    with exclusive_execution(external):
        load_environment(REPO, providers_only=True)
        a = acquisition(external)
        results = []
        for provider, operation, params, suffix in (
            ("WhoisJSON", "whoisjson.whois", {"domain": identity}, ""),
            ("OTX", "otx.indicator", None, f"/{identity}/general"),
        ):
            before = a.cache_hits
            try:
                payload = a.request(operation, params=params, path_suffix=suffix)
                fields, missing = evidence_fields(provider, payload)
                results.append({"provider": provider, "fields": fields, "missing": missing,
                                "mode": "CACHE" if a.cache_hits > before else "LIVE",
                                "acquired_at": a.acquired_at})
            except (ProviderBlocked, ProviderFailure) as exc:
                results.append({"provider": provider, "state": "UNAVAILABLE", "reason": str(exc)})
        return {"mode": "LIVE_REQUESTED", "evidence": results, "maliciousness": "UNKNOWN",
                "request_count": a.ledger.attempted}


REVIEW_FIELDS = ("brand_resemblance", "likely_targeting", "legitimate_association",
                 "authorization_uncertainty", "mail_evidence", "threat_association",
                 "investigation_relevance", "unknown")


def review_items(external: Path):
    """Blinded items only: identity + brand, never ranking or expected label."""
    path = external / "review-blinded.json"
    if not path.exists():
        return {"items": [], "note": "no retained review package"}
    items = retained_json(path)
    if isinstance(items, dict):
        items = items.get("items", [])
    return {"items": [{"review_id": r["review_id"], "brand": r.get("brand"),
                       "identity": r.get("identity")} for r in items],
            "human_decision": "UNKNOWN", "ranking_hidden": True}


def submit_review_decision(external: Path, tenant_id: str, review_id: str, decision: dict):
    if not isinstance(decision, dict) or set(decision) - set(REVIEW_FIELDS):
        raise ValueError("unsupported review fields")
    if not any(decision.get(f) for f in REVIEW_FIELDS):
        raise ValueError("no decision recorded")
    store = RetentionStore(external)
    store.purge()
    path = external / "review-decisions.json"
    data = retained_json(path) if path.exists() else {"decisions": []}
    data["decisions"] = [d for d in data["decisions"] if d["review_id"] != review_id]
    data["decisions"].append({"review_id": review_id, "tenant": str(uuid.UUID(tenant_id)),
                              "decision": {f: decision.get(f) for f in REVIEW_FIELDS},
                              "recorded_at": now_utc()})
    expiry = min(store.deadline(n) for n in store.entries if not store.entries[n].get("deleted"))
    store.write("review-decisions.json", data, expires=expiry)
    return {"review_id": review_id, "recorded": True, "human_decision": "RECORDED"}


def review_summary(external: Path):
    path = external / "review-decisions.json"
    decisions = retained_json(path)["decisions"] if path.exists() else []
    return {"completed_human_decisions": len(decisions),
            "by_field": {f: sum(bool(d["decision"].get(f)) for d in decisions) for f in REVIEW_FIELDS},
            "note": "actual reviewer decisions only; none fabricated"}
