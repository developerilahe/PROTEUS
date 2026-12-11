"""DEMO-03A controlled brand-scoped evaluation corpus + offline adapter.

Deterministic, no network. Ground-truth labels are fixture classes assigned
by construction (independent of PROTEUS predictions); prediction inputs are
derived only from the recorded evidence bundle. Synthetic and historical
results are never mixed: this corpus is entirely synthetic controlled
fixtures; historical datasets remain NOT EVALUABLE (see DEMO-03 report).
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from core.enrichment.models import (
    Certificate, DomainEnrichment, DnsEnrichment, LookupResult, LookupStatus, Registration,
)
from core.intelligence.orchestrator import VerificationScheduler
from core.models import DnsFacts
from core.normalize import registrable_domain
from core.permutations import VERIFICATION_REQUEST_CAP, generate
from core.scoring import analyze_candidate
from core.verification import assess_verification, should_emit_finding

DATASET_ID = "demo03a-controlled-brand-scoped-v1"
DATASET_VERSION = "1.0.0"
NOW = "2026-12-01T00:00:00Z"

LABEL_SYNTHETIC_IMPERSONATION = "synthetic_impersonation"
LABEL_LEGITIMATE = "legitimate_activity"
LABEL_BENIGN_SIMILARITY = "benign_similarity"
LABEL_INSUFFICIENT = "insufficient_evidence"
LABEL_SIMILARITY_UNSUPPORTED = "similarity_without_supporting_evidence"

BRANDS = ["acmecorp.com", "pashabank.az", "globexbank.com", "umibank.net", "ziraatbank.com.tr"]


@dataclass(frozen=True)
class EvalRecord:
    sample_id: str
    monitored_brand: str
    candidate_domain: str
    label: str
    label_source: str
    label_justification: str
    evidence: dict[str, Any]
    evidence_conflicts: tuple[str, ...]
    dataset_source: str
    dataset_version: str
    provenance_type: str  # synthetic_controlled | historical
    eligible_binary: bool  # enters positive/negative metric denominators when evaluated
    expected_abstention: bool
    partition: str  # development | heldout
    family_id: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _found(data, source="CONTROLLED FIXTURE"):
    return LookupResult(status=LookupStatus.FOUND, data=data, source=source, checked_at=NOW)


def _evidence_bundle(scenario: str, domain: str) -> tuple[DnsFacts, DomainEnrichment, dict | None]:
    """Recorded-evidence bundle per scenario (prediction inputs only)."""
    registrable = registrable_domain(domain)
    if scenario == "recent_resolving":
        facts = DnsFacts(a_records=("203.0.113.21",), ns_records=("ns1.synthetic-registrar.example",),
                         spf=None, dmarc=None, created_days_ago=3, registrar="Synthetic Registrar Inc.",
                         asn="AS65001", asn_org="Synthetic Hosting AS", country="US",
                         tls_issuer="Synthetic CA", tls_subject=domain, tls_sans=(domain,),
                         source="CONTROLLED FIXTURE", dns_status="resolved")
        enrichment = DomainEnrichment(domain=domain, registrable=registrable,
            rdap=_found(Registration(registration_date="2026-11-28T00:00:00Z",
                                     registrar="Synthetic Registrar Inc.",
                                     nameservers=("ns1.synthetic-registrar.example",))),
            dns=DnsEnrichment(a=_found(("203.0.113.21",))),
            certificates=_found((Certificate(names=(domain,), issuer="Synthetic CA"),)))
        return facts, enrichment, None
    if scenario == "established":
        facts = DnsFacts(a_records=("203.0.113.10",), mx_records=(f"mail.{registrable}",),
                         ns_records=("ns1.synthetic-registrar.example",),
                         spf="v=spf1 include:_spf.synthetic.example ~all", dmarc="v=DMARC1; p=quarantine",
                         created_days_ago=2500, registrar="Synthetic Registrar Inc.",
                         asn="AS65001", asn_org="Synthetic Hosting AS", country="US",
                         tls_issuer="Synthetic CA", tls_subject=domain, tls_sans=(domain,),
                         source="CONTROLLED FIXTURE", dns_status="resolved")
        enrichment = DomainEnrichment(domain=domain, registrable=registrable,
            rdap=_found(Registration(registration_date="2019-04-02T00:00:00Z",
                                     registrar="Synthetic Registrar Inc.",
                                     nameservers=("ns1.synthetic-registrar.example",))),
            dns=DnsEnrichment(a=_found(("203.0.113.10",)), dmarc=_found(("v=DMARC1; p=quarantine",))),
            certificates=_found((Certificate(names=(domain,), issuer="Synthetic CA"),)))
        return facts, enrichment, None
    if scenario == "timeout":
        facts = DnsFacts(a_records=(), dns_status="timeout", source="CONTROLLED FIXTURE")
        enrichment = DomainEnrichment(domain=domain, registrable=registrable,
            rdap=LookupResult(status=LookupStatus.LOOKUP_FAILED, source="CONTROLLED FIXTURE", checked_at=NOW),
            dns=DnsEnrichment(a=LookupResult(status=LookupStatus.LOOKUP_FAILED,
                                             source="CONTROLLED FIXTURE", checked_at=NOW)))
        return facts, enrichment, None
    if scenario == "not_collected":
        facts = DnsFacts(a_records=(), source="CONTROLLED FIXTURE")
        enrichment = DomainEnrichment(domain=domain, registrable=registrable)
        return facts, enrichment, None
    if scenario == "conflicting_intel":
        facts, enrichment, _ = _evidence_bundle("recent_resolving", domain)
        return facts, enrichment, {"conflicting": True, "blocklists": ["fixture-feed-a"],
                                    "source": "fixture-feed-a", "checked_at": NOW}
    if scenario == "conflicting_intel_legit":
        facts, enrichment, _ = _evidence_bundle("established", domain)
        return facts, enrichment, {"conflicting": True, "blocklists": ["fixture-feed-a"],
                                    "source": "fixture-feed-a", "checked_at": NOW}
    if scenario == "stale_intel":
        facts, enrichment, _ = _evidence_bundle("recent_resolving", domain)
        return facts, enrichment, {"stale": True, "blocklists": ["fixture-feed-a"],
                                    "source": "fixture-feed-a", "checked_at": "2026-01-01T00:00:00Z"}
    if scenario == "stale_dns":
        facts, enrichment, _ = _evidence_bundle("recent_resolving", domain)
        facts = DnsFacts(a_records=("203.0.113.21",), ns_records=("ns1.synthetic-registrar.example",),
                         created_days_ago=3, registrar="Synthetic Registrar Inc.",
                         source="LIVE PUBLIC", dns_status="resolved", observed_at="2025-06-01T00:00:00Z")
        return facts, enrichment, None
    if scenario == "shared_infra":
        facts, enrichment, _ = _evidence_bundle("recent_resolving", domain)
        return facts, enrichment, None
    raise ValueError(f"unknown scenario {scenario!r}")


def _evidence_summary(scenario: str) -> dict[str, Any]:
    """JSON-serializable recorded-evidence description (no live objects)."""
    completeness = {
        "recent_resolving": ["dns", "registration", "tls"],
        "established": ["dns", "registration", "tls", "mail"],
        "timeout": [],
        "not_collected": [],
        "conflicting_intel": ["dns", "registration", "tls", "reputation_conflicting"],
        "conflicting_intel_legit": ["dns", "registration", "tls", "mail", "reputation_conflicting"],
        "stale_intel": ["dns", "registration", "tls", "reputation_stale"],
        "stale_dns": ["dns_stale", "registration", "tls"],
        "shared_infra": ["dns", "registration", "tls", "shared_infrastructure"],
    }[scenario]
    return {
        "scenario": scenario,
        "dimensions_available": completeness,
        "collected_at": NOW,
        "source": "controlled_fixture",
        "provenance": "synthetic:controlled-fixture",
        "data_provenance": "synthetic_fixture",
    }


def _templates(brand: str) -> list[dict[str, Any]]:
    label = brand.split(".")[0]
    tld = brand[len(label) + 1:]
    alt_tld = "net" if tld != "net" else "com"
    if "o" in label:
        charsub = label.replace("o", "0", 1)
    else:
        charsub = label[:1] + "0" + label[1:]
    transposed = label[:2] + label[3] + label[2] + label[4:] if len(label) > 3 else label + "x"
    homo_char = "а" if "a" in label else "ο"
    homo_source = "a" if "a" in label else "o"
    homoglyph = label.replace(homo_source, homo_char, 1)
    return [
        # (suffix, domain, label, scenario, group, justification)
        ("combo-login", f"{label}-login.{tld}", LABEL_SYNTHETIC_IMPERSONATION, "recent_resolving", "combosquat",
         "Login-lure combosquat with recent registration and live DNS (fixture)."),
        ("combo-secure", f"{label}-secure.{tld}", LABEL_SYNTHETIC_IMPERSONATION, "recent_resolving", "combosquat",
         "Secure-lure combosquat with supporting fixture evidence."),
        ("combo-verify", f"{label}-verify.{tld}", LABEL_SYNTHETIC_IMPERSONATION, "recent_resolving", "combosquat",
         "Verify-lure combosquat with supporting fixture evidence."),
        ("combo-support", f"{label}-support.{tld}", LABEL_SYNTHETIC_IMPERSONATION, "recent_resolving", "combosquat",
         "Support-lure combosquat with supporting fixture evidence."),
        ("charsub", f"{charsub}.{tld}", LABEL_SYNTHETIC_IMPERSONATION, "recent_resolving", "charsub",
         "Single-character substitution impersonation pattern with supporting evidence."),
        ("transposition", f"{transposed}.{tld}", LABEL_SYNTHETIC_IMPERSONATION, "recent_resolving", "transposition",
         "Adjacent transposition typosquat with supporting evidence."),
        ("homoglyph", f"{homoglyph}.{tld}", LABEL_SYNTHETIC_IMPERSONATION, "recent_resolving", "homoglyph",
         "Mixed-script homoglyph clone with supporting evidence."),
        ("tld-swap", f"{label}.{alt_tld}", LABEL_SYNTHETIC_IMPERSONATION, "recent_resolving", "tldswap",
         "Exact brand label on alternate TLD, recently registered in fixture."),
        ("prefix-my", f"my-{label}.{tld}", LABEL_SYNTHETIC_IMPERSONATION, "recent_resolving", "prefix",
         "Prefix-addition impersonation pattern with supporting evidence."),
        ("hyphenation", f"{label[:2]}-{label[2:]}.{tld}", LABEL_SYNTHETIC_IMPERSONATION, "recent_resolving", "hyphenation",
         "Hyphen-insertion typosquat with supporting evidence."),
        ("conflicting-intel", f"{label}-login.{tld}", LABEL_SYNTHETIC_IMPERSONATION, "conflicting_intel", "combosquat",
         "Same combosquat domain as combo-login (multi-record); reputation sources conflict."),
        ("stale-intel", f"{label}-verify.{tld}", LABEL_SYNTHETIC_IMPERSONATION, "stale_intel", "combosquat",
         "Same verify combosquat domain; reputation hit is stale."),
        ("stale-dns", f"{label}-secure.{tld}", LABEL_SYNTHETIC_IMPERSONATION, "stale_dns", "combosquat",
         "Same secure combosquat domain; DNS observation is stale."),
        ("shared-infra", f"{label}-support.{tld}", LABEL_SYNTHETIC_IMPERSONATION, "shared_infra", "combosquat",
         "Same support combosquat domain; shares ASN/netblock with legitimate fixture domain (association only)."),
        ("legit-alt-tld", f"{label}.co", LABEL_LEGITIMATE, "established", "legitimate",
         "Alternate-TLD domain with established registration and DMARC (hard negative)."),
        ("legit-geography", f"{label}uk.{tld}", LABEL_LEGITIMATE, "established", "legitimate",
         "Geographic-variant brand domain with established legitimate evidence."),
        ("legit-repetition", f"{label}{label[-1]}.{tld}", LABEL_LEGITIMATE, "established", "legitimate",
         "Character-repetition variant with established legitimate evidence."),
        ("legit-prefix", f"secure-{label}.{tld}", LABEL_LEGITIMATE, "established", "legitimate",
         "Secure-prefix variant with established legitimate evidence (hard negative)."),
        ("benign-help", f"{label}help.{tld}", LABEL_BENIGN_SIMILARITY, "established", "benign_similarity",
         "Brand-help descriptive domain with established legitimate evidence."),
        ("benign-insertion", f"a{label}.{tld}", LABEL_BENIGN_SIMILARITY, "established", "benign_similarity",
         "Single-character insertion with established legitimate evidence (hard negative)."),
        ("conflicting-legit", f"{label}uk.{tld}", LABEL_LEGITIMATE, "conflicting_intel_legit", "legitimate",
         "Legitimate geography variant; one reputation feed conflicts (no corroboration expected)."),
        ("insufficient-timeout", f"{label}-billing.{tld}", LABEL_INSUFFICIENT, "timeout", "insufficiency",
         "Combosquat pattern; DNS and RDAP collections timed out (insufficient evidence)."),
        ("unsupported-noevidence", f"{label}.io", LABEL_SIMILARITY_UNSUPPORTED, "not_collected", "insufficiency",
         "Alternate-TLD similarity only; no evidence was collected."),
        ("multi-record-timeout", f"{label}-secure.{tld}", LABEL_INSUFFICIENT, "timeout", "combosquat",
         "Second record for the secure combosquat domain with timeout evidence (multi-record domain)."),
    ]


def _partition_for_family(family_id: str) -> str:
    digest = int(hashlib.sha256(family_id.encode()).hexdigest()[:8], 16)
    return "heldout" if digest % 4 == 0 else "development"


def build_corpus() -> list[EvalRecord]:
    records: list[EvalRecord] = []
    for brand in BRANDS:
        for suffix, domain, label, scenario, group, justification in _templates(brand):
            family_id = f"{brand}|{group}"
            sample_id = hashlib.sha256(
                f"{DATASET_ID}|{brand}|{suffix}|{domain}".encode()
            ).hexdigest()[:16]
            conflicts: tuple[str, ...] = ()
            if scenario.startswith("conflicting"):
                conflicts = ("reputation_sources_conflict",)
            records.append(EvalRecord(
                sample_id=f"demo03a-{sample_id}",
                monitored_brand=brand,
                candidate_domain=domain,
                label=label,
                label_source="demo03a.controlled_fixture_construction",
                label_justification=justification,
                evidence=_evidence_summary(scenario),
                evidence_conflicts=conflicts,
                dataset_source=DATASET_ID,
                dataset_version=DATASET_VERSION,
                provenance_type="synthetic_controlled",
                eligible_binary=label in {
                    LABEL_SYNTHETIC_IMPERSONATION, LABEL_LEGITIMATE, LABEL_BENIGN_SIMILARITY,
                },
                expected_abstention=label in {LABEL_INSUFFICIENT, LABEL_SIMILARITY_UNSUPPORTED},
                partition=_partition_for_family(family_id),
                family_id=family_id,
            ))
    records.sort(key=lambda r: r.sample_id)
    return records


def prediction_input(record: EvalRecord) -> tuple[DnsFacts, DomainEnrichment, dict | None]:
    """The ONLY inputs an adapter may use: recorded evidence, never the label."""
    scenario = str(record.evidence.get("scenario") or "")
    return _evidence_bundle(scenario, record.candidate_domain)


def run_evaluation(records: list[EvalRecord], mode_cap: int | None) -> dict[str, Any]:
    started = time.monotonic()
    by_brand: dict[str, Any] = {}
    rows: list[dict[str, Any]] = []
    for brand in BRANDS:
        candidates = generate(brand, rank_by_similarity=True)
        by_domain = {c.domain.lower(): c for c in candidates}
        by_reg: dict[str, str] = {}
        for c in candidates:
            by_reg.setdefault(c.registrable.lower(), c.domain.lower())
        scheduler = VerificationScheduler(max_requests=mode_cap)
        planned = set(scheduler.selected_domains(scheduler.plan(candidates)))
        by_brand[brand] = {"generated": len(candidates), "planned": len(planned)}
        for record in [r for r in records if r.monitored_brand == brand]:
            domain = record.candidate_domain
            found = domain.lower() if domain.lower() in by_domain else by_reg.get(
                registrable_domain(domain).lower())
            if found is None:
                rows.append({"sample_id": record.sample_id, "brand": brand,
                             "domain": domain, "label": record.label,
                             "partition": record.partition, "family_id": record.family_id,
                             "stage": "not_generated", "emitted": False})
                continue
            if found not in planned:
                rows.append({"sample_id": record.sample_id, "brand": brand,
                             "domain": domain, "label": record.label,
                             "partition": record.partition, "family_id": record.family_id,
                             "stage": "deferred_budget", "emitted": False,
                             "generated_as": found})
                continue
            facts, enrichment, threat_intel = prediction_input(record)
            candidate = by_domain[found]
            finding = analyze_candidate(brand, candidate, facts, allowlist={brand},
                                        threat_intel=threat_intel)
            assessment = assess_verification(brand, candidate, facts,
                                               enrichment=enrichment, threat_intel=threat_intel)
            emitted = should_emit_finding(finding is not None, assessment)
            rows.append({
                "sample_id": record.sample_id, "brand": brand, "domain": domain,
                "label": record.label, "partition": record.partition,
                "family_id": record.family_id,
                "stage": "emitted" if emitted else "not_emitted",
                "emitted": emitted, "generated_as": found,
                "tier": finding.tier if finding else None,
                "score": finding.score if finding else None,
                "eligible": assessment.eligible,
                "observation": assessment.observation.value,
                "polarity": assessment.polarity.value,
                "conflicts": list(record.evidence_conflicts),
            })
    return {"rows": rows, "brands": by_brand,
            "runtime_ms": round((time.monotonic() - started) * 1000, 1)}


def compute_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    def _metrics(subset: list[dict[str, Any]]) -> dict[str, Any]:
        evaluated = [r for r in subset if r["stage"] in ("emitted", "not_emitted")]
        pos = [r for r in evaluated if r["label"] == LABEL_SYNTHETIC_IMPERSONATION]
        neg = [r for r in evaluated if r["label"] in (LABEL_LEGITIMATE, LABEL_BENIGN_SIMILARITY)]
        tp = sum(1 for r in pos if r["emitted"])
        fn = len(pos) - tp
        fp = sum(1 for r in neg if r["emitted"])
        tn = len(neg) - fp
        abstain = [r for r in subset if r["label"] in (LABEL_INSUFFICIENT, LABEL_SIMILARITY_UNSUPPORTED)]
        return {
            "samples": len(subset),
            "evaluated": len(evaluated),
            "not_generated": sum(1 for r in subset if r["stage"] == "not_generated"),
            "deferred_budget": sum(1 for r in subset if r["stage"] == "deferred_budget"),
            "confusion": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
            "recall_evaluated": tp / (tp + fn) if (tp + fn) else None,
            "precision_evaluated": tp / (tp + fp) if (tp + fp) else None,
            "specificity_evaluated": tn / (tn + fp) if (tn + fp) else None,
            "fpr_evaluated": fp / (tn + fp) if (tn + fp) else None,
            "abstention_class": {
                "total": len(abstain),
                "abstained": sum(1 for r in abstain if not r["emitted"]),
                "emitted": sum(1 for r in abstain if r["emitted"]),
            },
            "by_label_stage": {
                label: {
                    stage: sum(1 for r in subset if r["label"] == label and r["stage"] == stage)
                    for stage in ("emitted", "not_emitted", "deferred_budget", "not_generated")
                }
                for label in sorted({r["label"] for r in subset})
            },
            "tier_distribution": {
                label: {
                    tier: sum(1 for r in subset if r["label"] == label and r.get("tier") == tier)
                    for tier in ("CRITICAL", "HIGH", "WATCH", "LOW")
                }
                for label in sorted({r["label"] for r in subset})
            },
        }

    return {
        "all": _metrics(rows),
        "development": _metrics([r for r in rows if r["partition"] == "development"]),
        "heldout": _metrics([r for r in rows if r["partition"] == "heldout"]),
    }


def corpus_manifest(records: list[EvalRecord], corpus_bytes: bytes) -> dict[str, Any]:
    return {
        "dataset_id": DATASET_ID,
        "version": DATASET_VERSION,
        "dataset_type": "scenario",
        "license": "project-owned synthetic fixtures",
        "license_evidence": "generated deterministically by evaluation/demo03a_corpus.py; no third-party data",
        "publisher": "PROTEUS DEMO-03A",
        "observation_period": "fixture observation timestamp 2026-12-01",
        "source_files": [["corpus.jsonl", hashlib.sha256(corpus_bytes).hexdigest()]],
        "partitions": {
            "development": sorted(r.sample_id for r in records if r.partition == "development"),
            "heldout": sorted(r.sample_id for r in records if r.partition == "heldout"),
        },
        "exclusion_rules": [
            "labels are fixture construction classes, never derived from PROTEUS predictions",
            "heldout families are frozen before any assessment change; do not tune against heldout",
            "synthetic results are reported separately from any historical dataset",
        ],
        "notes": "Controlled synthetic corpus; not real-world detection evidence.",
        "record_count": len(records),
        "families": sorted({r.family_id for r in records}),
    }


def main(out_dir: str | Path = "docs/validation/demo-03a") -> dict[str, Any]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    records = build_corpus()
    corpus_text = "\n".join(json.dumps(r.to_dict(), sort_keys=True) for r in records) + "\n"
    (out / "corpus.jsonl").write_text(corpus_text, encoding="utf-8", newline="\n")
    manifest = corpus_manifest(records, corpus_text.encode())
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True), encoding="utf-8")

    results: dict[str, Any] = {"dataset_id": DATASET_ID, "version": DATASET_VERSION,
                               "records": len(records)}
    for mode_name, cap in (("budget8", VERIFICATION_REQUEST_CAP), ("unlimited", None)):
        run = run_evaluation(records, cap)
        results[mode_name] = {
            "runtime_ms": run["runtime_ms"],
            "brands": run["brands"],
            "metrics": compute_metrics(run["rows"]),
            "rows": run["rows"],
        }
    (out / "baseline-results.json").write_text(
        json.dumps(results, indent=1, sort_keys=True, default=str), encoding="utf-8")
    return results


if __name__ == "__main__":
    main()
