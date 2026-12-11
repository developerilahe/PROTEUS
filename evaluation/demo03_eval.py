"""DEMO-03 frozen offline evaluation harness (no network, no live evidence).

Measures the production pipeline stages separately on controlled fixtures:
generation coverage -> scheduler budget -> heuristic finding -> eligibility
-> emitted finding. Ground-truth labels are fixture classes (impersonation
pattern WITH supporting evidence / legitimate-evidence hard negatives /
insufficient evidence), NOT real-world phishing labels. Metrics are only
computed over classes whose scenario supplies complete evidence; the
insufficient-evidence class is reported as abstention behaviour.
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.enrichment.models import (
    Certificate, DomainEnrichment, DnsEnrichment, LookupResult, LookupStatus, Registration,
)
from core.intelligence.orchestrator import VerificationScheduler
from core.models import DnsFacts
from core.permutations import VERIFICATION_REQUEST_CAP, generate
from core.normalize import registrable_domain
from core.scoring import analyze_candidate
from core.verification import assess_verification, should_emit_finding

NOW = "2026-12-01T00:00:00Z"

BRANDS: dict[str, dict[str, list[str]]] = {
    "acmecorp.com": {
        "positive": [
            "acmecorp-login.com", "acmecorp-secure.com", "acmecorp-verify.com",
            "acmec0rp.com", "acmecorp.net", "acmecorp.org",
            "acmecorp-support.com", "secure-acmecorp.com",
        ],
        "negative": [
            "acmecorp.co", "acme-corp.com", "acmecorpp.com",
            "my-acmecorp.com", "acmecorpuk.com",
        ],
        "insufficient": ["acmecorp-billing.com", "acmecorp-alerts.com"],
    },
    "pashabank.az": {
        "positive": [
            "pashabank-login.az", "pashabank-secure.az", "pashabank-verify.az",
            "pashabank.com", "pasksabank.az", "pashabnak.az",
        ],
        "negative": [
            "pashabank.net", "my-pashabank.az", "pashabankuk.az", "pashabankk.az",
        ],
        "insufficient": ["pashabank-billing.az", "pashabank-alerts.az"],
    },
}


def _found(data, source="CONTROLLED FIXTURE"):
    return LookupResult(status=LookupStatus.FOUND, data=data, source=source, checked_at=NOW)


def _scenario_facts(brand: str, domain: str, scenario: str):
    registrable = registrable_domain(domain)
    if scenario == "insufficient":
        facts = DnsFacts(a_records=(), dns_status="timeout", source="CONTROLLED FIXTURE")
        enrichment = DomainEnrichment(
            domain=domain, registrable=registrable,
            rdap=LookupResult(status=LookupStatus.LOOKUP_FAILED, source="CONTROLLED FIXTURE", checked_at=NOW),
            dns=DnsEnrichment(a=LookupResult(status=LookupStatus.LOOKUP_FAILED,
                                             source="CONTROLLED FIXTURE", checked_at=NOW)),
        )
        return facts, enrichment
    if scenario == "positive":
        facts = DnsFacts(
            a_records=("203.0.113.21",), mx_records=(), ns_records=("ns1.synthetic-registrar.example",),
            spf=None, dmarc=None, created_days_ago=3, registrar="Synthetic Registrar Inc.",
            asn="AS65001", asn_org="Synthetic Hosting AS", country="US",
            tls_issuer="Synthetic CA", tls_subject=domain, tls_sans=(domain,),
            source="CONTROLLED FIXTURE", dns_status="resolved",
        )
        enrichment = DomainEnrichment(
            domain=domain, registrable=registrable,
            rdap=_found(Registration(registration_date="2026-11-28T00:00:00Z",
                                     registrar="Synthetic Registrar Inc.",
                                     nameservers=("ns1.synthetic-registrar.example",))),
            dns=DnsEnrichment(a=_found(("203.0.113.21",))),
            certificates=_found((Certificate(names=(domain,), issuer="Synthetic CA"),)),
        )
        return facts, enrichment
    # legitimate-evidence hard negative
    facts = DnsFacts(
        a_records=("203.0.113.10",), mx_records=(f"mail.{registrable}",),
        ns_records=("ns1.synthetic-registrar.example",),
        spf="v=spf1 include:_spf.synthetic.example ~all",
        dmarc="v=DMARC1; p=quarantine",
        created_days_ago=2500, registrar="Synthetic Registrar Inc.",
        asn="AS65001", asn_org="Synthetic Hosting AS", country="US",
        tls_issuer="Synthetic CA", tls_subject=domain, tls_sans=(domain,),
        source="CONTROLLED FIXTURE", dns_status="resolved",
    )
    enrichment = DomainEnrichment(
        domain=domain, registrable=registrable,
        rdap=_found(Registration(registration_date="2019-04-02T00:00:00Z",
                                 registrar="Synthetic Registrar Inc.",
                                 nameservers=("ns1.synthetic-registrar.example",))),
        dns=DnsEnrichment(a=_found(("203.0.113.10",)),
                          dmarc=_found((f"v=DMARC1; p=quarantine",))),
        certificates=_found((Certificate(names=(domain,), issuer="Synthetic CA"),)),
    )
    return facts, enrichment


def _evaluate_brand(brand: str, labels: dict[str, list[str]]) -> dict:
    started = time.monotonic()
    candidates = generate(brand, rank_by_similarity=True)
    by_domain = {c.domain.lower(): c for c in candidates}
    by_registrable: dict[str, str] = {}
    for c in candidates:
        by_registrable.setdefault(c.registrable.lower(), c.domain.lower())
    generated_domains = set(by_domain)

    def locate(domain: str) -> str | None:
        if domain.lower() in by_domain:
            return domain.lower()
        return by_registrable.get(registrable_domain(domain).lower())

    result: dict[str, dict] = {}
    for mode, cap in (("budget8", VERIFICATION_REQUEST_CAP), ("unlimited", None)):
        scheduler = VerificationScheduler(max_requests=cap)
        planned = set(scheduler.selected_domains(scheduler.plan(candidates)))
        rows = []
        for cls in ("positive", "negative", "insufficient"):
            for domain in labels[cls]:
                found = locate(domain)
                if found is None:
                    rows.append({"domain": domain, "class": cls, "stage": "not_generated"})
                    continue
                if found not in planned:
                    rows.append({"domain": domain, "class": cls, "stage": "deferred_budget",
                                 "generated_as": found})
                    continue
                candidate = by_domain[found]
                facts, enrichment = _scenario_facts(brand, found, cls)
                finding = analyze_candidate(brand, candidate, facts, allowlist={brand})
                assessment = assess_verification(brand, candidate, facts, enrichment=enrichment)
                emitted = should_emit_finding(finding is not None, assessment)
                rows.append({
                    "domain": domain, "class": cls,
                    "stage": "emitted" if emitted else "not_emitted",
                    "generated_as": found,
                    "heuristic": finding is not None,
                    "eligible": assessment.eligible,
                    "tier": finding.tier if finding else None,
                    "score": finding.score if finding else None,
                    "observation": assessment.observation.value,
                    "polarity": assessment.polarity.value,
                })
        tp = sum(1 for r in rows if r["class"] == "positive" and r["stage"] == "emitted")
        pos_total = len(labels["positive"])
        pos_generated = sum(1 for r in rows if r["class"] == "positive" and r["stage"] != "not_generated")
        pos_evaluated = sum(1 for r in rows if r["class"] == "positive" and r["stage"] in ("emitted", "not_emitted"))
        neg_total = len(labels["negative"])
        neg_generated = sum(1 for r in rows if r["class"] == "negative" and r["stage"] != "not_generated")
        fp = sum(1 for r in rows if r["class"] == "negative" and r["stage"] == "emitted")
        neg_evaluated = sum(1 for r in rows if r["class"] == "negative" and r["stage"] in ("emitted", "not_emitted"))
        insuff = [r for r in rows if r["class"] == "insufficient"]
        result[mode] = {
            "rows": rows,
            "positive": {
                "total": pos_total, "generated": pos_generated,
                "generation_coverage": pos_generated / pos_total if pos_total else None,
                "evaluated": pos_evaluated, "emitted": tp,
                "recall_end_to_end": tp / pos_total if pos_total else None,
                "recall_evaluated": tp / pos_evaluated if pos_evaluated else None,
                "lost_not_generated": pos_total - pos_generated,
                "lost_deferred": sum(1 for r in rows if r["class"] == "positive" and r["stage"] == "deferred_budget"),
                "lost_assessment": sum(1 for r in rows if r["class"] == "positive" and r["stage"] == "not_emitted"),
            },
            "negative": {
                "total": neg_total, "generated": neg_generated,
                "evaluated": neg_evaluated, "false_positives": fp,
                "specificity_evaluated": (neg_evaluated - fp) / neg_evaluated if neg_evaluated else None,
                "fpr_evaluated": fp / neg_evaluated if neg_evaluated else None,
            },
            "insufficient": {
                "total": len(insuff),
                "abstained": sum(1 for r in insuff if r["stage"] != "emitted"),
                "emitted": sum(1 for r in insuff if r["stage"] == "emitted"),
            },
            "precision_evaluated": tp / (tp + fp) if (tp + fp) else None,
        }
    return {
        "brand": brand,
        "generated_candidates": len(candidates),
        "distinct_domains": len(generated_domains),
        "modes": result,
        "runtime_ms": round((time.monotonic() - started) * 1000, 1),
    }


def _dataset_inventory(root: Path) -> dict:
    out = {}
    ddi01 = root / "datasets" / "ddi01"
    for name in ("legitphish_v2.csv", "phiusiil_v2.csv"):
        path = ddi01 / name
        if not path.exists():
            out[name] = {"present": False}
            continue
        digest = hashlib.sha256()
        rows = 0
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        with path.open(encoding="utf-8", errors="replace") as handle:
            header = handle.readline().strip()
            rows = sum(1 for _ in handle)
        entry = {"present": True, "sha256": digest.hexdigest(), "data_rows": rows,
                 "header": header[:300]}
        if name == "legitphish_v2.csv":
            labels: dict[str, int] = {}
            with path.open(encoding="utf-8", errors="replace") as handle:
                header_line = handle.readline()
                idx = header_line.strip().split(",").index("ClassLabel")
                for line in handle:
                    parts = line.rstrip("\n").split(",")
                    if len(parts) > idx:
                        labels[parts[idx]] = labels.get(parts[idx], 0) + 1
            entry["label_distribution"] = labels
        out[name] = entry

    phresh = root / "datasets" / "ddi02" / "phreshphish_test_0000.jsonl"
    entry = {"present": phresh.exists()}
    if phresh.exists():
        digest = hashlib.sha256(phresh.read_bytes()).hexdigest()
        eligible = abstained = 0
        targets_with_dot = 0
        seen_targets = set()
        for line in phresh.open(encoding="utf-8"):
            record = json.loads(line)
            target = (record.get("target") or "").strip()
            if record.get("label") == "phish":
                seen_targets.add(target)
                if target:
                    eligible += 1
                    if "." in target:
                        targets_with_dot += 1
                else:
                    abstained += 1
            else:
                abstained += 1
        entry.update({
            "sha256": digest,
            "records": eligible + abstained,
            "brand_conditioned_eligible_phish": eligible,
            "abstained_benign_or_missing_target": abstained,
            "distinct_phish_targets": len(seen_targets),
            "targets_that_are_domain_like": targets_with_dot,
            "generation_coverage": "NOT EVALUABLE: targets are brand names, not domains; no brand->domain mapping in dataset",
            "precision_fpr": "NOT EVALUABLE: eligible population contains 0 benign records with target",
        })
    out["phreshphish_test_0000.jsonl"] = entry
    return out


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    report = {
        "brands": [_evaluate_brand(brand, labels) for brand, labels in BRANDS.items()],
        "datasets": _dataset_inventory(root),
    }
    print(json.dumps(report, indent=1, default=str))


if __name__ == "__main__":
    main()
