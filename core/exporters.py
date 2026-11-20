"""Deterministic JSON/CSV exporters."""
from __future__ import annotations

import csv
import io
import json
from typing import Iterable

from .models import Finding
from .triage import sort_findings

CSV_COLUMNS = [
    "domain", "ascii_form", "registrable", "family", "rule",
    "tier", "score", "a_record", "mx", "spf", "dmarc",
    "age_days", "registrar", "reasons",
]


def _reasons(f: Finding) -> str:
    return " | ".join(f"{s.key}:{s.points}" for s in f.signals)


def _row(f: Finding) -> dict[str, str]:
    facts = f.facts
    return {
        "domain": f.candidate.domain,
        "ascii_form": f.candidate.ascii_form,
        "registrable": f.candidate.registrable,
        "family": f.candidate.family,
        "rule": f.candidate.rule,
        "tier": f.tier,
        "score": str(f.score),
        "a_record": "1" if facts and facts.a_records else "0",
        "mx": "1" if facts and facts.mx_records else "0",
        "spf": "1" if facts and facts.spf else "0",
        "dmarc": "1" if facts and facts.dmarc else "0",
        "age_days": str(facts.created_days_ago) if facts and facts.created_days_ago is not None else "",
        "registrar": (facts.registrar if facts and facts.registrar else ""),
        "reasons": _reasons(f),
    }


def export_csv(findings: Iterable[Finding]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_COLUMNS)
    writer.writeheader()
    for f in sort_findings(findings):
        writer.writerow(_row(f))
    return buf.getvalue()


def export_json(findings: Iterable[Finding], brand: str | None = None) -> str:
    ordered = sort_findings(findings)
    payload = {
        "brand": brand,
        "count": len(ordered),
        "findings": [_finding_to_dict(f) for f in ordered],
    }
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False)


def _finding_to_dict(f: Finding) -> dict:
    return {
        "domain": f.candidate.domain,
        "ascii_form": f.candidate.ascii_form,
        "registrable": f.candidate.registrable,
        "family": f.candidate.family,
        "rule": f.candidate.rule,
        "provenance": dict(f.candidate.provenance),
        "tier": f.tier,
        "score": f.score,
        "facts": _facts_dict(f.facts),
        "signals": [
            {"key": s.key, "label": s.label, "points": s.points, "evidence": s.evidence}
            for s in f.signals
        ],
    }


def _facts_dict(facts) -> dict | None:
    if facts is None:
        return None
    return {
        "a_records": list(facts.a_records),
        "aaaa_records": list(facts.aaaa_records),
        "mx_records": list(facts.mx_records),
        "ns_records": list(facts.ns_records),
        "spf": facts.spf,
        "dmarc": facts.dmarc,
        "created_days_ago": facts.created_days_ago,
        "registrar": facts.registrar,
    }
