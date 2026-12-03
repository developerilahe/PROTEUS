"""Deterministic JSON/CSV/Markdown export for a discovery run."""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from .models import RunResult

CSV_COLUMNS = (
    "domain", "registrable", "observed_host_count", "provenance_fingerprint", "match_strength", "matched_token", "similarity",
    "sources", "source_count", "exclusive_source", "flags",
    "certificate_state", "certificate_not_before", "certificate_age_days",
    "registration_state", "registration_age_days", "registration_source",
    "shared_infrastructure", "requires_content_review",
    "first_observed_at", "last_observed_at", "ownership_state",
)


def to_json(result: RunResult) -> str:
    return json.dumps(result.as_dict(), ensure_ascii=False, indent=2, sort_keys=True)


def to_csv(result: RunResult) -> str:
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS)
    writer.writeheader()
    for record in result.records:
        writer.writerow({
            "domain": record.domain,
            "registrable": record.registrable,
            "observed_host_count": len(record.observed_hosts),
            "provenance_fingerprint": record.provenance_fingerprint,
            "match_strength": record.match.strength,
            "matched_token": record.match.matched_token or "",
            "similarity": round(record.match.similarity, 4),
            "sources": "|".join(record.sources),
            "source_count": record.source_count,
            "exclusive_source": record.exclusive_source or "",
            "flags": "|".join(record.match.flags),
            "certificate_state": record.certificate.get("state", ""),
            "certificate_not_before": record.certificate.get("not_before") or "",
            "certificate_age_days": record.certificate.get("age_days", ""),
            "registration_state": record.registration.get("state", ""),
            "registration_age_days": record.registration.get("age_days", ""),
            "registration_source": record.registration.get("source") or "",
            "shared_infrastructure": record.match.shared_hosting,
            "requires_content_review": record.match.requires_content_review,
            "first_observed_at": record.first_observed_at or "",
            "last_observed_at": record.last_observed_at or "",
            "ownership_state": "UNKNOWN",
        })
    return buffer.getvalue()


def _table(rows: list[list[str]], header: list[str]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    lines.extend("| " + " | ".join(str(cell) for cell in row) + " |" for row in rows)
    return "\n".join(lines)


def summary_markdown(result: RunResult) -> str:
    q = result.query
    source_rows = []
    for item in result.sources:
        source_rows.append([
            item.source_id, item.status, item.raw_records, item.unique_names,
            item.brand_matched, item.kept, item.merged_candidates,
            item.exclusive_candidates,
        ])
    temporal = result.temporal
    baseline = result.baseline
    top_rows = []
    for record in result.records[:25]:
        top_rows.append([
            record.domain,
            record.match.strength,
            ",".join(record.sources),
            record.certificate.get("state", ""),
            record.registration.get("state", ""),
            ",".join(record.match.flags) or "-",
        ])

    lines = [
        f"# Alternative discovery summary — {q.official_domain or q.brand_label}",
        "",
        f"- Input: `{q.input_value}`",
        f"- Brand tokens: {', '.join(q.brand_tokens)}",
        f"- Owned domains excluded: {', '.join(q.owned_domains) or '(none)'}",
        f"- Generated: {result.generated_at}",
        f"- Candidate rows after filtering/dedupe: **{len(result.records)}**",
        f"- Observed hostnames represented: {sum(len(r.observed_hosts) for r in result.records)}",
        f"- Distinct registrable domains represented: {len({r.registrable for r in result.records})}",
        "",
        "## Source contribution",
        "",
        _table(source_rows, [
            "Source", "Status", "Raw records", "Unique names", "Brand matched",
            "Kept", "Merged candidates", "Exclusive",
        ]),
        "",
        *[
            f"- {item.source_id}: {item.status} ({item.error})"
            for item in result.sources if item.error
        ],
        "",
        "## Temporal split (certificate vs registration)",
        "",
        f"- Newly observed certificates: {temporal['newly_observed_certificate_count']}",
        f"- Newly registered domains: {temporal['newly_registered_domain_count']}",
        f"- Both new: {temporal['new_certificate_and_new_registration']}",
        f"- New certificate only: {temporal['new_certificate_only']}",
        f"- New registration only: {temporal['new_registration_only']}",
        f"- Note: {temporal['note']}",
        "",
        "## Baseline comparison",
        "",
        f"- Baseline: {baseline['baseline_source']} (approved external: {baseline['approved_external_baseline_supplied']})",
        f"- Baseline count: {baseline['baseline_count']}",
        f"- Alternative count: {baseline['alternative_count']}",
        f"- Overlap: {baseline['overlap_count']}",
        f"- Alternative-only: {baseline['alternative_only_count']}",
        f"- Baseline-only: {baseline['baseline_only_count']}",
        f"- Jaccard: {baseline['jaccard']}",
        f"- Alternative-only by source: {baseline['alternative_only_by_source']}",
        "",
        "## Safeguards",
        "",
        f"- Reserved names excluded: {result.safeguards['reserved_names_excluded']}",
        f"- Shared-infrastructure flagged: {result.safeguards['shared_infrastructure_flagged']}",
        f"- Brand-in-subdomain flagged: {result.safeguards['brand_in_subdomain_flagged']}",
        f"- Sibling-TLD flagged: {result.safeguards['sibling_of_official_flagged']}",
        f"- Ownership: {result.safeguards['ownership_state']}",
        f"- No candidate contact: {result.safeguards['no_candidate_contact']}",
        f"- Validation policy: {result.safeguards['validation_policy']}",
        "",
        "## Top candidates (discovery only; not validated)",
        "",
        _table(top_rows, ["Domain", "Match", "Sources", "Certificate", "Registration", "Flags"]),
        "",
        "Machine-readable output contains per-candidate provenance and source counts.",
        "",
    ]
    return "\n".join(lines)


def write_outputs(
    result: RunResult,
    *,
    json_path: str | Path | None = None,
    csv_path: str | Path | None = None,
    summary_path: str | Path | None = None,
) -> dict[str, str]:
    written: dict[str, str] = {}
    if json_path is not None:
        path = Path(json_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(to_json(result), encoding="utf-8")
        written["json"] = str(path)
    if csv_path is not None:
        path = Path(csv_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(to_csv(result), encoding="utf-8", newline="")
        written["csv"] = str(path)
    if summary_path is not None:
        path = Path(summary_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(summary_markdown(result), encoding="utf-8")
        written["summary"] = str(path)
    return written
