"""Analyse PEEP-05F human evaluation results.

Usage:
    python scripts/eval/peep05f_analyze.py <results.csv> [--out report.json]

No synthetic values are generated. With an empty template the result is PENDING.
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics
from pathlib import Path


def _number(value):
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        return None


def _median(values):
    return statistics.median(values) if values else None


def _spread(values):
    if not values:
        return None
    ordered = sorted(values)
    return {"min": ordered[0], "max": ordered[-1]}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("csv_path")
    parser.add_argument("--out")
    args = parser.parse_args()

    with Path(args.csv_path).open(newline="", encoding="utf-8") as handle:
        rows = [row for row in csv.DictReader(handle) if any(str(v).strip() for v in row.values())]

    if not rows:
        result = {
            "status": "PENDING_HUMAN_PARTICIPATION",
            "participants": 0,
            "rows": 0,
            "note": "Template contains no observations; no human metrics are reported.",
        }
        print(json.dumps(result, indent=2))
        if args.out:
            Path(args.out).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        return

    participants: dict[str, dict[str, dict]] = {}
    for row in rows:
        pid = str(row.get("participant_id") or "").strip()
        condition = str(row.get("condition") or "").strip().upper()
        if not pid or condition not in {"MANUAL", "AI"}:
            continue
        participants.setdefault(pid, {})[condition] = row

    manual_times = [_number(r.get("investigation_seconds")) for r in rows
                    if str(r.get("condition") or "").strip().upper() == "MANUAL"]
    ai_times = [_number(r.get("investigation_seconds")) for r in rows
                if str(r.get("condition") or "").strip().upper() == "AI"]
    manual_times = [v for v in manual_times if v is not None]
    ai_times = [v for v in ai_times if v is not None]

    manual_reports = [v for v in (_number(r.get("report_seconds")) for r in rows
                                  if str(r.get("condition") or "").strip().upper() == "MANUAL") if v is not None]
    ai_reports = [v for v in (_number(r.get("report_seconds")) for r in rows
                              if str(r.get("condition") or "").strip().upper() == "AI") if v is not None]

    paired_times, paired_reports, missing_pairs = [], [], []
    for pid, pair in participants.items():
        if "MANUAL" not in pair or "AI" not in pair:
            missing_pairs.append(pid)
            continue
        m = _number(pair["MANUAL"].get("investigation_seconds"))
        a = _number(pair["AI"].get("investigation_seconds"))
        if m is not None and a is not None:
            paired_times.append({"participant_id": pid, "manual": m, "ai": a, "difference": m - a})
        mr = _number(pair["MANUAL"].get("report_seconds"))
        ar = _number(pair["AI"].get("report_seconds"))
        if mr is not None and ar is not None:
            paired_reports.append({"participant_id": pid, "manual": mr, "ai": ar, "difference": mr - ar})

    manual_median = _median(manual_times)
    ai_median = _median(ai_times)
    pct_reduction = (
        (manual_median - ai_median) / manual_median * 100
        if manual_median and ai_median is not None else None
    )
    report_manual_median = _median(manual_reports)
    report_ai_median = _median(ai_reports)
    report_pct_reduction = (
        (report_manual_median - report_ai_median) / report_manual_median * 100
        if report_manual_median and report_ai_median is not None else None
    )

    def scores(field):
        return [v for v in (_number(r.get(field)) for r in rows) if v is not None]

    result = {
        "status": "EVALUATED",
        "participants_with_both_conditions": len({p["participant_id"] for p in paired_times}),
        "rows": len(rows),
        "missing_condition_pairs": missing_pairs,
        "investigation_time_seconds": {
            "manual_n": len(manual_times), "manual_median": manual_median,
            "ai_n": len(ai_times), "ai_median": ai_median,
            "median_paired_difference": _median([p["difference"] for p in paired_times]),
            "paired_differences": paired_times,
            "percent_reduction_using_medians": round(pct_reduction, 2) if pct_reduction is not None else None,
            "manual_spread": _spread(manual_times), "ai_spread": _spread(ai_times),
        },
        "report_time_seconds": {
            "manual_n": len(manual_reports), "manual_median": report_manual_median,
            "ai_n": len(ai_reports), "ai_median": report_ai_median,
            "median_paired_difference": _median([p["difference"] for p in paired_reports]),
            "paired_differences": paired_reports,
            "percent_reduction_using_medians": round(report_pct_reduction, 2) if report_pct_reduction is not None else None,
        },
        "scores": {
            "factual_accuracy_median": _median(scores("factual_accuracy")),
            "evidence_coverage_median": _median(scores("evidence_coverage")),
            "uncertainty_handling_median": _median(scores("uncertainty_handling")),
            "prohibited_conclusions_median": _median(scores("prohibited_conclusions")),
            "citation_correctness_median": _median(scores("citation_correctness")),
            "recommendation_quality_median": _median(scores("recommendation_quality")),
            "total_score_median": _median(scores("total_score")),
            "usability_median": _median(scores("usability")),
            "perceived_usefulness_median": _median(scores("perceived_usefulness")),
        },
        "limitations": [
            "Convenience sample; no statistical significance or generalisable productivity claim.",
            "Individual variation is reported alongside medians.",
            "Controlled/synthetic cases; commercial willingness-to-pay was not measured.",
        ],
    }
    print(json.dumps(result, indent=2))
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
