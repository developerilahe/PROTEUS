"""Command-line entry point for the offline DIE-02 evaluation framework.

All commands emit JSON (stdout by default, or ``--out``). No provider,
network, database or restricted raw dataset is used or required.
"""
from __future__ import annotations

import argparse
import importlib
import inspect
import json
import subprocess
import sys
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from .contracts import (
    DIE04_ARTIFACT_SCHEMA,
    DIE04_CHECKPOINT,
    EVIDENCE_SCHEMA_VERSION,
    IDENTITY_VERSION,
    METRIC_VERSION_V2,
    NORMALIZER_VERSION,
)
from .datasets import DatasetValidationError, list_datasets, load_records, validate_manifest
from .offline import OfflineViolation, assert_no_live_collection, offline_boundary

SUITE_MODULES = {
    "B1": "generation",
    "B2": "discovery",
    "B3": "association",
    "B4": "evidence",
    "B5": "classification",
    "B6": "ranking",
    "B7": "ownership",
    "B8": "pipeline",
    "B9": "efficiency",
    "B10": "temporal",
}
ALL_SUITES = tuple(SUITE_MODULES)
DEFAULT_METRIC_DEFINITIONS = {
    "engine": "evaluation.metrics",
    "version": "die02-metrics-v1",
    "normalizer_version": NORMALIZER_VERSION,
}


class CliError(RuntimeError):
    """User-facing CLI failure; reported without a traceback."""


def _emit(payload: dict[str, Any], out: str | Path | None) -> None:
    text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False)
    if out is None:
        print(text)
        return
    path = Path(out)
    try:
        path.write_text(text + "\n", encoding="utf-8")
    except OSError as exc:
        raise CliError(f"cannot write output to {path}: {exc}") from exc


def _common_output(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--out", help="write JSON to this path instead of stdout")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m evaluation.cli",
        description="Offline DIE-02 evaluation: list, validate, run, compare, report.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    list_parser = sub.add_parser("list", help="list available local dataset manifests")
    list_parser.add_argument("--root", help="directory containing dataset manifests")
    _common_output(list_parser)
    list_parser.set_defaults(handler=_cmd_list)

    validate_parser = sub.add_parser("validate", help="verify manifest hashes and credentials")
    validate_parser.add_argument("--manifest", required=True, help="path to manifest.json")
    validate_parser.add_argument("--root", help="root of the manifest's source files")
    _common_output(validate_parser)
    validate_parser.set_defaults(handler=_cmd_validate)

    run_parser = sub.add_parser("run", help="execute benchmark suites offline")
    run_parser.add_argument(
        "--suite", default="all",
        help="B1..B10 or all (default: all)",
    )
    run_parser.add_argument("--all", action="store_true", help="alias for --suite all")
    run_parser.add_argument("--records", required=True, help="JSON/JSONL records or dataset dir")
    run_parser.add_argument("--manifest", help="optional dataset manifest to verify first")
    run_parser.add_argument("--offline", action="store_true", help="confirm offline execution")
    run_parser.add_argument(
        "--sha", help="repository SHA to record in the artifact (default: detect locally)"
    )
    _common_output(run_parser)
    run_parser.set_defaults(handler=_cmd_run)

    compare_parser = sub.add_parser("compare", help="diff two evaluation results")
    compare_parser.add_argument("--baseline", required=True, help="baseline result JSON")
    compare_parser.add_argument("--candidate", required=True, help="candidate result JSON")
    _common_output(compare_parser)
    compare_parser.set_defaults(handler=_cmd_compare)

    report_parser = sub.add_parser("report", help="summarize one evaluation result")
    report_parser.add_argument("--result", required=True, help="result JSON from run")
    _common_output(report_parser)
    report_parser.set_defaults(handler=_cmd_report)

    historical_parser = sub.add_parser(
        "historical", help="offline historical brand-conditioned evaluation"
    )
    historical_parser.add_argument(
        "--manifest", required=True, help="historical dataset manifest.json"
    )
    historical_parser.add_argument("--partition", default="test", help="upstream partition")
    historical_parser.add_argument("--root", help="root of the manifest's source files")
    historical_parser.add_argument(
        "--resolve-only", action="store_true",
        help="verify and resolve the partition without assessing records",
    )
    historical_parser.add_argument(
        "--synthetic", action="store_true",
        help="run controlled synthetic records instead of the research shard",
    )
    _common_output(historical_parser)
    historical_parser.set_defaults(handler=_cmd_historical)
    return parser


def _cmd_list(args: argparse.Namespace) -> int:
    datasets = list_datasets(args.root)
    _emit({
        "schema": "die02-dataset-list-v1",
        "root": str(args.root or "datasets"),
        "count": len(datasets),
        "datasets": datasets,
        "note": "Restricted raw records are never fetched or committed; only local manifests are listed.",
    }, args.out)
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    report = validate_manifest(args.manifest, root=args.root)
    _emit(report, args.out)
    return 0 if report["ok"] else 2


def _load_runner(suite: str) -> tuple[Any, str]:
    module_name = SUITE_MODULES.get(suite)
    if module_name is None:
        raise CliError(
            f"unknown suite {suite!r}; expected one of {', '.join(ALL_SUITES)} or all"
        )
    full_name = f"evaluation.runners.{module_name}"
    try:
        module = importlib.import_module(full_name)
    except ModuleNotFoundError as exc:
        if exc.name in {full_name, "evaluation.runners"}:
            raise CliError(
                f"suite {suite} is unavailable: module {full_name} is missing"
            ) from exc
        raise CliError(f"suite {suite} could not be imported: {exc}") from exc
    except ImportError as exc:
        raise CliError(f"suite {suite} could not be imported: {exc}") from exc

    # DIE-04: prefer the versioned entry point so the CLI actually executes
    # metric-v2 (including B4's real production adapter validation) rather than
    # silently falling back to the frozen DIE-02 v1 runner.
    versioned = getattr(module, "run_v2", None)
    if callable(versioned):
        return versioned, f"{full_name}.run_v2"
    suite_name = suite.lower()
    candidate_names = (
        "run", "run_suite", "run_benchmark",
        f"run_{module_name}_suite", f"run_{module_name}",
        f"run_{suite_name}_suite", f"run_{suite_name}",
    )
    for name in candidate_names:
        candidate = getattr(module, name, None)
        if callable(candidate):
            return candidate, f"{full_name}.{name}"
    runner = getattr(module, "runner", None)
    if runner is not None and callable(getattr(runner, "run", None)):
        return runner.run, f"{full_name}.runner.run"
    raise CliError(
        f"suite {suite}: {full_name} has no run/run_suite/run_<suite> callable"
    )


def _invoke_runner(
    runner: Any, runner_name: str, *, records: list[Any], manifest: Any, suite: str
) -> dict[str, Any]:
    kwargs: dict[str, Any] = {}
    positional: list[Any] = []
    try:
        signature = inspect.signature(runner)
    except (TypeError, ValueError) as exc:
        raise CliError(f"{runner_name}: cannot inspect runner signature: {exc}") from exc
    for name, parameter in signature.parameters.items():
        if parameter.kind in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD):
            continue
        if parameter.kind == parameter.POSITIONAL_ONLY:
            if positional:
                raise CliError(f"{runner_name}: unsupported positional-only parameters")
            positional.append(records)
            continue
        if name in {"records", "cases", "inputs", "entities", "evaluation_records"}:
            kwargs[name] = records
        elif name == "manifest":
            kwargs[name] = manifest.to_dict() if manifest is not None else None
        elif name == "suite":
            kwargs[name] = suite
        elif name == "offline":
            kwargs[name] = True
        elif parameter.default is parameter.empty:
            raise CliError(f"{runner_name}: unsupported required parameter {name!r}")
    try:
        raw = runner(*positional, **kwargs)
    except Exception as exc:  # runner errors must be clear, never a CLI traceback
        raise CliError(f"suite {suite} failed in {runner_name}: {type(exc).__name__}: {exc}") from exc
    if is_dataclass(raw) and not isinstance(raw, type):
        raw = asdict(raw)
    elif hasattr(raw, "to_dict"):
        raw = raw.to_dict()
    if not isinstance(raw, dict):
        raise CliError(f"suite {suite}: {runner_name} returned {type(raw).__name__}, expected dict")
    return raw


def _collect_metrics(result: dict[str, Any]) -> dict[str, Any]:
    """Flatten MetricResult-style rows from nested per-group metric containers."""
    metrics = result.get("metrics")
    if isinstance(metrics, dict) and metrics:
        return metrics
    collected: dict[str, Any] = {}
    for value in result.values():
        if not isinstance(value, dict):
            continue
        for name, item in value.items():
            if isinstance(item, dict) and ("value" in item or "undefined_reason" in item):
                collected[name] = item
    return collected


def _normalize_result(
    raw: dict[str, Any], suite: str, records: list[Any], dataset_id: str | None
) -> dict[str, Any]:
    result = dict(raw)
    result["metrics"] = _collect_metrics(result)
    result.setdefault("schema", "die02-result-v1")
    result.setdefault("suite", suite)
    result.setdefault("dataset_id", dataset_id)
    result.setdefault("record_count", len(records))
    result.setdefault("metric_definitions", DEFAULT_METRIC_DEFINITIONS)
    result.setdefault("budgets", {})
    for key in ("metrics", "positives", "workload", "runtime", "cost"):
        if not isinstance(result.get(key), dict):
            result[key] = {}
    return result


_REPO_ROOT = Path(__file__).resolve().parents[1]

COMPATIBILITY_NOTES: tuple[str, ...] = (
    "DIE-02 v1 and DIE-03/04 v2 metrics are not directly comparable: v1 MRR is "
    "a sum of retrieved reciprocal ranks (the rank-49 legacy value), while v2 "
    "is a macro mean over all eligible queries with zero-hit queries counted 0.",
    "B2 (independent discovery) and B5 (maliciousness classification) empirical "
    "effectiveness remain BLOCKED: no licensed independent observations or "
    "adequate maliciousness labels are present; synthetic correctness is not "
    "an effectiveness claim.",
    "Synthetic and controlled-fixture results are labelled as such; no live "
    "provider, network, database or restricted raw dataset was used.",
)


def _repo_sha(explicit: str | None) -> str:
    if explicit:
        return explicit
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=_REPO_ROOT, capture_output=True, text=True, timeout=10, check=False,
        )
        if completed.returncode == 0:
            return completed.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "unknown"


def _manifest_hashes(manifest: Any) -> dict[str, str]:
    if manifest is None:
        return {}
    data = manifest.to_dict()
    return {
        str(path): str(digest)
        for path, digest in data.get("source_files", [])
    }


def _collect_budgets(results: list[dict[str, Any]]) -> dict[str, Any]:
    budgets: dict[str, Any] = {}
    for result in results:
        name = str(result.get("suite") or result.get("suite_id") or "unknown")
        own = result.get("budgets")
        if isinstance(own, dict) and own:
            budgets[name] = dict(own)
    return budgets


def _synthetic_vs_empirical(results: list[dict[str, Any]]) -> dict[str, Any]:
    status: dict[str, Any] = {}
    for result in results:
        name = str(result.get("suite") or result.get("suite_id") or "unknown")
        status[name] = {
            "empirical_status": result.get("empirical_status", "NOT_CLAIMED"),
            "status": result.get("status"),
            "live_collection_claimed": bool(result.get("live_collection_claimed", False)),
            "data_kind": result.get("data_kind", "controlled-fixture"),
        }
    return status


def _run_metadata(args: argparse.Namespace, manifest: Any, results: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "checkpoint": DIE04_CHECKPOINT,
        "repo_sha": _repo_sha(args.sha),
        "metric_version": METRIC_VERSION_V2,
        "metric_definitions": dict(DEFAULT_METRIC_DEFINITIONS, version=METRIC_VERSION_V2),
        "identity_version": IDENTITY_VERSION,
        "evidence_schema_version": EVIDENCE_SCHEMA_VERSION,
        "normalizer_version": NORMALIZER_VERSION,
        "manifest_hashes": _manifest_hashes(manifest),
        "budgets": _collect_budgets(results),
        "synthetic_vs_empirical": _synthetic_vs_empirical(results),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "live_collection_claimed": False,
        "offline": True,
    }


def _cmd_run(args: argparse.Namespace) -> int:
    suite = args.suite
    if args.all:
        if suite != "all":
            raise CliError("--all cannot be combined with a specific --suite")
        suite = "all"
    if suite != "all" and suite not in SUITE_MODULES:
        raise CliError(f"unknown suite {suite!r}; expected one of {', '.join(ALL_SUITES)} or all")

    manifest = None
    if args.manifest:
        from .datasets import load_manifest
        manifest = load_manifest(args.manifest)
    try:
        records = load_records(args.records, manifest=manifest)
    except DatasetValidationError as exc:
        raise CliError(f"cannot load records: {exc}") from exc

    selected = ALL_SUITES if suite == "all" else (suite,)
    results: list[dict[str, Any]] = []
    unavailable: list[dict[str, str]] = []
    dataset_id = manifest.dataset_id if manifest is not None else None
    with offline_boundary():
        assert_no_live_collection()
        for name in selected:
            try:
                runner, runner_name = _load_runner(name)
                raw = _invoke_runner(
                    runner, runner_name, records=records, manifest=manifest, suite=name
                )
            except CliError as exc:
                if suite == "all":
                    unavailable.append({"suite": name, "reason": str(exc)})
                    continue
                raise
            results.append(_normalize_result(raw, name, records, dataset_id))

    metadata = _run_metadata(args, manifest, results)
    payload = {
        "schema": DIE04_ARTIFACT_SCHEMA,
        "die02_schema": "die02-run-v1",
        "offline": True,
        "requested_suite": suite,
        "record_count": len(records),
        "dataset_id": dataset_id,
        "results": results,
        "unavailable_suites": unavailable,
        "compatibility_notes": list(COMPATIBILITY_NOTES),
        **metadata,
    }
    if suite == "all" and not results:
        payload["error"] = "no suites were available"
        _emit(payload, args.out)
        return 2
    _emit(payload, args.out)
    return 0


def _load_result(path: str | Path) -> dict[str, Any]:
    file_path = Path(path)
    if not file_path.is_file():
        raise CliError(f"result file not found: {file_path}")
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CliError(f"cannot read result {file_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise CliError(f"result must be a JSON object: {file_path}")
    return data


def _unwrap_result(data: dict[str, Any]) -> dict[str, Any]:
    """Accept a single result or a ``run`` payload containing several."""
    results = data.get("results")
    if isinstance(results, list) and results:
        first = results[0]
        if isinstance(first, dict):
            merged = dict(data)
            merged.update(first)
            return merged
    return data


def _metric_value(value: Any) -> float | None:
    if isinstance(value, dict):
        value = value.get("value")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _ids(result: dict[str, Any], *keys: str) -> set[str]:
    section = result.get("positives", {})
    if not isinstance(section, dict):
        return set()
    found: set[str] = set()
    for key in keys:
        value = section.get(key)
        if isinstance(value, (list, tuple, set)):
            found.update(str(item) for item in value)
    return found


def _section_changes(baseline: dict[str, Any], candidate: dict[str, Any]) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    for section in ("workload", "runtime", "cost"):
        before = baseline.get(section)
        after = candidate.get(section)
        if not isinstance(before, dict) or not isinstance(after, dict):
            before_value = _metric_value(before)
            after_value = _metric_value(after)
            absolute = after_value - before_value if before_value is not None and after_value is not None else None
            changes.append({
                "section": section, "field": "value", "baseline": before,
                "candidate": after, "absolute_change": absolute,
                "relative_change": absolute / before_value if absolute is not None and before_value else None,
            })
            continue
        for field in sorted(set(before) | set(after)):
            old, new = before.get(field), after.get(field)
            before_value, after_value = _metric_value(old), _metric_value(new)
            absolute = after_value - before_value if before_value is not None and after_value is not None else None
            changes.append({
                "section": section, "field": field, "baseline": old, "candidate": new,
                "absolute_change": absolute,
                "relative_change": absolute / before_value if absolute is not None and before_value else None,
            })
    return changes


def _cmd_compare(args: argparse.Namespace) -> int:
    baseline = _unwrap_result(_load_result(args.baseline))
    candidate = _unwrap_result(_load_result(args.candidate))
    base_defs = baseline.get("metric_definitions", DEFAULT_METRIC_DEFINITIONS)
    cand_defs = candidate.get("metric_definitions", DEFAULT_METRIC_DEFINITIONS)
    base_budgets = baseline.get("budgets", {})
    cand_budgets = candidate.get("budgets", {})
    definitions_equal = base_defs == cand_defs
    budgets_equal = base_budgets == cand_budgets
    report: dict[str, Any] = {
        "schema": "die02-compare-v1",
        "baseline": str(args.baseline),
        "candidate": str(args.candidate),
        "baseline_suite": baseline.get("suite"),
        "candidate_suite": candidate.get("suite"),
        "metric_definitions_equal": definitions_equal,
        "budgets_equal": budgets_equal,
    }
    if not (definitions_equal and budgets_equal):
        reasons = []
        if not definitions_equal:
            reasons.append(f"metric definitions differ: {base_defs!r} vs {cand_defs!r}")
        if not budgets_equal:
            reasons.append(f"budgets differ: {base_budgets!r} vs {cand_budgets!r}")
        report.update({
            "comparable": False,
            "refused": True,
            "reason": "; ".join(reasons),
        })
        _emit(report, args.out)
        return 2

    base_metrics = baseline.get("metrics", {})
    cand_metrics = candidate.get("metrics", {})
    changes = []
    if isinstance(base_metrics, dict) and isinstance(cand_metrics, dict):
        for name in sorted(set(base_metrics) | set(cand_metrics)):
            before = _metric_value(base_metrics.get(name))
            after = _metric_value(cand_metrics.get(name))
            absolute = after - before if before is not None and after is not None else None
            changes.append({
                "name": name,
                "baseline": before,
                "candidate": after,
                "absolute_change": absolute,
                "relative_change": absolute / before if absolute is not None and before else None,
            })

    base_detected = _ids(baseline, "detected", "true_positives", "tp")
    cand_detected = _ids(candidate, "detected", "true_positives", "tp")
    cand_known = _ids(candidate, "known", "all_positives")
    base_fp = _ids(baseline, "false_positives", "fp")
    cand_fp = _ids(candidate, "false_positives", "fp")
    report.update({
        "comparable": True,
        "refused": False,
        "metric_changes": changes,
        "newly_detected_positives": sorted(cand_detected - base_detected),
        "newly_missed_positives": sorted(base_detected - cand_detected),
        "known_positives_still_missed": sorted(cand_known - cand_detected),
        "false_positives_added": sorted(cand_fp - base_fp),
        "false_positives_removed": sorted(base_fp - cand_fp),
        "resource_changes": _section_changes(baseline, candidate),
    })
    _emit(report, args.out)
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    result = _unwrap_result(_load_result(args.result))
    metrics = result.get("metrics", {})
    rows: list[dict[str, Any]] = []
    if isinstance(metrics, dict):
        for name in sorted(metrics):
            value = metrics[name]
            row: dict[str, Any] = {"name": name}
            if isinstance(value, dict):
                row.update(value)
            else:
                row["value"] = _metric_value(value)
            rows.append(row)
    report = {
        "schema": "die02-report-v1",
        "suite": result.get("suite"),
        "dataset_id": result.get("dataset_id"),
        "record_count": result.get("record_count"),
        "offline": result.get("offline", True),
        "metric_definitions": result.get("metric_definitions", DEFAULT_METRIC_DEFINITIONS),
        "budgets": result.get("budgets", {}),
        "metrics": rows,
        "positives": result.get("positives", {}),
        "workload": result.get("workload", {}),
        "runtime": result.get("runtime", {}),
        "cost": result.get("cost", {}),
        "limitations": result.get("limitations", []),
    }
    _emit(report, args.out)
    return 0


def _cmd_historical(args: argparse.Namespace) -> int:
    from .historical_runner import HistoricalRunnerError, run as run_historical

    synthetic = None
    if args.synthetic:
        from .historical_runner import synthetic_records
        synthetic = synthetic_records()
    try:
        with offline_boundary():
            assert_no_live_collection()
            result = run_historical(
                args.manifest,
                partition=args.partition,
                root=args.root,
                synthetic_records=synthetic,
                resolve_only=args.resolve_only,
            )
    except (HistoricalRunnerError, DatasetValidationError, OfflineViolation) as exc:
        raise CliError(f"historical evaluation failed: {exc}") from exc
    _emit(result, args.out)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except (CliError, DatasetValidationError, OfflineViolation) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
