#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mutation_shard_common import (
    FORMAT_VERSION,
    INCOMPLETE_STATUSES,
    PlanContext,
    ValidationError,
    load_plan,
    module_from_source,
    read_json,
    write_json,
)
from mutmut.stats import status_by_exit_code


@dataclass(frozen=True)
class MergeData:
    coverage: dict[str, Any]
    summaries: list[dict[str, Any]]
    results: list[dict[str, Any]]
    counts: Counter[str]


def verify_result_metadata(result: dict[str, Any], context: PlanContext, index: int) -> None:
    plan = context.plan
    expected = {
        "format_version": FORMAT_VERSION,
        "scope": plan["scope"],
        "shard_index": index,
        "shard_count": plan["shard_count"],
        "head_sha": context.baseline["head_sha"],
        "tree_sha": context.baseline["tree_sha"],
        "baseline_digest": plan["baseline_digest"],
        "plan_digest": plan["plan_digest"],
        "baseline_file_manifest_digest": context.baseline_manifest_digest,
        "clean_test_baseline_count": context.baseline["clean_test_count"],
        "clean_test_actual_count": context.baseline["clean_test_count"],
        "clean_test_count_matches": True,
        "clean_stage_patch_hit": True,
        "clean_stage_patched_method": "ForkRunner.run_clean_tests",
        "mutmut_clean_noop_allowed": True,
    }
    for key, value in expected.items():
        if result.get(key) != value:
            raise ValidationError(f"shard {index} 的 {key} 不匹配")
    if result["extra_names"] or not result["complete"]:
        raise ValidationError(f"shard {index} 含额外结果或未完成")
    clean_seconds = result["clean_test_duration_seconds"]
    if not isinstance(clean_seconds, (int, float)) or clean_seconds < 0:
        raise ValidationError(f"shard {index} 缺少有效 clean suite 时长")
    if not result["clean_test_started_at"] or not result["clean_test_finished_at"]:
        raise ValidationError(f"shard {index} 缺少 clean suite 时间戳")


def verify_result_entries(
    result: dict[str, Any], context: PlanContext, index: int, names: list[str]
) -> list[dict[str, Any]]:
    entries = result["results"]
    result_names = [entry["name"] for entry in entries]
    if len(result_names) != len(set(result_names)) or set(result_names) != set(names):
        raise ValidationError(f"shard {index} 的命名集合与计划不一致")
    for entry in entries:
        name = entry["name"]
        if entry["source_path"] != context.baseline_by_name[name]:
            raise ValidationError(f"mutant source_path 不匹配: {name}")
        exit_code = entry["exit_code"]
        if exit_code is None:
            raise ValidationError(f"mutant 未完成: {name} (not checked)")
        if status_by_exit_code[exit_code] != entry["status"]:
            raise ValidationError(f"mutant verdict 无效: {name}")
        if entry["status"] in INCOMPLETE_STATUSES:
            raise ValidationError(f"mutant 未完成: {name} ({entry['status']})")
    return entries


def load_results(
    context: PlanContext, results_dir: Path
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    expected_files = {f"shard-{index:02d}.json" for index in context.assignments}
    actual_files = {path.name for path in results_dir.glob("shard-*.json")}
    if actual_files != expected_files:
        raise ValidationError(
            f"shard artifact 集合不完整: missing={sorted(expected_files - actual_files)} "
            f"extra={sorted(actual_files - expected_files)}"
        )
    all_results: list[dict[str, Any]] = []
    summaries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, names in context.assignments.items():
        result = read_json(results_dir / f"shard-{index:02d}.json")
        verify_result_metadata(result, context, index)
        entries = verify_result_entries(result, context, index, names)
        for entry in entries:
            if entry["name"] in seen:
                raise ValidationError(f"跨 shard 重复 mutant: {entry['name']}")
            seen.add(entry["name"])
        all_results.extend(entries)
        counts = Counter(entry["status"] for entry in entries)
        summaries.append(
            {
                "index": index,
                "mutant_count": len(names),
                "duration_seconds": result["duration_seconds"],
                "clean_test_count": result["clean_test_actual_count"],
                "clean_test_started_at": result["clean_test_started_at"],
                "clean_test_finished_at": result["clean_test_finished_at"],
                "clean_test_duration_seconds": result["clean_test_duration_seconds"],
                "mutmut_clean_noop_allowed": result["mutmut_clean_noop_allowed"],
                "clean_stage_patch_hit": result["clean_stage_patch_hit"],
                "clean_stage_patched_method": result["clean_stage_patched_method"],
                "counts": dict(sorted(counts.items())),
            }
        )
    return all_results, summaries


def build_coverage(context: PlanContext, executed_names: set[str]) -> dict[str, Any]:
    baseline_names = set(context.baseline_by_name)
    planned_names = {name for names in context.assignments.values() for name in names}
    if executed_names != planned_names:
        raise ValidationError("实际执行集合与计划集合不一致")
    missing = sorted(baseline_names - executed_names)
    return {
        "scope": context.plan["scope"],
        "baseline_mutant_count": len(baseline_names),
        "planned_mutant_count": len(planned_names),
        "executed_mutant_count": len(executed_names),
        "coverage_complete": not missing,
        "missing_count": len(missing),
        "missing_names": missing,
        "duplicate_count": 0,
        "extra_count": 0,
    }


def write_common_outputs(
    output_dir: Path,
    coverage: dict[str, Any],
    summaries: list[dict[str, Any]],
    all_results: list[dict[str, Any]],
) -> MergeData:
    counts = Counter(entry["status"] for entry in all_results)
    write_json(output_dir / "coverage.json", coverage)
    write_json(output_dir / "shards.json", summaries)
    with (output_dir / "all-results.jsonl").open("w") as output:
        for entry in sorted(all_results, key=lambda item: item["name"]):
            output.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
    return MergeData(
        coverage=coverage,
        summaries=summaries,
        results=all_results,
        counts=counts,
    )


def survivor_groups(all_results: list[dict[str, Any]], group: Any) -> dict[str, dict[str, Any]]:
    grouped: dict[str, list[str]] = {}
    for entry in all_results:
        if entry["status"] == "survived":
            grouped.setdefault(group(entry["source_path"]), []).append(entry["name"])
    return {
        key: {"count": len(names), "names": sorted(names)} for key, names in sorted(grouped.items())
    }


def write_full_outputs(
    output_dir: Path,
    context: PlanContext,
    data: MergeData,
) -> None:
    baseline = context.baseline
    plan = context.plan
    verdict = {
        "format_version": FORMAT_VERSION,
        "scope": "full",
        "complete": True,
        "head_sha": baseline["head_sha"],
        "tree_sha": baseline["tree_sha"],
        "baseline_digest": plan["baseline_digest"],
        "plan_digest": plan["plan_digest"],
        "baseline_file_manifest_digest": context.baseline_manifest_digest,
        "mutant_count": data.coverage["executed_mutant_count"],
        "counts": dict(sorted(data.counts.items())),
        "shard_count": plan["shard_count"],
        "shards": data.summaries,
    }
    write_json(output_dir / "verdict.json", verdict)
    survivors = sorted(entry["name"] for entry in data.results if entry["status"] == "survived")
    (output_dir / "survivors.txt").write_text("".join(f"{name}\n" for name in survivors))
    write_json(
        output_dir / "survivors-by-module.json",
        survivor_groups(data.results, module_from_source),
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args()
    output_dir = Path(args.output_dir)
    try:
        context = load_plan(
            Path("mutants/mutation-plan/shards.json"),
            Path("mutants/mutation-plan/baseline.json"),
        )
        all_results, summaries = load_results(context, Path(args.results_dir))
        coverage = build_coverage(context, {entry["name"] for entry in all_results})
        data = write_common_outputs(output_dir, coverage, summaries, all_results)
        if context.plan["scope"] == "smoke":
            write_json(
                output_dir / "smoke-report.json",
                {
                    "coverage": coverage,
                    "counts": dict(sorted(data.counts.items())),
                    "shards": summaries,
                },
            )
            raise ValidationError(
                "SMOKE_ONLY: "
                f"仅执行 {coverage['executed_mutant_count']}/{coverage['baseline_mutant_count']} "
                "个 mutants，禁止作为完整 verdict"
            )
        write_full_outputs(output_dir, context, data)
    except ValidationError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        write_json(output_dir / "validation-error.json", {"error": str(error)})
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
