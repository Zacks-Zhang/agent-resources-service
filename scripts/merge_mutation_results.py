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
    MAX_PLATFORM_RETRIES,
    RETRY_FORMAT_VERSION,
    PlanContext,
    ValidationError,
    load_plan,
    module_from_source,
    read_json,
    retry_plan_digest,
    write_json,
)
from mutmut.stats import status_by_exit_code


@dataclass(frozen=True)
class MergeData:
    coverage: dict[str, Any]
    summaries: list[dict[str, Any]]
    results: list[dict[str, Any]]
    counts: Counter[str]


def verify_retry_metadata(
    plan: dict[str, Any], context: PlanContext, run_id: int, run_attempt: int
) -> None:
    expected = {
        "format_version": RETRY_FORMAT_VERSION,
        "valid": True,
        "run_id": run_id,
        "run_attempt": run_attempt,
        "head_sha": context.baseline["head_sha"],
        "tree_sha": context.baseline["tree_sha"],
        "baseline_digest": context.plan["baseline_digest"],
        "plan_digest": context.plan["plan_digest"],
        "baseline_file_manifest_digest": context.baseline_manifest_digest,
        "clean_test_baseline_count": context.baseline["clean_test_count"],
        "shard_count": context.plan["shard_count"],
        "max_retries": MAX_PLATFORM_RETRIES,
    }
    for key, value in expected.items():
        if plan.get(key) != value:
            raise ValidationError(f"retry plan 的 {key} 不匹配")
    if plan.get("retry_plan_digest") != retry_plan_digest(plan):
        raise ValidationError("retry plan digest 不匹配")
    if plan.get("errors") or plan.get("rejected_jobs"):
        raise ValidationError("retry plan 含拒绝项或错误")


def verified_retry_shards(plan: dict[str, Any], context: PlanContext) -> list[int]:
    retry_shards = plan.get("retry_shards")
    if not isinstance(retry_shards, list) or any(
        not isinstance(index, int) or isinstance(index, bool) for index in retry_shards
    ):
        raise ValidationError("retry shard index 必须为整数")
    if retry_shards != sorted(set(retry_shards)):
        raise ValidationError("retry shard index 必须唯一且有序")
    if len(retry_shards) > MAX_PLATFORM_RETRIES:
        raise ValidationError("retry shard 数量超过上限")
    if plan.get("candidate_retry_shards") != retry_shards:
        raise ValidationError("retry plan 的候选与采用集合不一致")
    if any(index not in context.assignments for index in retry_shards):
        raise ValidationError("retry plan 含计划外 shard")
    return retry_shards


def verify_retry_records(records: Any, retry_shards: list[int], context: PlanContext) -> None:
    if not isinstance(records, list) or any(not isinstance(record, dict) for record in records):
        raise ValidationError("retry plan 的 job 记录无效")
    if [record.get("index") for record in records] != retry_shards:
        raise ValidationError("retry plan 的 job 记录与 shard 集合不一致")
    for record in records:
        verify_retry_record(record, context)


def verify_retry_plan(
    plan: dict[str, Any], context: PlanContext, run_id: int, run_attempt: int
) -> list[int]:
    if not isinstance(plan, dict):
        raise ValidationError("retry plan 不是 JSON object")
    verify_retry_metadata(plan, context, run_id, run_attempt)
    retry_shards = verified_retry_shards(plan, context)
    verify_retry_records(plan.get("jobs"), retry_shards, context)
    return retry_shards


def verify_retry_clean_audit(clean_audit: Any, context: PlanContext) -> None:
    expected = {
        "patch_hit": True,
        "patched_method": "ForkRunner.run_clean_tests",
        "exit_code": 0,
        "test_count": context.baseline["clean_test_count"],
        "noop_allowed": True,
    }
    if not isinstance(clean_audit, dict):
        raise ValidationError("retry job 缺少 clean stage 审计")
    for key, value in expected.items():
        if clean_audit.get(key) != value:
            raise ValidationError(f"retry job 的 clean stage {key} 不匹配")
    if not clean_audit.get("started_at") or not clean_audit.get("finished_at"):
        raise ValidationError("retry job 的 clean stage 缺少时间戳")


def verify_retry_record(record: dict[str, Any], context: PlanContext) -> None:
    expected = {
        "run_step_conclusion": "cancelled",
        "shutdown_signal": True,
        "timeout": False,
        "reason": "platform_shutdown",
        "retryable": True,
    }
    if record.get("original_conclusion") not in {"failure", "cancelled"}:
        raise ValidationError("retry job 的原始 conclusion 无效")
    if record.get("upload_step_conclusion") not in {"skipped", "success", "cancelled"}:
        raise ValidationError("retry job 的原始上传步骤含非平台错误")
    for key, value in expected.items():
        if record.get(key) != value:
            raise ValidationError(f"retry job 的 {key} 不匹配")
    if not isinstance(record.get("job_id"), int) or record["job_id"] < 1:
        raise ValidationError("retry job 缺少有效 job_id")
    duration = record.get("duration_seconds")
    if not isinstance(duration, (int, float)) or not 0 <= duration < 60 * 60:
        raise ValidationError("retry job 时长无效或达到 60 分钟上限")
    if not record.get("started_at") or not record.get("completed_at"):
        raise ValidationError("retry job 缺少时间戳")
    verify_retry_clean_audit(record.get("clean_audit"), context)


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
    context: PlanContext,
    original_results_dir: Path,
    retry_results_dir: Path,
    retry_shards: list[int],
    retry_plan: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    retry_set = set(retry_shards)
    required_original = {
        f"shard-{index:02d}.json" for index in context.assignments if index not in retry_set
    }
    allowed_original = {f"shard-{index:02d}.json" for index in context.assignments}
    expected_retry = {f"shard-{index:02d}.json" for index in retry_shards}
    actual_original = {path.name for path in original_results_dir.glob("shard-*.json")}
    actual_retry = {path.name for path in retry_results_dir.glob("shard-*.json")}
    if not required_original <= actual_original or not actual_original <= allowed_original:
        raise ValidationError(
            "原始 shard artifact 集合不完整: "
            f"missing={sorted(required_original - actual_original)} "
            f"extra={sorted(actual_original - allowed_original)}"
        )
    if actual_retry != expected_retry:
        raise ValidationError(
            "retry shard artifact 集合不完整: "
            f"missing={sorted(expected_retry - actual_retry)} "
            f"extra={sorted(actual_retry - expected_retry)}"
        )
    all_results: list[dict[str, Any]] = []
    summaries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, names in context.assignments.items():
        result_source = "retry" if index in retry_set else "original"
        results_dir = retry_results_dir if index in retry_set else original_results_dir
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
                "result_source": result_source,
                "original_job_id": next(
                    (record["job_id"] for record in retry_plan["jobs"] if record["index"] == index),
                    None,
                ),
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
    retry_plan: dict[str, Any],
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
        "retry_plan_digest": retry_plan["retry_plan_digest"],
        "retry_shards": retry_plan["retry_shards"],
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
    parser.add_argument("--original-results-dir", required=True)
    parser.add_argument("--retry-results-dir", required=True)
    parser.add_argument("--retry-plan", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--run-attempt", type=int, required=True)
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args()
    output_dir = Path(args.output_dir)
    try:
        context = load_plan(
            Path("mutants/mutation-plan/shards.json"),
            Path("mutants/mutation-plan/baseline.json"),
        )
        retry_plan = read_json(Path(args.retry_plan))
        retry_shards = verify_retry_plan(retry_plan, context, args.run_id, args.run_attempt)
        all_results, summaries = load_results(
            context,
            Path(args.original_results_dir),
            Path(args.retry_results_dir),
            retry_shards,
            retry_plan,
        )
        coverage = build_coverage(context, {entry["name"] for entry in all_results})
        data = write_common_outputs(output_dir, coverage, summaries, all_results)
        if context.plan["scope"] == "smoke":
            write_json(
                output_dir / "smoke-report.json",
                {
                    "coverage": coverage,
                    "counts": dict(sorted(data.counts.items())),
                    "retry_plan_digest": retry_plan["retry_plan_digest"],
                    "retry_shards": retry_shards,
                    "shards": summaries,
                },
            )
            raise ValidationError(
                "SMOKE_ONLY: "
                f"仅执行 {coverage['executed_mutant_count']}/{coverage['baseline_mutant_count']} "
                "个 mutants，禁止作为完整 verdict"
            )
        write_full_outputs(output_dir, context, data, retry_plan)
    except ValidationError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        write_json(output_dir / "validation-error.json", {"error": str(error)})
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
