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
    JOB_TIMEOUT_SECONDS,
    MAX_PLATFORM_RETRIES,
    MAX_SUBSHARDS,
    MAX_TIMEOUT_SPLIT_SHARDS,
    MIN_SUBSHARDS,
    RETRY_FORMAT_VERSION,
    PlanContext,
    ValidationError,
    load_plan,
    module_from_source,
    read_json,
    retry_plan_digest,
    subshard_result_name,
    write_json,
)
from mutmut.stats import status_by_exit_code

SHUTDOWN_RETRY_EXPECTATIONS = {
    "run_step_conclusion": "cancelled",
    "shutdown_signal": True,
    "timeout": False,
    "reason": "platform_shutdown",
    "retryable": True,
    "log_available": True,
}
COMMUNICATION_LOSS_RETRY_EXPECTATIONS = {
    "run_step_conclusion": None,
    "timeout": False,
    "reason": "platform_communication_loss",
    "retryable": True,
}
RETRY_UPLOAD_CONCLUSIONS = frozenset({"skipped", "success", "cancelled"})
COMMUNICATION_LOSS_UPLOAD_CONCLUSIONS = RETRY_UPLOAD_CONCLUSIONS | {None}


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
        "max_split_shards": MAX_TIMEOUT_SPLIT_SHARDS,
        "min_subshards": MIN_SUBSHARDS,
        "max_subshards": MAX_SUBSHARDS,
        "subshards_per_split_shard": MAX_SUBSHARDS,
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
) -> tuple[list[int], list[int], dict[int, list[dict[str, Any]]]]:
    if not isinstance(plan, dict):
        raise ValidationError("retry plan 不是 JSON object")
    verify_retry_metadata(plan, context, run_id, run_attempt)
    retry_shards = verified_retry_shards(plan, context)
    verify_retry_records(plan.get("jobs"), retry_shards, context)
    split_shards = verified_split_shards(plan, context)
    verify_split_records(plan.get("split_jobs"), split_shards, context)
    splits_by_shard = verified_splits(plan, context, split_shards)
    return retry_shards, split_shards, splits_by_shard


def verified_split_shards(plan: dict[str, Any], context: PlanContext) -> list[int]:
    split_shards = plan.get("split_shards")
    if not isinstance(split_shards, list) or any(
        not isinstance(index, int) or isinstance(index, bool) for index in split_shards
    ):
        raise ValidationError("split shard index 必须为整数")
    if split_shards != sorted(set(split_shards)):
        raise ValidationError("split shard index 必须唯一且有序")
    if len(split_shards) > MAX_TIMEOUT_SPLIT_SHARDS:
        raise ValidationError("split shard 数量超过上限")
    if plan.get("candidate_split_shards") != split_shards:
        raise ValidationError("split plan 的候选与采用集合不一致")
    if any(index not in context.assignments for index in split_shards):
        raise ValidationError("split plan 含计划外 shard")
    if set(split_shards) & set(plan.get("retry_shards") or []):
        raise ValidationError("同一 shard 不能同时重试与拆分")
    return split_shards


def verify_split_records(records: Any, split_shards: list[int], context: PlanContext) -> None:
    if not isinstance(records, list) or any(not isinstance(record, dict) for record in records):
        raise ValidationError("split plan 的 job 记录无效")
    if [record.get("index") for record in records] != split_shards:
        raise ValidationError("split plan 的 job 记录与 shard 集合不一致")
    for record in records:
        verify_split_record(record, context)


def verify_split_record(record: dict[str, Any], context: PlanContext) -> None:
    expected = {
        "run_step_conclusion": "cancelled",
        "shutdown_signal": False,
        "timeout": True,
        "reason": "job_timeout",
        "splittable": True,
    }
    if record.get("original_conclusion") not in {"failure", "cancelled"}:
        raise ValidationError("split job 的原始 conclusion 无效")
    if record.get("upload_step_conclusion") not in {"skipped", "success", "cancelled"}:
        raise ValidationError("split job 的原始上传步骤含非平台错误")
    for key, value in expected.items():
        if record.get(key) != value:
            raise ValidationError(f"split job 的 {key} 不匹配")
    if not isinstance(record.get("job_id"), int) or record["job_id"] < 1:
        raise ValidationError("split job 缺少有效 job_id")
    duration = record.get("duration_seconds")
    if not isinstance(duration, (int, float)) or duration < JOB_TIMEOUT_SECONDS:
        raise ValidationError("split job 时长未达到 timeout 上限")
    if not record.get("started_at") or not record.get("completed_at"):
        raise ValidationError("split job 缺少时间戳")
    verify_retry_clean_audit(record.get("clean_audit"), context)


def verified_splits(
    plan: dict[str, Any], context: PlanContext, split_shards: list[int]
) -> dict[int, list[dict[str, Any]]]:
    splits = plan.get("splits")
    if not isinstance(splits, list):
        raise ValidationError("split plan 的 splits 无效")
    by_shard: dict[int, list[dict[str, Any]]] = {index: [] for index in split_shards}
    for entry in splits:
        if not isinstance(entry, dict) or entry.get("shard_index") not in by_shard:
            raise ValidationError("split plan 含计划外子分片")
        by_shard[entry["shard_index"]].append(entry)
    count = plan["subshards_per_split_shard"]
    for index, entries in by_shard.items():
        if len(entries) != count or [entry.get("subshard_index") for entry in entries] != list(
            range(count)
        ):
            raise ValidationError(f"shard {index} 的子分片集合不完整")
        names = [name for entry in entries for name in entry.get("names", [])]
        assigned = context.assignments[index]
        if len(names) != len(set(names)) or set(names) != set(assigned):
            raise ValidationError(f"shard {index} 的子分片命名并集与计划不一致")
        for entry in entries:
            if entry.get("subshard_count") != count or entry.get("mutant_count") != len(
                entry.get("names", [])
            ):
                raise ValidationError(f"shard {index} 的子分片元数据不一致")
    if sum(len(entries) for entries in by_shard.values()) != len(splits):
        raise ValidationError("split plan 含未被采用的子分片")
    return by_shard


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


def verify_retry_record_common(
    record: dict[str, Any], allowed_upload_conclusions: frozenset[str | None]
) -> None:
    if record.get("original_conclusion") not in {"failure", "cancelled"}:
        raise ValidationError("retry job 的原始 conclusion 无效")
    if record.get("upload_step_conclusion") not in allowed_upload_conclusions:
        raise ValidationError("retry job 的原始上传步骤含非平台错误")
    if not isinstance(record.get("job_id"), int) or record["job_id"] < 1:
        raise ValidationError("retry job 缺少有效 job_id")
    duration = record.get("duration_seconds")
    if not isinstance(duration, (int, float)) or not 0 <= duration < JOB_TIMEOUT_SECONDS:
        raise ValidationError(f"retry job 时长无效或达到 {JOB_TIMEOUT_SECONDS // 60} 分钟上限")
    if not record.get("started_at") or not record.get("completed_at"):
        raise ValidationError("retry job 缺少时间戳")


def verify_shutdown_retry_record(record: dict[str, Any], context: PlanContext) -> None:
    verify_retry_record_common(record, RETRY_UPLOAD_CONCLUSIONS)
    for key, value in SHUTDOWN_RETRY_EXPECTATIONS.items():
        if record.get(key) != value:
            raise ValidationError(f"retry job 的 {key} 不匹配")
    verify_retry_clean_audit(record.get("clean_audit"), context)


def verify_communication_loss_retry_record(record: dict[str, Any], context: PlanContext) -> None:
    verify_retry_record_common(record, COMMUNICATION_LOSS_UPLOAD_CONCLUSIONS)
    for key, value in COMMUNICATION_LOSS_RETRY_EXPECTATIONS.items():
        if record.get(key) != value:
            raise ValidationError(f"retry job 的 {key} 不匹配")
    log_available = record.get("log_available")
    lost_communication = record.get("lost_communication")
    if not isinstance(log_available, bool) or not isinstance(lost_communication, bool):
        raise ValidationError("retry job 缺少 log_available 或 lost_communication 证据")
    if log_available and not lost_communication:
        raise ValidationError("retry job 缺少 runner 失联证据")
    if not isinstance(record.get("shutdown_signal"), bool):
        raise ValidationError("retry job 缺少 shutdown_signal 证据")
    if log_available:
        verify_retry_clean_audit(record.get("clean_audit"), context)
        return
    if record.get("clean_audit") is not None or record.get("shutdown_signal") is not False:
        raise ValidationError("retry job 的无日志证据与 clean 审计不一致")


def verify_retry_record(record: dict[str, Any], context: PlanContext) -> None:
    reason = record.get("reason")
    if reason == "platform_shutdown":
        verify_shutdown_retry_record(record, context)
    elif reason == "platform_communication_loss":
        verify_communication_loss_retry_record(record, context)
    else:
        raise ValidationError(f"retry job 的 reason 无效: {reason}")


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


@dataclass(frozen=True)
class MergeInputs:
    context: PlanContext
    original_results_dir: Path
    retry_results_dir: Path
    split_results_dir: Path
    retry_shards: list[int]
    split_shards: list[int]
    splits_by_shard: dict[int, list[dict[str, Any]]]
    retry_plan: dict[str, Any]


def verify_artifact_sets(inputs: MergeInputs) -> None:
    retry_set = set(inputs.retry_shards)
    split_set = set(inputs.split_shards)
    required_original = {
        f"shard-{index:02d}.json"
        for index in inputs.context.assignments
        if index not in retry_set and index not in split_set
    }
    allowed_original = {f"shard-{index:02d}.json" for index in inputs.context.assignments}
    expected_retry = {f"shard-{index:02d}.json" for index in inputs.retry_shards}
    expected_split = {
        subshard_result_name(entry["shard_index"], entry["subshard_index"])
        for entries in inputs.splits_by_shard.values()
        for entry in entries
    }
    actual_original = {path.name for path in inputs.original_results_dir.glob("shard-*.json")}
    actual_retry = {path.name for path in inputs.retry_results_dir.glob("shard-*.json")}
    actual_split = {path.name for path in inputs.split_results_dir.glob("shard-*.json")}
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
    if actual_split != expected_split:
        raise ValidationError(
            "split shard artifact 集合不完整: "
            f"missing={sorted(expected_split - actual_split)} "
            f"extra={sorted(actual_split - expected_split)}"
        )


def shard_units(
    inputs: MergeInputs, index: int
) -> tuple[str, list[tuple[Path, dict[str, Any] | None]]]:
    if index in inputs.retry_shards:
        return "retry", [(inputs.retry_results_dir / f"shard-{index:02d}.json", None)]
    if index in inputs.split_shards:
        return "split", [
            (inputs.split_results_dir / subshard_result_name(index, entry["subshard_index"]), entry)
            for entry in inputs.splits_by_shard[index]
        ]
    return "original", [(inputs.original_results_dir / f"shard-{index:02d}.json", None)]


def verify_unit_names(
    result: dict[str, Any],
    index: int,
    result_source: str,
    split_entry: dict[str, Any] | None,
    names: list[str],
) -> list[str]:
    if split_entry is None:
        if result.get("subshard_index") is not None or result.get("subshard_count") is not None:
            raise ValidationError(f"shard {index} 的 {result_source} 结果不得带子分片字段")
        return names
    if (
        result.get("subshard_index") != split_entry["subshard_index"]
        or result.get("subshard_count") != split_entry["subshard_count"]
    ):
        raise ValidationError(f"shard {index} 子分片 {split_entry['subshard_index']} 的标识不匹配")
    return split_entry["names"]


def load_unit(
    context: PlanContext,
    index: int,
    result_source: str,
    path: Path,
    split_entry: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    result = read_json(path)
    verify_result_metadata(result, context, index)
    unit_names = verify_unit_names(
        result, index, result_source, split_entry, context.assignments[index]
    )
    entries = verify_result_entries(result, context, index, unit_names)
    summary = {
        "subshard_index": split_entry["subshard_index"] if split_entry else None,
        "mutant_count": len(unit_names),
        "duration_seconds": result["duration_seconds"],
        "clean_test_count": result["clean_test_actual_count"],
        "clean_test_started_at": result["clean_test_started_at"],
        "clean_test_finished_at": result["clean_test_finished_at"],
        "clean_test_duration_seconds": result["clean_test_duration_seconds"],
        "mutmut_clean_noop_allowed": result["mutmut_clean_noop_allowed"],
        "clean_stage_patch_hit": result["clean_stage_patch_hit"],
        "clean_stage_patched_method": result["clean_stage_patched_method"],
        "counts": dict(sorted(Counter(entry["status"] for entry in entries).items())),
    }
    return entries, summary


def build_shard_summary(
    index: int,
    result_source: str,
    original_job_id: int | None,
    shard_entries: list[dict[str, Any]],
    unit_summaries: list[dict[str, Any]],
) -> dict[str, Any]:
    summary = {
        "index": index,
        "result_source": result_source,
        "original_job_id": original_job_id,
        "mutant_count": len(shard_entries),
        "duration_seconds": sum(unit["duration_seconds"] for unit in unit_summaries),
        "clean_test_count": unit_summaries[0]["clean_test_count"],
        "clean_test_started_at": unit_summaries[0]["clean_test_started_at"],
        "clean_test_finished_at": unit_summaries[-1]["clean_test_finished_at"],
        "clean_test_duration_seconds": sum(
            unit["clean_test_duration_seconds"] for unit in unit_summaries
        ),
        "mutmut_clean_noop_allowed": all(
            unit["mutmut_clean_noop_allowed"] for unit in unit_summaries
        ),
        "clean_stage_patch_hit": all(unit["clean_stage_patch_hit"] for unit in unit_summaries),
        "clean_stage_patched_method": unit_summaries[0]["clean_stage_patched_method"],
        "counts": dict(sorted(Counter(entry["status"] for entry in shard_entries).items())),
    }
    if result_source == "split":
        summary["subshards"] = unit_summaries
    return summary


def load_results(inputs: MergeInputs) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    verify_artifact_sets(inputs)
    context = inputs.context
    retry_job_ids = {record["index"]: record["job_id"] for record in inputs.retry_plan["jobs"]}
    split_job_ids = {
        record["index"]: record["job_id"] for record in inputs.retry_plan["split_jobs"]
    }
    all_results: list[dict[str, Any]] = []
    summaries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, names in context.assignments.items():
        result_source, units = shard_units(inputs, index)
        shard_entries: list[dict[str, Any]] = []
        unit_summaries: list[dict[str, Any]] = []
        for path, split_entry in units:
            entries, unit_summary = load_unit(context, index, result_source, path, split_entry)
            for entry in entries:
                if entry["name"] in seen:
                    raise ValidationError(f"跨 shard 重复 mutant: {entry['name']}")
                seen.add(entry["name"])
            shard_entries.extend(entries)
            unit_summaries.append(unit_summary)
        if {entry["name"] for entry in shard_entries} != set(names):
            raise ValidationError(f"shard {index} 的结果命名集合与计划不一致")
        all_results.extend(shard_entries)
        original_job_id = {
            "retry": retry_job_ids.get(index),
            "split": split_job_ids.get(index),
        }.get(result_source)
        summaries.append(
            build_shard_summary(
                index, result_source, original_job_id, shard_entries, unit_summaries
            )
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
        "split_shards": retry_plan["split_shards"],
        "split_subshard_count": len(retry_plan["splits"]),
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
    parser.add_argument("--split-results-dir", required=True)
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
        retry_shards, split_shards, splits_by_shard = verify_retry_plan(
            retry_plan, context, args.run_id, args.run_attempt
        )
        all_results, summaries = load_results(
            MergeInputs(
                context=context,
                original_results_dir=Path(args.original_results_dir),
                retry_results_dir=Path(args.retry_results_dir),
                split_results_dir=Path(args.split_results_dir),
                retry_shards=retry_shards,
                split_shards=split_shards,
                splits_by_shard=splits_by_shard,
                retry_plan=retry_plan,
            )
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
                    "split_shards": split_shards,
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
