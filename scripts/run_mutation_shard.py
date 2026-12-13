#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

import mutmut.__main__ as mutmut_main
from mutation_shard_common import (
    CLEAN_AUDIT_PREFIX,
    FORMAT_VERSION,
    INCOMPLETE_STATUSES,
    MAX_SUBSHARDS,
    MIN_SUBSHARDS,
    RETRY_FORMAT_VERSION,
    PlanContext,
    ValidationError,
    git_rev,
    list_files,
    load_plan,
    read_json,
    require_clean_suite,
    retry_plan_digest,
    subshard_result_name,
    verify_baseline_file_manifest,
    write_json,
)
from mutmut.configuration import ProcessIsolation, config
from mutmut.mutation.trampoline import set_mutant_under_test
from mutmut.runners.harness import PytestRunner
from mutmut.stats import status_by_exit_code
from mutmut.utils.file_utils import change_cwd, setup_source_paths
from mutmut.workers.isolation import ForkRunner


class TestCounter:
    def __init__(self) -> None:
        self.count = 0

    def pytest_runtest_logstart(self, nodeid: str, location: Any) -> None:
        del nodeid, location
        self.count += 1


@dataclass(frozen=True)
class ShardRun:
    context: PlanContext
    shard_index: int
    names: list[str]
    clean_suite: dict[str, Any]
    started_at: str
    started: float
    subshard_index: int | None = None
    subshard_count: int | None = None


def verify_split_plan(plan: dict[str, Any], context: PlanContext) -> None:
    expected = {
        "format_version": RETRY_FORMAT_VERSION,
        "valid": True,
        "head_sha": context.baseline["head_sha"],
        "tree_sha": context.baseline["tree_sha"],
        "baseline_digest": context.plan["baseline_digest"],
        "plan_digest": context.plan["plan_digest"],
        "baseline_file_manifest_digest": context.baseline_manifest_digest,
        "clean_test_baseline_count": context.baseline["clean_test_count"],
        "shard_count": context.plan["shard_count"],
        "max_subshards": MAX_SUBSHARDS,
    }
    for key, value in expected.items():
        if plan.get(key) != value:
            raise ValidationError(f"split plan 的 {key} 不匹配")
    if plan.get("retry_plan_digest") != retry_plan_digest(plan):
        raise ValidationError("split plan digest 不匹配")
    if plan.get("errors") or plan.get("rejected_jobs"):
        raise ValidationError("split plan 含拒绝项或错误")


def split_entries(plan: dict[str, Any], shard_index: int) -> tuple[list[dict[str, Any]], int]:
    split_shards = plan.get("split_shards")
    if not isinstance(split_shards, list) or shard_index not in split_shards:
        raise ValidationError(f"shard {shard_index} 不在 split plan 的拆分集合中")
    entries = [split for split in plan.get("splits", []) if split.get("shard_index") == shard_index]
    counts = {entry.get("subshard_count") for entry in entries}
    if len(counts) != 1:
        raise ValidationError(f"shard {shard_index} 的子分片数量不一致")
    subshard_count = counts.pop()
    if not isinstance(subshard_count, int) or not MIN_SUBSHARDS <= subshard_count <= MAX_SUBSHARDS:
        raise ValidationError(f"shard {shard_index} 的子分片数量无效")
    if len(entries) != subshard_count or [entry.get("subshard_index") for entry in entries] != list(
        range(subshard_count)
    ):
        raise ValidationError(f"shard {shard_index} 的子分片集合不完整")
    return entries, subshard_count


def load_subshard_names(
    context: PlanContext, split_plan_path: Path, shard_index: int, subshard_index: int
) -> tuple[list[str], int]:
    plan = read_json(split_plan_path)
    verify_split_plan(plan, context)
    entries, subshard_count = split_entries(plan, shard_index)
    if not 0 <= subshard_index < subshard_count:
        raise ValidationError(f"子分片 index 超出范围: {subshard_index}")
    names = [name for entry in entries for name in entry["names"]]
    assigned = context.assignments[shard_index]
    if len(names) != len(set(names)) or set(names) != set(assigned):
        raise ValidationError(f"shard {shard_index} 的子分片命名并集与计划不一致")
    entry = entries[subshard_index]
    if entry.get("mutant_count") != len(entry["names"]):
        raise ValidationError(f"shard {shard_index} 子分片 {subshard_index} 的数量不一致")
    return list(entry["names"]), subshard_count


def run_clean_probe(output_path: Path) -> int:
    if config().process_isolation is not ProcessIsolation.FORK:
        raise ValidationError("clean 护栏仅支持 mutmut fork process_isolation")
    mutated_source = str(Path("mutants/src").absolute())
    if mutated_source not in sys.path:
        setup_source_paths()
    set_mutant_under_test("")
    counter = TestCounter()
    runner = PytestRunner()
    pytest_args = [
        "-x",
        "-q",
        "-p",
        "no:randomly",
        "-p",
        "no:random-order",
        *config().pytest_add_cli_args_test_selection,
    ]
    started_at = datetime.now(UTC).isoformat()
    started = time.monotonic()
    with change_cwd("mutants"):
        exit_code = int(runner.execute_pytest(pytest_args, plugins=[counter]))
    write_json(
        output_path,
        {
            "exit_code": exit_code,
            "test_count": counter.count,
            "started_at": started_at,
            "finished_at": datetime.now(UTC).isoformat(),
            "duration_seconds": time.monotonic() - started,
            "error": None,
        },
    )
    return exit_code


def verify_copied_assets() -> None:
    missing: list[str] = []
    for asset in config().also_copy:
        source = Path(asset)
        target = Path("mutants") / asset
        if source.is_file():
            if not target.is_file():
                missing.append(str(asset))
            continue
        if not source.is_dir():
            continue
        target_files = set(list_files(target)) if target.is_dir() else set()
        missing.extend(
            str(asset / relative) for relative in sorted(set(list_files(source)) - target_files)
        )
    if missing:
        raise ValidationError(f"baseline artifact 缺少 also_copy 资产: {missing[:10]}")


def verify_baseline_artifact(context: PlanContext) -> None:
    baseline = context.baseline
    if git_rev("HEAD") != baseline["head_sha"]:
        raise ValidationError("shard checkout 的 head 与 baseline 不匹配")
    if git_rev("HEAD^{tree}") != baseline["tree_sha"]:
        raise ValidationError("shard checkout 的 tree 与 baseline 不匹配")
    if not Path("mutants/mutmut-stats.json").is_file():
        raise ValidationError("baseline artifact 缺少 mutmut-stats.json")
    verify_baseline_file_manifest(Path("mutants"))
    verify_copied_assets()
    clean_suite = read_json(Path("mutants/clean-suite.json"))
    if clean_suite["exit_code"] != 0 or clean_suite["test_count"] != baseline["clean_test_count"]:
        raise ValidationError("baseline artifact 的 clean suite 记录不匹配")
    meta_names: set[str] = set()
    stale_names: list[str] = []
    for meta_path in Path("mutants").rglob("*.meta"):
        meta = read_json(meta_path)
        meta_names.update(meta["exit_code_by_key"])
        stale_names.extend(
            name for name, code in meta["exit_code_by_key"].items() if code is not None
        )
    if meta_names != set(context.baseline_by_name):
        raise ValidationError("baseline artifact 的 mutant 命名集合不完整")
    if stale_names:
        raise ValidationError("baseline artifact 含非空旧结果")


def print_clean_audit(clean_suite: dict[str, Any]) -> None:
    if sys.__stdout__ is None:
        raise ValidationError("无法写入 clean stage 审计标记")
    print(
        f"{CLEAN_AUDIT_PREFIX} "
        f"patch_hit={clean_suite['patch_hit']} "
        f"patched_method={clean_suite['patched_method']} "
        f"exit_code={clean_suite.get('exit_code')} "
        f"tests={clean_suite.get('test_count')} "
        f"started_at={clean_suite.get('started_at')} "
        f"finished_at={clean_suite.get('finished_at')} "
        f"noop_allowed={clean_suite.get('noop_allowed', False)}",
        file=sys.__stdout__,
        flush=True,
    )


def execute_mutants(
    names: list[str],
    max_children: int,
    expected_clean_count: int,
    clean_suite: dict[str, Any],
) -> BaseException | None:
    def verified_clean_stage(_: object, **__: object) -> int:
        clean_suite.update({"patch_hit": True, "patched_method": "ForkRunner.run_clean_tests"})
        output_path = Path("mutation-results/clean-suite.json")
        run_clean_probe(output_path)
        result = read_json(output_path)
        clean_suite.update(result)
        require_clean_suite(result, expected_clean_count)
        clean_suite["noop_allowed"] = True
        print_clean_audit(clean_suite)
        return 0

    try:
        with patch.object(ForkRunner, "run_clean_tests", verified_clean_stage):
            mutmut_main.cli.main(
                args=["run", "--max-children", str(max_children), *names],
                prog_name="mutmut",
            )
    except (Exception, SystemExit, KeyboardInterrupt) as error:
        return error
    return None


def read_assigned_results(
    context: PlanContext, names: list[str]
) -> tuple[dict[str, tuple[int | None, float | None, str | None]], list[str]]:
    assigned = set(names)
    found: dict[str, tuple[int | None, float | None, str | None]] = {}
    extra_names: list[str] = []
    for meta_path in sorted(Path("mutants").rglob("*.meta")):
        meta = read_json(meta_path)
        for name, exit_code in meta["exit_code_by_key"].items():
            if name in assigned:
                found[name] = (
                    exit_code,
                    meta["durations_by_key"].get(name),
                    meta["type_check_error_by_key"].get(name),
                )
            elif exit_code is not None:
                extra_names.append(name)
    return found, extra_names


def collect_result(run: ShardRun) -> dict[str, Any]:
    context = run.context
    names = run.names
    clean_suite = run.clean_suite
    found, extra_names = read_assigned_results(context, names)
    results = []
    for name in names:
        exit_code, duration, type_check_error = found.get(name, (None, None, None))
        results.append(
            {
                "name": name,
                "source_path": context.baseline_by_name[name],
                "exit_code": exit_code,
                "status": status_by_exit_code[exit_code],
                "duration_seconds": duration,
                "type_check_error": type_check_error,
            }
        )
    baseline_count = context.baseline["clean_test_count"]
    clean_count = clean_suite.get("test_count")
    clean_complete = (
        clean_suite.get("patch_hit") is True
        and clean_suite.get("patched_method") == "ForkRunner.run_clean_tests"
        and clean_suite.get("noop_allowed") is True
        and clean_suite.get("exit_code") == 0
        and clean_count == baseline_count
    )
    complete = (
        clean_complete
        and set(found) == set(names)
        and not extra_names
        and all(result["exit_code"] is not None for result in results)
        and all(result["status"] not in INCOMPLETE_STATUSES for result in results)
    )
    plan = context.plan
    return {
        "format_version": FORMAT_VERSION,
        "scope": plan["scope"],
        "shard_index": run.shard_index,
        "shard_count": plan["shard_count"],
        "subshard_index": run.subshard_index,
        "subshard_count": run.subshard_count,
        "head_sha": context.baseline["head_sha"],
        "tree_sha": context.baseline["tree_sha"],
        "baseline_digest": plan["baseline_digest"],
        "plan_digest": plan["plan_digest"],
        "baseline_file_manifest_digest": context.baseline_manifest_digest,
        "started_at": run.started_at,
        "finished_at": datetime.now(UTC).isoformat(),
        "duration_seconds": time.monotonic() - run.started,
        "clean_test_baseline_count": baseline_count,
        "clean_test_actual_count": clean_count,
        "clean_test_started_at": clean_suite.get("started_at"),
        "clean_test_finished_at": clean_suite.get("finished_at"),
        "clean_test_duration_seconds": clean_suite.get("duration_seconds"),
        "clean_test_count_matches": clean_count == baseline_count,
        "clean_stage_patch_hit": clean_suite.get("patch_hit") is True,
        "clean_stage_patched_method": clean_suite.get("patched_method"),
        "mutmut_clean_noop_allowed": clean_complete,
        "expected_mutant_count": len(names),
        "executed_mutant_count": sum(result["exit_code"] is not None for result in results),
        "extra_names": sorted(extra_names),
        "complete": complete,
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--shard-index", type=int, required=True)
    parser.add_argument("--max-children", type=int, required=True)
    parser.add_argument("--subshard-index", type=int)
    parser.add_argument("--split-plan")
    parser.add_argument("--round", type=int)
    args = parser.parse_args()
    if (args.subshard_index is None) != (args.split_plan is None):
        print("ERROR: --subshard-index 与 --split-plan 必须同时提供", file=sys.stderr)
        return 1
    label = f"shard {args.shard_index}"
    if args.subshard_index is not None:
        label = f"{label} 子分片 {args.subshard_index}"
    try:
        context = load_plan(
            Path("mutants/mutation-plan/shards.json"),
            Path("mutants/mutation-plan/baseline.json"),
        )
        verify_baseline_artifact(context)
        subshard_count: int | None = None
        if args.subshard_index is None:
            names = context.assignments[args.shard_index]
        else:
            names, subshard_count = load_subshard_names(
                context, Path(args.split_plan), args.shard_index, args.subshard_index
            )
    except ValidationError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    started_at = datetime.now(UTC).isoformat()
    started = time.monotonic()
    clean_suite: dict[str, Any] = {}
    failure = execute_mutants(
        names,
        args.max_children,
        context.baseline["clean_test_count"],
        clean_suite,
    )
    result = collect_result(
        ShardRun(
            context=context,
            shard_index=args.shard_index,
            names=names,
            clean_suite=clean_suite,
            started_at=started_at,
            started=started,
            subshard_index=args.subshard_index,
            subshard_count=subshard_count,
        )
    )
    result_name = (
        f"shard-{args.shard_index:02d}.json"
        if args.subshard_index is None
        else subshard_result_name(args.shard_index, args.subshard_index)
    )
    results_dir = Path("mutation-results")
    if args.round is not None:
        results_dir = results_dir / f"round-{args.round}"
    write_json(results_dir / result_name, result)
    if isinstance(failure, ValidationError):
        print(f"ERROR: {failure}", file=sys.stderr)
        return 1
    if failure is not None:
        raise failure
    if not result["complete"]:
        print(f"ERROR: {label} 未完整执行", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
