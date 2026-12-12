#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mutation_shard_common import (
    FORMAT_VERSION,
    INCOMPLETE_STATUSES,
    PlanContext,
    ValidationError,
    git_rev,
    load_plan,
    read_json,
    write_json,
)
from mutmut.__main__ import cli
from mutmut.stats import status_by_exit_code


def verify_baseline_artifact(context: PlanContext) -> None:
    baseline = context.baseline
    if git_rev("HEAD") != baseline["head_sha"]:
        raise ValidationError("shard checkout 的 head 与 baseline 不匹配")
    if git_rev("HEAD^{tree}") != baseline["tree_sha"]:
        raise ValidationError("shard checkout 的 tree 与 baseline 不匹配")
    if not Path("mutants/mutmut-stats.json").is_file():
        raise ValidationError("baseline artifact 缺少 mutmut-stats.json")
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


def execute_mutants(names: list[str], max_children: int) -> BaseException | None:
    try:
        cli.main(args=["run", "--max-children", str(max_children), *names], prog_name="mutmut")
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


def collect_result(
    context: PlanContext, shard_index: int, names: list[str], started_at: str, started: float
) -> dict[str, Any]:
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
    complete = (
        set(found) == set(names)
        and not extra_names
        and all(result["exit_code"] is not None for result in results)
        and all(result["status"] not in INCOMPLETE_STATUSES for result in results)
    )
    plan = context.plan
    return {
        "format_version": FORMAT_VERSION,
        "scope": plan["scope"],
        "shard_index": shard_index,
        "shard_count": plan["shard_count"],
        "head_sha": context.baseline["head_sha"],
        "tree_sha": context.baseline["tree_sha"],
        "baseline_digest": plan["baseline_digest"],
        "plan_digest": plan["plan_digest"],
        "started_at": started_at,
        "finished_at": datetime.now(UTC).isoformat(),
        "duration_seconds": time.monotonic() - started,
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
    args = parser.parse_args()
    try:
        context = load_plan(
            Path("mutants/mutation-plan/shards.json"),
            Path("mutants/mutation-plan/baseline.json"),
        )
        verify_baseline_artifact(context)
        names = context.assignments[args.shard_index]
    except ValidationError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    started_at = datetime.now(UTC).isoformat()
    started = time.monotonic()
    failure = execute_mutants(names, args.max_children)
    result = collect_result(context, args.shard_index, names, started_at, started)
    write_json(Path("mutation-results", f"shard-{args.shard_index:02d}.json"), result)
    if failure is not None:
        raise failure
    if not result["complete"]:
        print(f"ERROR: shard {args.shard_index} 未完整执行", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
