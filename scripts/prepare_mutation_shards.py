#!/usr/bin/env python3
from __future__ import annotations

import argparse
import importlib.metadata
import json
import shutil
import sys
import time
from pathlib import Path
from typing import Any

from mutation_shard_common import (
    FORMAT_VERSION,
    ValidationError,
    assign_shards,
    baseline_digest,
    build_baseline_file_manifest,
    git_rev,
    load_plan,
    parse_baseline_entries,
    plan_digest,
    prune_caches,
    read_json,
    require_clean_suite,
    reset_results,
    sample_entries,
    verify_baseline_file_manifest,
    write_json,
)
from mutmut.__main__ import (
    _check_test_to_mutant_associations,
    collect_or_load_stats,
    collect_source_file_mutation_data,
    copy_also_copy_files,
    copy_src_dir,
    create_mutants,
    get_mutant_runner,
    setup_source_paths,
    store_lines_covered_by_tests,
)
from mutmut.mutation.trampoline import set_mutant_under_test
from run_mutation_shard import run_clean_probe


def generate_baseline(max_children: int) -> tuple[Any, int, float, float]:
    shutil.rmtree("mutants", ignore_errors=True)
    Path("mutants").mkdir()
    started = time.monotonic()
    set_mutant_under_test("mutant_generation")
    copy_src_dir()
    copy_also_copy_files()
    setup_source_paths()
    store_lines_covered_by_tests()
    generation = create_mutants(max_children)
    generation_seconds = time.monotonic() - started
    stats_started = time.monotonic()
    collect_or_load_stats(get_mutant_runner(max_children), apply_config_invalidation=True)
    stats_seconds = time.monotonic() - stats_started
    _, mutation_data = collect_source_file_mutation_data(mutant_names=[])
    _check_test_to_mutant_associations(mutation_data)
    return generation, len(mutation_data), generation_seconds, stats_seconds


def build_baseline(
    generation: Any, source_file_count: int, generation_seconds: float, stats_seconds: float
) -> dict[str, Any]:
    entries = parse_baseline_entries()
    reset_results()
    run_clean_probe(Path("mutants/clean-suite.json"))
    clean_suite = read_json(Path("mutants/clean-suite.json"))
    require_clean_suite(clean_suite)
    print(
        "Recorded full clean baseline: "
        f"exit_code={clean_suite['exit_code']} tests={clean_suite['test_count']} "
        f"started_at={clean_suite['started_at']} finished_at={clean_suite['finished_at']}"
    )
    prune_caches()
    baseline = {
        "format_version": FORMAT_VERSION,
        "head_sha": git_rev("HEAD"),
        "tree_sha": git_rev("HEAD^{tree}"),
        "mutmut_version": importlib.metadata.version("mutmut"),
        "mutant_count": len(entries),
        "source_file_count": source_file_count,
        "generation": {
            "mutated_files": generation.mutated,
            "ignored_files": generation.ignored,
            "unmodified_files": generation.unmodified,
            "seconds": generation_seconds,
        },
        "stats_seconds": stats_seconds,
        "clean_test_count": clean_suite["test_count"],
        "clean_test_seconds": clean_suite["duration_seconds"],
        "entries": entries,
    }
    baseline["baseline_digest"] = baseline_digest(baseline)
    return baseline


def build_plan(
    baseline: dict[str, Any], scope: str, shard_count: int, sample_size: int
) -> dict[str, Any]:
    selected = sample_entries(baseline["entries"], sample_size)
    shards = assign_shards(selected, shard_count)
    plan = {
        "format_version": FORMAT_VERSION,
        "scope": scope,
        "head_sha": baseline["head_sha"],
        "tree_sha": baseline["tree_sha"],
        "baseline_digest": baseline["baseline_digest"],
        "baseline_mutant_count": baseline["mutant_count"],
        "planned_mutant_count": len(selected),
        "coverage_complete": scope == "full",
        "shard_count": shard_count,
        "shards": [
            {
                "index": shard.index,
                "mutant_count": len(shard.names),
                "estimated_seconds": shard.estimated_seconds,
                "names": shard.names,
            }
            for shard in shards
        ],
    }
    plan["plan_digest"] = plan_digest(plan)
    return plan


def write_github_output(path: str, plan: dict[str, Any]) -> None:
    indexes = [shard["index"] for shard in plan["shards"]]
    with Path(path).open("a") as output:
        output.write(f"shards={json.dumps(indexes)}\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scope", choices=("full", "smoke"), required=True)
    parser.add_argument("--shard-count", type=int, required=True)
    parser.add_argument("--sample-size", type=int, default=0)
    parser.add_argument("--max-children", type=int, required=True)
    parser.add_argument("--github-output")
    args = parser.parse_args()
    try:
        generated = generate_baseline(args.max_children)
        baseline = build_baseline(*generated)
        plan = build_plan(baseline, args.scope, args.shard_count, args.sample_size)
        write_json(Path("mutants/mutation-plan/baseline.json"), baseline)
        write_json(Path("mutants/mutation-plan/shards.json"), plan)
        manifest = build_baseline_file_manifest(Path("mutants"))
        write_json(Path("mutants/baseline-files.json"), manifest)
        verify_baseline_file_manifest(Path("mutants"))
        load_plan(
            Path("mutants/mutation-plan/shards.json"),
            Path("mutants/mutation-plan/baseline.json"),
        )
        if args.github_output:
            write_github_output(args.github_output, plan)
    except ValidationError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "scope": plan["scope"],
                "baseline_mutants": baseline["mutant_count"],
                "planned_mutants": plan["planned_mutant_count"],
                "shard_count": plan["shard_count"],
                "baseline_digest": baseline["baseline_digest"],
                "plan_digest": plan["plan_digest"],
                "baseline_file_count": manifest["file_count"],
                "baseline_file_manifest_digest": manifest["manifest_digest"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
