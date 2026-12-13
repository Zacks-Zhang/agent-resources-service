from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

FORMAT_VERSION = 1
RETRY_FORMAT_VERSION = 4
MAX_PLATFORM_RETRIES = 16
MAX_TIMEOUT_SPLIT_SHARDS = 6
MAX_RECOVERY_ROUNDS = 3
MAX_RECOVERY_JOBS = 96
MIN_SUBSHARDS = 2
MAX_SUBSHARDS = 4
MUTATION_JOB_TIMEOUT_MINUTES = 90
JOB_TIMEOUT_SECONDS = MUTATION_JOB_TIMEOUT_MINUTES * 60
JOB_TIMEOUT_TOKEN = f"{MUTATION_JOB_TIMEOUT_MINUTES // 60}h{MUTATION_JOB_TIMEOUT_MINUTES % 60}m0s"
TIMEOUT_ANNOTATION_PATTERN = re.compile(r"The job has exceeded the maximum execution time of (\S+)")
BASELINE_MANIFEST = "baseline-files.json"
GENERATED_DIRECTORIES = {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
INCOMPLETE_STATUSES = {"not checked", "check was interrupted by user", "skipped"}
PLATFORM_SHUTDOWN_SIGNAL = (
    "The runner has received a shutdown signal. This can happen when the runner service is "
    "stopped, or a manually started runner is canceled."
)
PLATFORM_CANCELLED_MESSAGE = "The operation was canceled."
PLATFORM_LOST_COMMUNICATION = "The hosted runner lost communication with the server."
CLEAN_AUDIT_PREFIX = "Verified clean stage patch:"
RETRY_PLAN_NAME = "mutation-retry-plan-r{round}.json"


def recovery_plan_name(round_number: int) -> str:
    return RETRY_PLAN_NAME.format(round=round_number)


def recovery_results_dir(round_number: int) -> str:
    return f"round-{round_number}"


class ValidationError(RuntimeError):
    pass


@dataclass
class ShardAssignment:
    index: int
    names: list[str] = field(default_factory=list)
    estimated_seconds: float = 0.0


@dataclass(frozen=True)
class PlanContext:
    baseline: dict[str, Any]
    plan: dict[str, Any]
    assignments: dict[int, list[str]]
    baseline_by_name: dict[str, str]
    baseline_manifest_digest: str


def read_json(path: Path) -> Any:
    return json.loads(path.read_text())


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def digest(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode()).hexdigest()


def list_files(root: Path) -> dict[str, int]:
    files: dict[str, int] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if any(part in GENERATED_DIRECTORIES for part in relative.parts):
            continue
        files[relative.as_posix()] = path.stat().st_size
    return files


def build_baseline_file_manifest(root: Path) -> dict[str, Any]:
    file_sizes = {
        path: size for path, size in list_files(root).items() if path != BASELINE_MANIFEST
    }
    files = [{"path": path, "bytes": size} for path, size in file_sizes.items()]
    return {
        "format_version": FORMAT_VERSION,
        "file_count": len(files),
        "total_bytes": sum(file_sizes.values()),
        "manifest_digest": digest(files),
        "files": files,
    }


def verify_baseline_file_manifest(root: Path) -> str:
    manifest = read_json(root / BASELINE_MANIFEST)
    files = manifest["files"]
    if manifest["format_version"] != FORMAT_VERSION:
        raise ValidationError("baseline 文件清单 format_version 不匹配")
    if manifest["manifest_digest"] != digest(files):
        raise ValidationError("baseline 文件清单 digest 不匹配")
    expected = {entry["path"]: entry["bytes"] for entry in files}
    if len(expected) != manifest["file_count"] or len(files) != manifest["file_count"]:
        raise ValidationError("baseline 文件清单含重复路径或数量不一致")
    if sum(expected.values()) != manifest["total_bytes"]:
        raise ValidationError("baseline 文件清单总字节数不一致")
    actual = {path: size for path, size in list_files(root).items() if path != BASELINE_MANIFEST}
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    resized = sorted(path for path in set(expected) & set(actual) if expected[path] != actual[path])
    if missing or extra or resized:
        raise ValidationError(
            "baseline artifact 文件对账失败: "
            f"missing={missing[:5]} extra={extra[:5]} resized={resized[:5]}"
        )
    return manifest["manifest_digest"]


def git_rev(revision: str) -> str:
    result = subprocess.run(
        ["git", "rev-parse", revision], check=True, capture_output=True, text=True
    )
    return result.stdout.strip()


def require_clean_suite(result: dict[str, Any], expected_count: int | None = None) -> None:
    if result.get("exit_code") != 0:
        raise ValidationError(f"完整 clean suite 失败: {result.get('error')}")
    actual_count = result.get("test_count")
    if not isinstance(actual_count, int) or actual_count < 1:
        raise ValidationError("完整 clean suite 未记录有效测试数")
    if expected_count is not None and actual_count != expected_count:
        raise ValidationError(
            f"clean suite 测试数不匹配: actual={actual_count} expected={expected_count}"
        )


def source_path_from_meta(meta_path: Path) -> str:
    relative = str(meta_path.relative_to("mutants"))
    return relative[: -len(".meta")]


def module_from_source(source_path: str) -> str:
    parts = source_path.removeprefix("src/").removesuffix(".py").split("/")
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def function_from_mutant(name: str) -> str:
    function, separator, _ = name.partition("__mutmut_")
    if not separator:
        raise ValidationError(f"mutant 名称缺少 __mutmut_ 后缀: {name}")
    return function


def baseline_digest(baseline: dict[str, Any]) -> str:
    return digest(
        {
            "format_version": baseline["format_version"],
            "head_sha": baseline["head_sha"],
            "tree_sha": baseline["tree_sha"],
            "mutmut_version": baseline["mutmut_version"],
            "clean_test_count": baseline["clean_test_count"],
            "mutants": [(entry["name"], entry["source_path"]) for entry in baseline["entries"]],
        }
    )


def plan_digest(plan: dict[str, Any]) -> str:
    return digest(
        {
            "format_version": plan["format_version"],
            "scope": plan["scope"],
            "baseline_digest": plan["baseline_digest"],
            "shard_count": plan["shard_count"],
            "shards": [(shard["index"], shard["names"]) for shard in plan["shards"]],
        }
    )


def retry_plan_digest(plan: dict[str, Any]) -> str:
    return digest({key: value for key, value in plan.items() if key != "retry_plan_digest"})


def parse_baseline_entries() -> list[dict[str, Any]]:
    stats = read_json(Path("mutants/mutmut-stats.json"))
    tests_by_function = stats["tests_by_mangled_function_name"]
    duration_by_test = stats["duration_by_test"]
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for meta_path in sorted(Path("mutants").rglob("*.meta")):
        meta = read_json(meta_path)
        source_path = source_path_from_meta(meta_path)
        for name in meta["exit_code_by_key"]:
            if name in seen:
                raise ValidationError(f"baseline 含重复 mutant: {name}")
            seen.add(name)
            tests = tests_by_function.get(function_from_mutant(name), [])
            entries.append(
                {
                    "name": name,
                    "source_path": source_path,
                    "estimated_seconds": sum(duration_by_test[test] for test in tests),
                }
            )
    return sorted(entries, key=lambda entry: entry["name"])


def reset_results() -> None:
    for meta_path in sorted(Path("mutants").rglob("*.meta")):
        meta = read_json(meta_path)
        meta["exit_code_by_key"] = dict.fromkeys(meta["exit_code_by_key"])
        meta["durations_by_key"] = {}
        meta["estimated_durations_by_key"] = {}
        meta["type_check_error_by_key"] = {}
        write_json(meta_path, meta)


def prune_caches() -> None:
    cache_dirs = list(Path("mutants").rglob("__pycache__"))
    pytest_cache = Path("mutants/.pytest_cache")
    if pytest_cache.exists():
        cache_dirs.append(pytest_cache)
    for cache_dir in cache_dirs:
        shutil.rmtree(cache_dir)


def sample_entries(entries: list[dict[str, Any]], sample_size: int) -> list[dict[str, Any]]:
    if sample_size == 0:
        return entries
    if sample_size < 1 or sample_size > len(entries):
        raise ValidationError(f"sample_size 必须在 1..{len(entries)} 之间")
    if sample_size == 1:
        return [entries[0]]
    indexes = {
        round(index * (len(entries) - 1) / (sample_size - 1)) for index in range(sample_size)
    }
    if len(indexes) != sample_size:
        raise ValidationError("sample_size 无法生成唯一抽样")
    return [entries[index] for index in sorted(indexes)]


def assign_shards(entries: list[dict[str, Any]], shard_count: int) -> list[ShardAssignment]:
    shards = [ShardAssignment(index=index) for index in range(shard_count)]
    ordered = sorted(entries, key=lambda item: (-item["estimated_seconds"], item["name"]))
    for entry in ordered:
        shard = min(
            shards,
            key=lambda item: (item.estimated_seconds, len(item.names), item.index),
        )
        shard.names.append(entry["name"])
        shard.estimated_seconds += entry["estimated_seconds"]
    for shard in shards:
        shard.names.sort()
    return shards


def split_shard_assignment(
    context: PlanContext, shard_index: int, subshard_count: int
) -> list[ShardAssignment]:
    if not MIN_SUBSHARDS <= subshard_count <= MAX_SUBSHARDS:
        raise ValidationError(
            f"子分片数量必须在 {MIN_SUBSHARDS}..{MAX_SUBSHARDS} 之间: {subshard_count}"
        )
    names = context.assignments[shard_index]
    if len(names) < subshard_count:
        raise ValidationError(
            f"shard {shard_index} 的 mutant 数量 {len(names)} 少于子分片数量 {subshard_count}"
        )
    entries_by_name = {entry["name"]: entry for entry in context.baseline["entries"]}
    return assign_shards([entries_by_name[name] for name in names], subshard_count)


def subshard_result_name(shard_index: int, subshard_index: int) -> str:
    return f"shard-{shard_index:02d}-sub-{subshard_index:02d}.json"


def _validate_plan_metadata(baseline: dict[str, Any], plan: dict[str, Any]) -> None:
    if baseline["format_version"] != FORMAT_VERSION or plan["format_version"] != FORMAT_VERSION:
        raise ValidationError("baseline/plan format_version 不匹配")
    if plan["baseline_digest"] != baseline_digest(baseline):
        raise ValidationError("plan 的 baseline digest 不匹配")
    if plan["plan_digest"] != plan_digest(plan):
        raise ValidationError("plan digest 不匹配")


def _assignments_from_plan(plan: dict[str, Any]) -> dict[int, list[str]]:
    assignments: dict[int, list[str]] = {}
    for expected_index, shard in enumerate(plan["shards"]):
        if shard["index"] != expected_index:
            raise ValidationError(f"shard index 不连续: {shard['index']}")
        if len(shard["names"]) != shard["mutant_count"]:
            raise ValidationError(f"shard {expected_index} 数量不一致")
        assignments[expected_index] = shard["names"]
    if len(assignments) != plan["shard_count"]:
        raise ValidationError("plan shard_count 不一致")
    return assignments


def _validate_scope(
    plan: dict[str, Any], baseline_names: set[str], planned_names: set[str]
) -> None:
    if not planned_names <= baseline_names:
        raise ValidationError("plan 含 baseline 外 mutant")
    if plan["scope"] == "full":
        if planned_names != baseline_names or not plan["coverage_complete"]:
            raise ValidationError("full plan 未覆盖 baseline 全集")
        return
    if plan["scope"] != "smoke":
        raise ValidationError(f"未知 scope: {plan['scope']}")
    if planned_names == baseline_names or plan["coverage_complete"]:
        raise ValidationError("smoke plan 不得声称完整覆盖")


def load_plan(plan_path: Path, baseline_path: Path) -> PlanContext:
    baseline = read_json(baseline_path)
    plan = read_json(plan_path)
    _validate_plan_metadata(baseline, plan)
    assignments = _assignments_from_plan(plan)
    baseline_by_name = {entry["name"]: entry["source_path"] for entry in baseline["entries"]}
    if len(baseline_by_name) != baseline["mutant_count"]:
        raise ValidationError("baseline mutant 数量与命名集合不一致")
    planned = [name for names in assignments.values() for name in names]
    if len(planned) != len(set(planned)):
        raise ValidationError("plan 含重复 mutant")
    _validate_scope(plan, set(baseline_by_name), set(planned))
    manifest = read_json(plan_path.parent.parent / BASELINE_MANIFEST)
    return PlanContext(
        baseline=baseline,
        plan=plan,
        assignments=assignments,
        baseline_by_name=baseline_by_name,
        baseline_manifest_digest=manifest["manifest_digest"],
    )
