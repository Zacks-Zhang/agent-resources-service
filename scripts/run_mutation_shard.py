#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import resource
import shutil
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

PROBE_FORMAT_VERSION = 1
PROBE_HEARTBEAT_SECONDS = 120.0
PROBE_POLL_SECONDS = 5.0
PROBE_NOTICE_TITLE = "mutation-shard-probe"
RUNNER_SCRATCH_PATHS = ("mutation-results/", "mutation-recovery/")


def exclude_runner_scratch_from_git() -> None:
    """把 shard 作业自己的工作树产物登记为本 clone 的本地忽略项。

    mutmut 启动时用 ``git diff --name-only <baseline commit>`` 与
    ``git ls-files --others --exclude-standard`` 收集工作树里的非 .py 文件，
    ``on_dependency_change = "rerun"`` 下任何一项都会强制本作业重新采集全量 stats。
    探针 progress、shard 结果与补跑计划都不是源码，必须在 mutmut 启动前排除，
    否则探针自己写出的 progress 文件就会触发全量重跑。
    """
    exclude = Path(".git/info/exclude")
    if not exclude.parent.is_dir():
        return
    existing = exclude.read_text(encoding="utf-8") if exclude.is_file() else ""
    lines = existing.splitlines()
    missing = [path for path in RUNNER_SCRATCH_PATHS if path not in lines]
    if not missing:
        return
    with exclude.open("a", encoding="utf-8") as handle:
        if existing and not existing.endswith("\n"):
            handle.write("\n")
        handle.write("".join(f"{path}\n" for path in missing))


class TestCounter:
    def __init__(self) -> None:
        self.count = 0

    def pytest_runtest_logstart(self, nodeid: str, location: Any) -> None:
        del nodeid, location
        self.count += 1


def probe_resources() -> dict[str, Any]:
    """采集区分尾部并发资源枯竭与平台事件所需的最小资源快照。"""
    snapshot: dict[str, Any] = {}
    try:
        snapshot["loadavg"] = [round(value, 2) for value in os.getloadavg()]
    except OSError:
        snapshot["loadavg"] = None
    try:
        meminfo: dict[str, list[str]] = {}
        with Path("/proc/meminfo").open(encoding="utf-8") as handle:
            for line in handle:
                key, _, value = line.partition(":")
                meminfo[key] = value.split()
        snapshot["mem_available_kb"] = int(meminfo["MemAvailable"][0])
        snapshot["swap_free_kb"] = int(meminfo["SwapFree"][0])
    except (OSError, KeyError, ValueError, IndexError):
        snapshot["mem_available_kb"] = None
        snapshot["swap_free_kb"] = None
    try:
        snapshot["disk_free_bytes"] = shutil.disk_usage(".").free
    except OSError:
        snapshot["disk_free_bytes"] = None
    try:
        children = resource.getrusage(resource.RUSAGE_CHILDREN)
        snapshot["children_cpu_seconds"] = round(children.ru_utime + children.ru_stime, 3)
        snapshot["children_max_rss_kb"] = children.ru_maxrss
    except (OSError, ValueError):
        snapshot["children_cpu_seconds"] = None
        snapshot["children_max_rss_kb"] = None
    try:
        snapshot["process_count"] = len(os.listdir("/proc"))
    except OSError:
        snapshot["process_count"] = None
    return snapshot


def probe_state(progress: Path, total: int) -> dict[str, Any]:
    """从 append-only 进度文件重建在途 mutant、完成度与静默时长。"""
    submitted = 0
    completed = 0
    in_flight: dict[str, str] = {}
    last_event_at: str | None = None
    for line in progress.read_text(encoding="utf-8").splitlines() if progress.is_file() else []:
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        last_event_at = event.get("ts", last_event_at)
        if event.get("event") == "submitted":
            submitted += 1
            in_flight[event["name"]] = event["ts"]
        elif event.get("event") == "finished":
            completed += 1
            in_flight.pop(event.get("name"), None)
    now = datetime.now(UTC)
    records: list[dict[str, Any]] = []
    for name, started_at in sorted(in_flight.items()):
        try:
            started = datetime.fromisoformat(started_at)
        except ValueError:
            continue
        records.append(
            {
                "name": name,
                "started_at": started_at,
                "elapsed_seconds": round((now - started).total_seconds(), 3),
            }
        )
    silence = 0.0
    if last_event_at is not None:
        try:
            silence = round((now - datetime.fromisoformat(last_event_at)).total_seconds(), 3)
        except ValueError:
            silence = 0.0
    return {
        "total": total,
        "submitted": submitted,
        "completed": completed,
        "in_flight": records,
        "last_event_at": last_event_at,
        "silence_seconds": silence,
    }


def probe_snapshot(
    progress: Path, snapshot: Path, label: str, total: int, reason: str
) -> dict[str, Any]:
    record = {
        "format_version": PROBE_FORMAT_VERSION,
        "label": label,
        "reason": reason,
        "updated_at": datetime.now(UTC).isoformat(),
        **probe_state(progress, total),
        "resources": probe_resources(),
    }
    temporary = snapshot.with_name(f"{snapshot.name}.tmp")
    temporary.write_text(
        json.dumps(record, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary, snapshot)
    return record


def probe_notice(record: dict[str, Any]) -> None:
    message = json.dumps(
        {
            "label": record["label"],
            "completed": record["completed"],
            "total": record["total"],
            "in_flight": [item["name"] for item in record["in_flight"]],
            "silence_seconds": record["silence_seconds"],
            "resources": record["resources"],
            "updated_at": record["updated_at"],
        },
        ensure_ascii=False,
        sort_keys=True,
    )
    escaped = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    # 单次 os.write 保持整行原子，且写 stderr 避免与 clean stage 审计行交错。
    os.write(2, f"::notice title={PROBE_NOTICE_TITLE}::{escaped}\n".encode())


def process_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def probe_heartbeat_loop(label: str, total: int, parent_pid: int) -> None:
    directory = Path("mutation-results/probe")
    progress = directory / f"{label}-progress.jsonl"
    snapshot = directory / f"{label}-snapshot.json"
    ticks = max(1, int(PROBE_HEARTBEAT_SECONDS / PROBE_POLL_SECONDS))
    while True:
        for _ in range(ticks):
            time.sleep(PROBE_POLL_SECONDS)
            if not process_alive(parent_pid):
                return
        try:
            probe_notice(probe_snapshot(progress, snapshot, label, total, "heartbeat"))
        except Exception:
            continue


def spawn_probe_heartbeat(label: str, total: int) -> None:
    """以双 fork 启动独立心跳进程。

    心跳不能是 shard 进程的子进程：mutmut 的 ForkRunner 用 os.wait() 回收任意子进程，
    多余子进程会让它取到未知 pid；shard 进程也必须保持单线程，否则 clean stage 与
    ForkRunner fork 出的子进程会继承被后台线程持有的锁。
    """
    parent_pid = os.getpid()
    pid = os.fork()
    if pid == 0:
        try:
            os.setsid()
            if os.fork() == 0:
                probe_heartbeat_loop(label, total, parent_pid)
        except BaseException:
            pass
        finally:
            os._exit(0)
    os.waitpid(pid, 0)


class ShardProbe:
    """失败分片可观测性探针（主进程单线程）。

    主进程只把逐 mutant 事件追加写入 progress.jsonl；快照与 notice annotation 心跳由
    spawn_probe_heartbeat 启动的独立进程承担。runner 失败时由既有 upload step 上传部分
    证据，runner 被平台杀死时仍可从 check-run annotations 取回最后一次心跳。
    探针只记录，不改变 mutant 覆盖与 verdict 语义。
    """

    def __init__(self, directory: Path, label: str, total: int) -> None:
        self.label = label
        self.total = total
        self._submitted = 0
        self._completed = 0
        directory.mkdir(parents=True, exist_ok=True)
        self._progress = directory / f"{label}-progress.jsonl"
        self._snapshot = directory / f"{label}-snapshot.json"
        self._final = directory / f"{label}-final.json"
        self._progress.write_text("", encoding="utf-8")
        self._append(
            {"event": "start", "ts": datetime.now(UTC).isoformat(), "label": label, "total": total}
        )

    def _append(self, record: dict[str, Any]) -> None:
        with self._progress.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            handle.flush()

    def submitted(self, name: str) -> None:
        self._submitted += 1
        self._append(
            {
                "event": "submitted",
                "ts": datetime.now(UTC).isoformat(),
                "name": name,
                "submitted": self._submitted,
            }
        )

    def finished(self, name: str, exit_code: int, duration: float) -> None:
        self._completed += 1
        self._append(
            {
                "event": "finished",
                "ts": datetime.now(UTC).isoformat(),
                "name": name,
                "exit_code": exit_code,
                "duration_seconds": round(duration, 3),
                "completed": self._completed,
            }
        )

    def close(self) -> None:
        self._append(
            {
                "event": "stop",
                "ts": datetime.now(UTC).isoformat(),
                "submitted": self._submitted,
                "completed": self._completed,
            }
        )
        record = probe_snapshot(self._progress, self._snapshot, self.label, self.total, "closed")
        self._final.write_text(
            json.dumps(record, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        probe_notice(record)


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
    probe: ShardProbe | None = None,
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

    original_submit: Any = ForkRunner.submit
    original_wait_for_result: Any = ForkRunner.wait_for_result

    def probed_submit(self: Any, mutant_name: str, *args: Any, **kwargs: Any) -> Any:
        if probe is not None:
            probe.submitted(mutant_name)
        return original_submit(self, mutant_name, *args, **kwargs)

    def probed_wait_for_result(self: Any, *args: Any, **kwargs: Any) -> Any:
        result = original_wait_for_result(self, *args, **kwargs)
        if probe is not None:
            probe.finished(result.mutant_name, result.exit_code, result.duration)
        return result

    try:
        with (
            patch.object(ForkRunner, "run_clean_tests", verified_clean_stage),
            patch.object(ForkRunner, "submit", probed_submit),
            patch.object(ForkRunner, "wait_for_result", probed_wait_for_result),
        ):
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


def probe_label(args: argparse.Namespace) -> str:
    label = f"shard-{args.shard_index:02d}"
    if args.subshard_index is not None:
        label = f"{label}-sub-{args.subshard_index:02d}"
    if args.round is not None:
        label = f"{label}-r{args.round}"
    return label


def execute_shard(
    context: PlanContext,
    args: argparse.Namespace,
    names: list[str],
    subshard_count: int | None,
    probe: ShardProbe,
) -> tuple[dict[str, Any], BaseException | None]:
    started_at = datetime.now(UTC).isoformat()
    started = time.monotonic()
    clean_suite: dict[str, Any] = {}
    failure = execute_mutants(
        names,
        args.max_children,
        context.baseline["clean_test_count"],
        clean_suite,
        probe,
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
    return result, failure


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
    exclude_runner_scratch_from_git()
    probe = ShardProbe(Path("mutation-results/probe"), probe_label(args), len(names))
    spawn_probe_heartbeat(probe_label(args), len(names))
    try:
        result, failure = execute_shard(context, args, names, subshard_count, probe)
    finally:
        probe.close()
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
