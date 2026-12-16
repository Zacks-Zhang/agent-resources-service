#!/usr/bin/env python3
"""定向 smoke：补跑轮次门禁修复与 verdict 严格性回归。

用例与证据类型（输出中逐例标注，禁止用构造输入冒充真实证据）：

  S1 [真实证据] 上一轮部分重试失败但预算未耗尽 → 仍应进入下一轮。
      用 run 6 的真实 jobs / annotations / job 日志驱动真实 build_retry_plan(round=2)。
  S2 [真实证据] 轮次门禁表达式求值。
      读取仓库真实 workflow 的 if 文本，用 run 6 真实 needs 取值求值。
  S3 [真实证据] merge/verdict 严格性回归。
      用 run 6 真实 plan 与真实 artifact 驱动真实 merge 脚本，必须 fail closed。
  S4 [构造输入] 预算耗尽 → fail closed，且错误带 [budget-exhausted] 前缀。
  S5 [真实证据] 重复失败升级为拆分（仅当被测 collector 实现该规则）+ 覆盖集合精确。
  S6 [构造输入] 上一轮补跑全成功 → 下一轮 collector 空计划成功退出，下游自然跳过。

约束：不依赖网络、不调用 GitHub API、不写仓库任何文件（临时产物只写系统临时目录）。
退出码：0 全部通过；1 存在断言失败；3 无失败但存在 UNCOVERED（证据缺失不得静默通过）。
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

STATUS_PASS = "PASS"
STATUS_FAIL = "FAIL"
STATUS_UNCOVERED = "UNCOVERED"
STATUS_NA = "N/A"
EXIT_OK = 0
EXIT_FAIL = 1
EXIT_UNCOVERED = 3

SCRIPT_NAMES = (
    "collect_mutation_retries.py",
    "mutation_shard_common.py",
    "merge_mutation_results.py",
)
MATRIX_LEG_PATTERN = re.compile(r"^(mutation|mutation_retry_r\d+|mutation_split_r\d+) \(.+\)$")
REAL_KIND = "真实证据"
CONSTRUCTED_KIND = "构造输入"
EXPRESSION_OPEN = "$" + "{{"
EXPRESSION_CLOSE = "}}"

RUN_ID = 49078207305
RUN_ATTEMPT = 1
REPOSITORY = "Zacks-Zhang/agent-resources-service"
LOG_MIN_BYTES = 1024
NEEDS_RESULT_PARTS = 3
NEEDS_OUTPUT_PARTS = 4
COMMIT1_EXPECTED_USED = 14
COMMIT2_EXPECTED_USED = 32
CONSTRUCTED_BUDGET_USED = 97
CONSTRUCTED_JOBS_BEFORE = 94
EMPTY_ROUND_EXPECTED_USED = 8
EXPECTED_PLAN_COUNT = 2
REAL_RETRY_ARTIFACT_COUNT = 2
PENDING_SHARDS = [4, 10, 30, 35, 39, 45]
CANDIDATE_SHARDS = frozenset(PENDING_SHARDS)


class Uncovered(RuntimeError):
    """证据缺失：必须显式报告 UNCOVERED，不得静默通过。"""


class AssertionFailure(RuntimeError):
    pass


@dataclass
class CaseResult:
    name: str
    kind: str
    title: str
    status: str
    details: list[str] = field(default_factory=list)


@dataclass
class Evidence:
    dirs: list[Path]

    def find(self, relative: str) -> Path | None:
        for directory in self.dirs:
            candidate = directory / relative
            if candidate.exists():
                return candidate
        return None

    def require(self, relative: str) -> Path:
        path = self.find(relative)
        if path is None:
            raise Uncovered(f"缺少证据文件: {relative}（已搜索 {self.dirs}）")
        return path

    def jobs(self) -> list[dict[str, Any]]:
        payload = json.loads(self.require("raw/jobs_run6.json").read_text())
        return payload["jobs"]

    def annotations(self, job_id: int) -> list[dict[str, Any]] | None:
        path = self.find(f"raw/annotations-{job_id}.json")
        return json.loads(path.read_text()) if path else None

    def log(self, job_id: int) -> tuple[str, str]:
        """返回 (状态, 内容)。状态为 available / recorded-404 / missing。"""
        for directory in self.dirs:
            logs_dir = directory / "logs"
            if not logs_dir.is_dir():
                continue
            for path in sorted(logs_dir.glob(f"log-{job_id}-*.log")):
                error_path = path.with_suffix(".log.err")
                error_text = error_path.read_text() if error_path.exists() else ""
                if "404" in error_text:
                    return "recorded-404", ""
                if path.stat().st_size > LOG_MIN_BYTES:
                    return "available", path.read_text(errors="replace")
        return "missing", ""

    def plan_files(self) -> tuple[Path, Path, Path]:
        base = self.require("artifacts/mutation-plan-1")
        return (
            base / "mutation-plan/shards.json",
            base / "mutation-plan/baseline.json",
            base / "baseline-files.json",
        )

    def retry_plan_r1(self) -> dict[str, Any]:
        path = self.require("artifacts/mutation-retry-plan-1-r1/mutation-retry-plan-r1.json")
        return json.loads(path.read_text())

    def recovery_artifacts(self) -> dict[str, Path]:
        base = self.require("artifacts")
        found: dict[str, Path] = {}
        for directory in sorted(base.glob("mutation-retry-shard-*-r*")):
            for path in sorted(directory.rglob("shard-*.json")):
                found[path.name] = path
        return found

    def artifact_inventory(self) -> list[str] | None:
        path = self.find("raw/artifacts_run6.json")
        if path is None:
            return None
        payload = json.loads(path.read_text())
        items = payload["artifacts"] if isinstance(payload, dict) else payload
        return sorted(item["name"] for item in items)

    def verdict_artifact_files(self) -> list[str] | None:
        base = self.find("artifacts/mutation-verdict-1")
        if base is None:
            return None
        return sorted(path.name for path in base.rglob("*") if path.is_file())


def materialize_source(repo: Path, ref: str, scratch: Path) -> Path:
    if ref in ("", "worktree"):
        return repo / "scripts"
    target = scratch / f"source-{ref[:12]}"
    target.mkdir(parents=True, exist_ok=True)
    for name in SCRIPT_NAMES:
        result = subprocess.run(
            ["git", "-C", str(repo), "show", f"{ref}:scripts/{name}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise Uncovered(f"无法从 {ref} 读取 scripts/{name}: {result.stderr.strip()}")
        (target / name).write_text(result.stdout)
    return target


def import_collector(source_dir: Path) -> Any:
    script_dir = Path(__file__).resolve().parent
    sys.path[:] = [entry for entry in sys.path if entry and Path(entry).resolve() != script_dir]
    sys.path.insert(0, str(source_dir))
    for name in SCRIPT_NAMES:
        sys.modules.pop(name.removesuffix(".py"), None)
    import collect_mutation_retries  # noqa: PLC0415

    return collect_mutation_retries


def import_merge() -> Any:
    try:
        import merge_mutation_results  # noqa: PLC0415
    except ModuleNotFoundError as error:  # pragma: no cover - 取决于运行环境
        raise Uncovered(f"无法导入 merge_mutation_results（缺少依赖 {error.name}）") from error
    return merge_mutation_results


def build_context(collector: Any, evidence: Evidence, scratch: Path) -> Any:
    shards, baseline, manifest = evidence.plan_files()
    root = scratch / "mutants"
    (root / "mutation-plan").mkdir(parents=True, exist_ok=True)
    shutil.copy2(shards, root / "mutation-plan/shards.json")
    shutil.copy2(baseline, root / "mutation-plan/baseline.json")
    shutil.copy2(manifest, root / "baseline-files.json")
    return collector.load_plan(
        root / "mutation-plan/shards.json", root / "mutation-plan/baseline.json"
    )


def job_log(collector: Any, status: str, text: str) -> Any:
    if status == "available":
        return collector.JobLog(True, 200, text)
    return collector.JobLog(False, 404, "")


def build_evidence_dict(
    collector: Any, jobs: list[dict[str, Any]], evidence: Evidence
) -> tuple[Any, list[str]]:
    logs: dict[int, Any] = {}
    annotations: dict[int, list[dict[str, Any]]] = {}
    gaps: list[str] = []
    for job in jobs:
        if collector.unit_key(job) is None:
            continue
        if job.get("conclusion") not in {"failure", "cancelled"}:
            continue
        job_id = job["id"]
        items = evidence.annotations(job_id)
        if items is None:
            gaps.append(f"job {job_id} ({job['name']}) 缺少 annotations")
        else:
            annotations[job_id] = items
        status, text = evidence.log(job_id)
        if status == "missing":
            gaps.append(f"job {job_id} ({job['name']}) 缺少日志或 404 记录")
        else:
            logs[job_id] = job_log(collector, status, text)
    return collector.FailureEvidence(logs=logs, annotations=annotations), gaps


def latest_attempt_jobs(
    collector: Any, context: Any, jobs: list[dict[str, Any]], round_number: int
) -> list[Any]:
    base, retry, split, _ = collector.index_unit_jobs(jobs, context, round_number)
    units: list[Any] = []
    for index in sorted(base):
        units.extend(collector.latest_attempts(index, base, retry, split, []))
    return units


def evidence_gaps_for_latest(
    collector: Any,
    jobs: list[dict[str, Any]],
    evidence: Evidence,
    context: Any,
    round_number: int,
) -> list[str]:
    gaps: list[str] = []
    for unit in latest_attempt_jobs(collector, context, jobs, round_number):
        job = unit.job
        if job.get("conclusion") not in {"failure", "cancelled"}:
            continue
        job_id = job["id"]
        if evidence.annotations(job_id) is None:
            gaps.append(f"job {job_id} ({job['name']}) 缺少 annotations")
        status, _ = evidence.log(job_id)
        if status == "missing":
            gaps.append(f"job {job_id} ({job['name']}) 缺少日志或 404 记录")
    return gaps


def parse_outputs(path: Path) -> dict[str, str]:
    outputs: dict[str, str] = {}
    for line in path.read_text().splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            outputs[key] = value
    return outputs


def aggregate_result(legs: list[dict[str, Any]]) -> str:
    conclusions = {leg.get("conclusion") for leg in legs}
    if not legs:
        return "skipped"
    if conclusions & {"failure", "cancelled"}:
        return "failure"
    if conclusions == {"success"}:
        return "success"
    if conclusions == {"skipped"}:
        return "skipped"
    return "failure"


def build_needs(
    jobs: list[dict[str, Any]], outputs_by_job: dict[str, dict[str, str]]
) -> dict[str, dict[str, Any]]:
    legs: dict[str, list[dict[str, Any]]] = {}
    for job in jobs:
        name = job.get("name", "")
        match = MATRIX_LEG_PATTERN.fullmatch(name)
        key = match.group(1) if match else name
        legs.setdefault(key, []).append(job)
    return {
        key: {"result": aggregate_result(group), "outputs": outputs_by_job.get(key, {})}
        for key, group in legs.items()
    }


class ExpressionEvaluator:
    """GitHub Actions 表达式子集求值器（== != && || 括号 always() needs 上下文）。"""

    def __init__(self, needs: dict[str, dict[str, Any]]) -> None:
        self.needs = needs

    def evaluate(self, expression: str) -> bool:
        text = expression.strip()
        if text.startswith(EXPRESSION_OPEN) and text.endswith(EXPRESSION_CLOSE):
            text = text[len(EXPRESSION_OPEN) : -len(EXPRESSION_CLOSE)].strip()
        tokens = self._tokenize(text)
        value, position = self._parse_or(tokens, 0)
        if position != len(tokens):
            raise AssertionFailure(f"表达式存在未解析尾部: {tokens[position:]}")
        return self._truthy(value)

    @staticmethod
    def _truthy(value: Any) -> bool:
        if value is None or value is False:
            return False
        if value is True:
            return True
        return bool(value)

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        tokens: list[str] = []
        index = 0
        while index < len(text):
            char = text[index]
            if char.isspace():
                index += 1
            elif text.startswith(("&&", "||", "==", "!="), index):
                tokens.append(text[index : index + 2])
                index += 2
            elif char in "()":
                tokens.append(char)
                index += 1
            elif char == "'":
                end = text.index("'", index + 1)
                tokens.append(text[index : end + 1])
                index = end + 1
            else:
                end = index
                while end < len(text) and (text[end].isalnum() or text[end] in "._"):
                    end += 1
                if end == index:
                    raise AssertionFailure(f"表达式含无法识别的字符: {text[index : index + 10]!r}")
                tokens.append(text[index:end])
                index = end
        return tokens

    def _parse_or(self, tokens: list[str], position: int) -> tuple[Any, int]:
        value, position = self._parse_and(tokens, position)
        while position < len(tokens) and tokens[position] == "||":
            right, position = self._parse_and(tokens, position + 1)
            value = self._truthy(value) or self._truthy(right)
        return value, position

    def _parse_and(self, tokens: list[str], position: int) -> tuple[Any, int]:
        value, position = self._parse_comparison(tokens, position)
        while position < len(tokens) and tokens[position] == "&&":
            right, position = self._parse_comparison(tokens, position + 1)
            value = self._truthy(value) and self._truthy(right)
        return value, position

    def _parse_comparison(self, tokens: list[str], position: int) -> tuple[Any, int]:
        left, position = self._parse_primary(tokens, position)
        if position < len(tokens) and tokens[position] in {"==", "!="}:
            operator = tokens[position]
            right, position = self._parse_primary(tokens, position + 1)
            equal = left == right
            return (equal if operator == "==" else not equal), position
        return left, position

    def _parse_primary(self, tokens: list[str], position: int) -> tuple[Any, int]:
        token = tokens[position]
        if token == "(":
            return self._parse_group(tokens, position)
        if token == "always":
            return self._parse_always(tokens, position)
        if token.startswith("'"):
            return token[1:-1], position + 1
        if token.startswith("needs."):
            return self._parse_needs(token), position + 1
        raise AssertionFailure(f"不支持的表达式记号: {token}")

    def _parse_group(self, tokens: list[str], position: int) -> tuple[Any, int]:
        value, position = self._parse_or(tokens, position + 1)
        if tokens[position] != ")":
            raise AssertionFailure("表达式括号不匹配")
        return value, position + 1

    @staticmethod
    def _parse_always(tokens: list[str], position: int) -> tuple[Any, int]:
        if tokens[position + 1] != "(" or tokens[position + 2] != ")":
            raise AssertionFailure("always() 调用格式无效")
        return True, position + 3

    def _parse_needs(self, token: str) -> Any:
        parts = token.split(".")
        if len(parts) == NEEDS_RESULT_PARTS and parts[2] == "result":
            return self._require_job(parts[1])["result"]
        if len(parts) == NEEDS_OUTPUT_PARTS and parts[2] == "outputs":
            return self._require_job(parts[1])["outputs"].get(parts[3])
        raise AssertionFailure(f"不支持的上下文路径: {token}")

    def _require_job(self, name: str) -> dict[str, Any]:
        job = self.needs.get(name)
        if job is None:
            raise AssertionFailure(f"needs.{name} 未在真实 needs 中出现")
        return job


def workflow_if(workflow_text: str, job: str, step_name: str | None = None) -> str:
    import yaml  # noqa: PLC0415

    document = yaml.safe_load(workflow_text)
    definition = document["jobs"][job]
    if step_name is None:
        return definition["if"]
    for step in definition["steps"]:
        if step.get("name") == step_name:
            return step["if"]
    raise AssertionFailure(f"workflow 中缺少步骤: {job} / {step_name}")


def read_workflow(repo: Path, ref: str) -> str:
    if ref in ("", "worktree"):
        return (repo / ".github/workflows/quality-nightly.yml").read_text()
    result = subprocess.run(
        ["git", "-C", str(repo), "show", f"{ref}:.github/workflows/quality-nightly.yml"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise Uncovered(f"无法从 {ref} 读取 workflow: {result.stderr.strip()}")
    return result.stdout


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionFailure(message)


def clone_job(job: dict[str, Any], name: str, job_id: int) -> dict[str, Any]:
    clone = copy.deepcopy(job)
    clone["name"] = name
    clone["id"] = job_id
    return clone


@dataclass
class Runtime:
    repo: Path
    evidence: Evidence
    source_dir: Path
    source_ref: str
    baseline_ref: str
    semantics: str
    scratch: Path
    collector: Any = None
    context: Any = None
    jobs: list[dict[str, Any]] = field(default_factory=list)
    merge_relaxed: bool = False

    def ensure_loaded(self) -> None:
        if self.collector is None:
            self.collector = import_collector(self.source_dir)
        if self.context is None:
            self.context = build_context(self.collector, self.evidence, self.scratch)
        if not self.jobs:
            self.jobs = self.evidence.jobs()

    def run_identity(self) -> Any:
        return self.collector.RunIdentity(REPOSITORY, RUN_ID, RUN_ATTEMPT)

    def outputs_for(self, plan: dict[str, Any]) -> dict[str, str]:
        path = self.scratch / "github-output.txt"
        if path.exists():
            path.unlink()
        self.collector.write_github_output(str(path), plan)
        return parse_outputs(path)

    def build_plan(self, jobs: list[dict[str, Any]], evidence_dict: Any, round_number: int) -> Any:
        return self.collector.build_retry_plan(
            self.context, jobs, evidence_dict, self.run_identity(), round_number
        )

    def real_evidence(self) -> Any:
        evidence_dict, _ = build_evidence_dict(self.collector, self.jobs, self.evidence)
        return evidence_dict

    def require_latest_evidence(self, round_number: int) -> None:
        gaps = evidence_gaps_for_latest(
            self.collector, self.jobs, self.evidence, self.context, round_number
        )
        if gaps:
            raise Uncovered("最新一次尝试的失败 job 证据不完整: " + "; ".join(gaps))


def case_s1(runtime: Runtime) -> list[str]:
    runtime.ensure_loaded()
    collector = runtime.collector
    runtime.require_latest_evidence(2)
    plan = runtime.build_plan(runtime.jobs, runtime.real_evidence(), 2)
    _, retry, split, _ = collector.index_unit_jobs(runtime.jobs, runtime.context, 2)
    jobs_before = len(retry) + len(split)
    details = [
        f"valid={plan['valid']} errors={plan['errors']} rejected={plan['rejected_jobs']}",
        f"candidate_retry_shards={plan['candidate_retry_shards']}",
        f"candidate_split_shards={plan['candidate_split_shards']}",
        f"recovery_jobs_used={plan['recovery_jobs_used']} jobs_before={jobs_before}",
    ]
    check(plan["valid"] is True, "round 2 计划必须有效（真实证据）")
    check(not plan["errors"] and not plan["rejected_jobs"], "round 2 计划不得含错误或拒绝项")
    pending = sorted(set(plan["candidate_retry_shards"]) | set(plan["candidate_split_shards"]))
    check(pending == PENDING_SHARDS, f"待补跑单元必须为 6 个失败 shard: {pending}")
    expected_used = (
        jobs_before
        + len(plan["candidate_retry_shards"])
        + len(plan["candidate_split_shards"]) * collector.MAX_SUBSHARDS
    )
    check(
        plan["recovery_jobs_used"] == expected_used,
        f"预算记账不一致: {plan['recovery_jobs_used']} != {expected_used}",
    )
    for record in plan["jobs"] + plan["split_jobs"]:
        check(record["retryable"] or record["splittable"], f"unit {record['unit']} 必须可重试")
    details.extend(_assert_commit1_scheduling(runtime, plan))
    outputs = runtime.outputs_for(plan)
    check(
        outputs.get("has_retries") == "true" or outputs.get("has_splits") == "true",
        "collector 必须输出补跑矩阵",
    )
    details.append(
        "collector outputs: "
        f"has_retries={outputs.get('has_retries')} has_splits={outputs.get('has_splits')}"
    )
    return details


def _assert_commit1_scheduling(runtime: Runtime, plan: dict[str, Any]) -> list[str]:
    if runtime.semantics != "commit1":
        return []
    check(
        plan["candidate_retry_shards"] == PENDING_SHARDS,
        "commit 1 语义下 6 个 shard 必须整 shard 重试",
    )
    check(plan["candidate_split_shards"] == [], "commit 1 语义下不得拆分")
    check(
        plan["recovery_jobs_used"] == COMMIT1_EXPECTED_USED,
        f"预算必须为 {COMMIT1_EXPECTED_USED}: {plan['recovery_jobs_used']}",
    )
    return [f"commit 1 语义断言通过：整 shard 重试，预算 {COMMIT1_EXPECTED_USED}"]


def case_s2(runtime: Runtime) -> list[str]:
    runtime.ensure_loaded()
    outputs = runtime.outputs_for(runtime.evidence.retry_plan_r1())
    needs = build_needs(runtime.jobs, {"collect_round_1": outputs})
    details = [
        "真实 needs: "
        + json.dumps(
            {
                key: {"result": value["result"], "outputs": value["outputs"]}
                for key, value in sorted(needs.items())
            },
            ensure_ascii=False,
            sort_keys=True,
        )
    ]
    evaluator = ExpressionEvaluator(needs)
    new_workflow = read_workflow(runtime.repo, runtime.source_ref)
    old_workflow = read_workflow(runtime.repo, runtime.baseline_ref)
    for job in ("collect_round_2", "collect_round_3"):
        old_value = evaluator.evaluate(workflow_if(old_workflow, job))
        new_text = workflow_if(new_workflow, job)
        new_value = evaluator.evaluate(new_text)
        details.append(f"{job}: 旧表达式={old_value} 新表达式={new_value}")
        check(
            "mutation_retry_r" not in new_text and "mutation_split_r" not in new_text,
            f"{job} 的新门禁不得再依赖上一轮补跑 job 的 result",
        )
        if job == "collect_round_2":
            check(old_value is False, "run 6 真实 needs 下旧 collect_round_2 门禁必须为 false")
            check(new_value is True, "run 6 真实 needs 下新 collect_round_2 门禁必须为 true")
        else:
            check(
                old_value is False and new_value is False,
                "run 6 真实 needs 下 round 3 门禁保持 false（round 2 未运行）",
            )
    details.append(_assert_verdict_guard(runtime, evaluator, new_workflow, old_workflow))
    details.append(_assert_constructed_round3(needs, old_workflow, new_workflow))
    return details


def _assert_verdict_guard(
    runtime: Runtime,
    evaluator: ExpressionEvaluator,
    new_workflow: str,
    old_workflow: str,
) -> str:
    guard_name = "Fail when a required recovery round did not produce a valid plan"
    guard_value = evaluator.evaluate(workflow_if(new_workflow, "verdict", guard_name))
    check(guard_value is True, "run 6 真实 needs 下新 verdict 守卫必须 fail closed")
    check(guard_name not in old_workflow, "基线 workflow 不应含新守卫")
    return f"verdict 新守卫（必需轮次未成功）在 run 6 真实 needs 下={guard_value}"


def _assert_constructed_round3(
    needs: dict[str, dict[str, Any]], old_workflow: str, new_workflow: str
) -> str:
    constructed = copy.deepcopy(needs)
    constructed["collect_round_2"] = {
        "result": "success",
        "outputs": {"has_retries": "true", "has_splits": "false"},
    }
    constructed["mutation_retry_r2"] = {"result": "failure", "outputs": {}}
    constructed["mutation_split_r2"] = {"result": "skipped", "outputs": {}}
    evaluator = ExpressionEvaluator(constructed)
    old_value = evaluator.evaluate(workflow_if(old_workflow, "collect_round_3"))
    new_value = evaluator.evaluate(workflow_if(new_workflow, "collect_round_3"))
    check(
        old_value is False and new_value is True,
        "构造输入下 round 3 门禁必须由 false 变为 true",
    )
    return f"[构造输入] round 2 部分失败时 collect_round_3: 旧={old_value} 新={new_value}"


def case_s3(runtime: Runtime) -> list[str]:
    runtime.ensure_loaded()
    work = _prepare_merge_workdir(runtime, "merge")
    artifacts = runtime.evidence.recovery_artifacts()
    for name, path in artifacts.items():
        shutil.copy2(path, work / "mutation-results/recovery/round-1" / name)
    (work / "mutation-results/original").mkdir(parents=True, exist_ok=True)
    result = _run_merge(work, runtime.source_dir)
    details = [f"merge 退出码={result.returncode}", f"stderr={result.stderr.strip()[:400]}"]
    if "ModuleNotFoundError" in result.stderr:
        raise Uncovered(f"merge 子进程缺少依赖: {result.stderr.strip()[:200]}")
    check(
        result.returncode == 1,
        f"真实证据下 merge 必须 fail closed（退出码 1），实际 {result.returncode}",
    )
    verdict_dir = work / "mutation-verdict"
    produced = sorted(path.name for path in verdict_dir.glob("*")) if verdict_dir.is_dir() else []
    details.append(f"verdict 目录产物={produced}")
    check("validation-error.json" in produced, "必须写出 validation-error.json")
    for forbidden in ("verdict.json", "coverage.json", "shards.json", "all-results.jsonl"):
        check(forbidden not in produced, f"禁止产出 {forbidden}")
    details.append(_assert_retry_artifact_gap(runtime, artifacts))
    details.append(_assert_round_artifact_rule(runtime, artifacts))
    details.append(_assert_real_verdict_artifact(runtime))
    return details


def _prepare_merge_workdir(runtime: Runtime, name: str) -> Path:
    work = runtime.scratch / name
    (work / "mutants/mutation-plan").mkdir(parents=True, exist_ok=True)
    shards, baseline, manifest = runtime.evidence.plan_files()
    shutil.copy2(shards, work / "mutants/mutation-plan/shards.json")
    shutil.copy2(baseline, work / "mutants/mutation-plan/baseline.json")
    shutil.copy2(manifest, work / "mutants/baseline-files.json")
    plans_dir = work / "mutation-recovery/plans"
    plans_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(
        runtime.evidence.require("artifacts/mutation-retry-plan-1-r1/mutation-retry-plan-r1.json"),
        plans_dir / "mutation-retry-plan-r1.json",
    )
    (work / "mutation-results/recovery/round-1").mkdir(parents=True, exist_ok=True)
    return work


def _run_merge(work: Path, source_dir: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            str(source_dir / "merge_mutation_results.py"),
            "--original-results-dir",
            "mutation-results/original",
            "--recovery-results-dir",
            "mutation-results/recovery",
            "--plans-dir",
            "mutation-recovery/plans",
            "--run-id",
            str(RUN_ID),
            "--run-attempt",
            str(RUN_ATTEMPT),
            "--output-dir",
            "mutation-verdict",
        ],
        cwd=work,
        capture_output=True,
        text=True,
        check=False,
    )


def _assert_round_artifact_rule(runtime: Runtime, artifacts: dict[str, Path]) -> str:
    """[构造输入] 占位原始 artifact，用于验证失败 job 缺 artifact 时 merge 仍 fail closed。"""
    work = _prepare_merge_workdir(runtime, "merge-round-rule")
    original_dir = work / "mutation-results/original"
    original_dir.mkdir(parents=True, exist_ok=True)
    retry_shards = set(runtime.evidence.retry_plan_r1()["retry_shards"])
    for index in runtime.context.assignments:
        if index in retry_shards:
            continue
        (original_dir / f"shard-{index:02d}.json").write_text("{}")
    for name, path in artifacts.items():
        shutil.copy2(path, work / "mutation-results/recovery/round-1" / name)
    result = _run_merge(work, runtime.source_dir)
    check(result.returncode == 1, "占位原始 artifact 下 merge 仍必须 fail closed")
    check(
        f"shard-{PENDING_SHARDS[0]:02d}.json" in result.stderr,
        f"错误必须点名缺失单元: {result.stderr.strip()[:200]}",
    )
    return (
        "[构造输入] 原始 artifact 用占位文件补齐后，"
        "merge 仍因 6 个失败 job 无 artifact 而 fail closed: "
        f"{result.stderr.strip()[:160]}"
    )


def _assert_retry_artifact_gap(runtime: Runtime, artifacts: dict[str, Path]) -> str:
    r1_plan = runtime.evidence.retry_plan_r1()
    expected_retry = {f"shard-{index:02d}.json" for index in r1_plan["retry_shards"]}
    missing = sorted(expected_retry - set(artifacts))
    check(
        missing == [f"shard-{index:02d}.json" for index in PENDING_SHARDS],
        f"真实 artifact 缺失集合必须为 6 个失败 shard: {missing}",
    )
    inventory = runtime.evidence.artifact_inventory()
    if inventory is not None:
        retry_artifacts = [name for name in inventory if name.startswith("mutation-retry-shard-")]
        check(
            len(retry_artifacts) == REAL_RETRY_ARTIFACT_COUNT,
            f"run 6 真实 artifact 清单只应含 {REAL_RETRY_ARTIFACT_COUNT} 个 retry artifact",
        )
    return (
        f"第 1 轮 retry artifact 缺失={missing}"
        "（真实 artifact 事实：6 个失败 job 未上传任何 artifact）"
    )


def _assert_real_verdict_artifact(runtime: Runtime) -> str:
    verdict_files = runtime.evidence.verdict_artifact_files()
    if verdict_files is None:
        return "run 6 真实 verdict artifact 不可得（跳过）"
    check("validation-error.json" in verdict_files, "run 6 真实 verdict artifact 必须含错误文件")
    check("verdict.json" not in verdict_files, "run 6 真实 verdict artifact 不得含 verdict.json")
    return f"run 6 真实 verdict artifact={verdict_files}"


def case_s4(runtime: Runtime) -> list[str]:
    runtime.ensure_loaded()
    collector = runtime.collector
    errors, used = collector.cap_errors([1, 2, 3], [], CONSTRUCTED_JOBS_BEFORE)
    details = [f"cap_errors 构造输入: errors={errors} used={used}"]
    check(used == CONSTRUCTED_BUDGET_USED, f"构造预算必须为 {CONSTRUCTED_BUDGET_USED}: {used}")
    check(
        bool(errors) and errors[0].startswith("[budget-exhausted]"),
        f"预算耗尽错误必须带前缀: {errors}",
    )
    jobs, evidence_dict = _constructed_budget_inputs(runtime)
    plan = runtime.build_plan(jobs, evidence_dict, 3)
    details.append(
        f"构造超预算计划: valid={plan['valid']} used={plan['recovery_jobs_used']} "
        f"errors={plan['errors']} rejected={len(plan['rejected_jobs'])}"
    )
    _assert_budget_plan(plan, collector)
    details.append(_assert_merge_rejects_budget_plan(runtime, plan))
    return details


def _constructed_budget_inputs(runtime: Runtime) -> tuple[list[dict[str, Any]], Any]:
    collector = runtime.collector
    template_success = next(
        job for job in runtime.jobs if job.get("name") == "mutation_retry_r1 (44)"
    )
    template_failure = next(
        job for job in runtime.jobs if job.get("name") == "mutation_retry_r1 (4)"
    )
    failure_annotations = runtime.evidence.annotations(template_failure["id"])
    failure_status, failure_text = runtime.evidence.log(template_failure["id"])
    if failure_annotations is None or failure_status == "missing":
        raise Uncovered("构造输入所需的真实失败样本证据缺失")
    jobs = list(runtime.jobs)
    logs: dict[int, Any] = {}
    annotations: dict[int, list[dict[str, Any]]] = {}
    real_evidence, _ = build_evidence_dict(collector, runtime.jobs, runtime.evidence)
    logs.update(real_evidence.logs)
    annotations.update(real_evidence.annotations)
    next_id = 900_000_000
    escalated = clone_job(template_failure, "mutation_retry_r2 (0)", next_id)
    jobs.append(clone_job(template_success, "mutation_retry_r1 (0)", next_id + 1))
    jobs.append(escalated)
    annotations[next_id] = failure_annotations
    logs[next_id] = job_log(collector, failure_status, failure_text)
    next_id += 2
    for index in range(runtime.context.plan["shard_count"]):
        if index in CANDIDATE_SHARDS or index == 0:
            continue
        for round_number in (1, 2):
            if index in {5, 44} and round_number == 1:
                continue
            jobs.append(
                clone_job(template_success, f"mutation_retry_r{round_number} ({index})", next_id)
            )
            next_id += 1
    return jobs, collector.FailureEvidence(logs=logs, annotations=annotations)


def _assert_budget_plan(plan: dict[str, Any], collector: Any) -> None:
    check(plan["valid"] is False, "超预算计划必须无效")
    check(
        any(message.startswith("[budget-exhausted]") for message in plan["errors"]),
        f"计划错误必须含预算耗尽前缀: {plan['errors']}",
    )
    check(not plan["rejected_jobs"], f"构造用例不应含拒绝项: {plan['rejected_jobs']}")
    check(
        plan["recovery_jobs_used"] > collector.MAX_RECOVERY_JOBS,
        f"构造预算必须超过 {collector.MAX_RECOVERY_JOBS}: {plan['recovery_jobs_used']}",
    )


def _assert_merge_rejects_budget_plan(runtime: Runtime, plan: dict[str, Any]) -> str:
    merge = import_merge()
    plans_dir = runtime.scratch / "budget-plans"
    plans_dir.mkdir(parents=True, exist_ok=True)
    (plans_dir / "mutation-retry-plan-r1.json").write_text(
        json.dumps(plan, ensure_ascii=False, sort_keys=True)
    )
    try:
        merge.load_round_plans(plans_dir, runtime.context, RUN_ID, RUN_ATTEMPT)
    except merge.ValidationError as error:
        return f"load_round_plans 拒绝超预算计划: {error}"
    raise AssertionFailure("load_round_plans 必须拒绝无效（超预算）计划")


def case_s5(runtime: Runtime) -> list[str]:
    if runtime.semantics != "commit2":
        return ["被测 collector 未启用重复失败升级规则，本用例不适用"]
    runtime.ensure_loaded()
    runtime.require_latest_evidence(2)
    plan = runtime.build_plan(runtime.jobs, runtime.real_evidence(), 2)
    details = [
        f"valid={plan['valid']} candidate_retry_shards={plan['candidate_retry_shards']}",
        f"candidate_split_shards={plan['candidate_split_shards']} "
        f"recovery_jobs_used={plan['recovery_jobs_used']}",
    ]
    check(plan["valid"] is True, "重复失败升级计划必须有效")
    check(
        plan["candidate_retry_shards"] == [],
        f"重复失败 shard 不得再整 shard 重试: {plan['candidate_retry_shards']}",
    )
    check(
        plan["candidate_split_shards"] == PENDING_SHARDS,
        f"重复失败 shard 必须进入拆分: {plan['candidate_split_shards']}",
    )
    check(
        plan["recovery_jobs_used"] == COMMIT2_EXPECTED_USED,
        f"预算必须为 8+6x4={COMMIT2_EXPECTED_USED}: {plan['recovery_jobs_used']}",
    )
    details.append(_assert_split_coverage(runtime, plan))
    return details


def _assert_split_coverage(runtime: Runtime, plan: dict[str, Any]) -> str:
    subshard_count = runtime.collector.MAX_SUBSHARDS
    planned_total = 0
    for index in plan["candidate_split_shards"]:
        entries = [entry for entry in plan["splits"] if entry["shard_index"] == index]
        check(len(entries) == subshard_count, f"shard {index} 必须拆为 {subshard_count} 个子分片")
        names = [name for entry in entries for name in entry["names"]]
        assigned = runtime.context.assignments[index]
        check(len(names) == len(set(names)), f"shard {index} 子分片命名重复")
        check(set(names) == set(assigned), f"shard {index} 子分片命名并集必须等于 base 计划")
        planned_total += len(names)
    total_assigned = sum(
        len(runtime.context.assignments[index]) for index in plan["candidate_split_shards"]
    )
    check(planned_total == total_assigned, "拆分不得减少或增加 mutant")
    return f"拆分覆盖 mutant 数={planned_total}（与 base 计划一致）"


def case_s6(runtime: Runtime) -> list[str]:
    runtime.ensure_loaded()
    jobs = _all_retries_succeeded_jobs(runtime)
    plan = runtime.build_plan(jobs, runtime.real_evidence(), 2)
    details = [
        f"[构造输入] 上一轮补跑全成功 → round 2: valid={plan['valid']} "
        f"retry={plan['candidate_retry_shards']} split={plan['candidate_split_shards']} "
        f"used={plan['recovery_jobs_used']}"
    ]
    check(plan["valid"] is True, "空轮计划必须有效并成功退出")
    check(
        plan["candidate_retry_shards"] == [] and plan["candidate_split_shards"] == [],
        "空轮不得调度任何补跑",
    )
    check(
        plan["recovery_jobs_used"] == EMPTY_ROUND_EXPECTED_USED,
        f"空轮预算必须等于已用 job 数: {plan['recovery_jobs_used']}",
    )
    outputs = runtime.outputs_for(plan)
    check(
        outputs.get("has_retries") == "false" and outputs.get("has_splits") == "false",
        f"空轮输出必须全为 false: {outputs}",
    )
    details.extend(_assert_empty_round_gates(runtime, jobs, outputs))
    details.append(_assert_empty_round_plans(runtime, plan))
    return details


def _all_retries_succeeded_jobs(runtime: Runtime) -> list[dict[str, Any]]:
    template_success = next(
        job for job in runtime.jobs if job.get("name") == "mutation_retry_r1 (44)"
    )
    jobs: list[dict[str, Any]] = []
    next_id = 910_000_000
    for job in runtime.jobs:
        name = job.get("name", "")
        if name.startswith("mutation_retry_r1 (") and job.get("conclusion") != "success":
            next_id += 1
            jobs.append(clone_job(template_success, name, next_id))
            continue
        jobs.append(job)
    return jobs


def _assert_empty_round_gates(
    runtime: Runtime, jobs: list[dict[str, Any]], outputs: dict[str, str]
) -> list[str]:
    needs = build_needs(
        jobs,
        {
            "collect_round_1": runtime.outputs_for(runtime.evidence.retry_plan_r1()),
            "collect_round_2": outputs,
        },
    )
    needs["collect_round_2"]["result"] = "success"
    evaluator = ExpressionEvaluator(needs)
    workflow = read_workflow(runtime.repo, runtime.source_ref)
    details: list[str] = []
    for job in ("mutation_retry_r2", "mutation_split_r2", "collect_round_3"):
        value = evaluator.evaluate(workflow_if(workflow, job))
        details.append(f"{job} 门禁={value}（空轮必须跳过，避免空 matrix）")
        check(value is False, f"{job} 在空轮后必须跳过")
    return details


def _assert_empty_round_plans(runtime: Runtime, plan: dict[str, Any]) -> str:
    merge = import_merge()
    plans_dir = runtime.scratch / "empty-round-plans"
    plans_dir.mkdir(parents=True, exist_ok=True)
    (plans_dir / "mutation-retry-plan-r1.json").write_text(
        json.dumps(runtime.evidence.retry_plan_r1(), ensure_ascii=False, sort_keys=True)
    )
    (plans_dir / "mutation-retry-plan-r2.json").write_text(
        json.dumps(plan, ensure_ascii=False, sort_keys=True)
    )
    plans = merge.load_round_plans(plans_dir, runtime.context, RUN_ID, RUN_ATTEMPT)
    check(len(plans) == EXPECTED_PLAN_COUNT, f"空轮 plan 必须被 merge 接受: {len(plans)}")
    return "load_round_plans 接受 [r1, 空 r2]（轮次连续且累计计数连续）"


VARIANT_ACCEPT = "accept"
VARIANT_MISSING = "missing"
VARIANT_EVIDENCE = "evidence"
CONSTRUCTED_TIMESTAMP_START = "2026-12-13T00:00:00+00:00"
CONSTRUCTED_TIMESTAMP_END = "2026-12-13T00:01:00+00:00"


def case_s7(runtime: Runtime) -> list[str]:
    import_merge()
    if not runtime.merge_relaxed:
        return ["被测 merge 未实现已验证平台失败放行，本用例不适用"]
    runtime.ensure_loaded()
    work = _prepare_merge_workdir(runtime, "merge-s7")
    for name, path in runtime.evidence.recovery_artifacts().items():
        shutil.copy2(path, work / "mutation-results/recovery/round-1" / name)
    (work / "mutation-results/original").mkdir(parents=True, exist_ok=True)
    result = _run_merge(work, runtime.source_dir)
    details = [f"merge 退出码={result.returncode}", f"stderr={result.stderr.strip()[:400]}"]
    check(result.returncode == 1, "run 6 真实证据下 merge 必须 fail closed")
    check("被采用单元缺少结果 artifact" in result.stderr, "错误必须指明被采用单元的覆盖缺口")
    check("recovery artifact 集合不完整" not in result.stderr, "错误不得被每轮集合校验掩盖")
    for index in PENDING_SHARDS:
        check(
            f"shard-{index:02d}.json" in result.stderr,
            f"错误必须点名缺失的被采用单元 shard-{index:02d}.json",
        )
    details.append(_assert_no_verdict(work))
    return details


def _assert_no_verdict(work: Path) -> str:
    verdict_dir = work / "mutation-verdict"
    produced = sorted(path.name for path in verdict_dir.glob("*")) if verdict_dir.is_dir() else []
    check("validation-error.json" in produced, "必须写出 validation-error.json")
    for forbidden in ("verdict.json", "coverage.json", "shards.json", "all-results.jsonl"):
        check(forbidden not in produced, f"禁止产出 {forbidden}")
    return f"verdict 目录产物={produced}"


def case_s8(runtime: Runtime) -> list[str]:
    import_merge()
    if not runtime.merge_relaxed:
        return ["被测 merge 未实现已验证平台失败放行，本用例不适用"]
    runtime.ensure_loaded()
    plan2 = runtime.build_plan(runtime.jobs, runtime.real_evidence(), 2)
    check(plan2["valid"] is True, "真实证据构建的 round 2 计划必须有效")
    details = [f"round 2 计划: retry={plan2['retry_shards']} split={plan2['split_shards']}"]
    details.append(_assert_recursion_accepted(runtime, plan2))
    details.append(_assert_missing_adopted_rejected(runtime, plan2))
    details.append(_assert_unverified_evidence_rejected(runtime, plan2))
    return details


def _assert_recursion_accepted(runtime: Runtime, plan2: dict[str, Any]) -> str:
    result = _run_constructed_recursion(runtime, plan2, "merge-s8-accept", VARIANT_ACCEPT)
    check(
        result.returncode == 0,
        f"递归补跑补齐后 merge 必须接受: {result.stderr.strip()[:300]}",
    )
    verdict = runtime.scratch / "merge-s8-accept/mutation-verdict/verdict.json"
    check(verdict.is_file(), "接受时必须产出 verdict.json")
    return f"(a) 接受场景 merge 退出码={result.returncode}，已产出 verdict.json"


def _assert_missing_adopted_rejected(runtime: Runtime, plan2: dict[str, Any]) -> str:
    result = _run_constructed_recursion(runtime, plan2, "merge-s8-missing", VARIANT_MISSING)
    check(result.returncode == 1, "删除被采用单元 artifact 后必须显式失败")
    check(
        "被采用单元缺少结果 artifact" in result.stderr,
        f"必须报覆盖缺口: {result.stderr.strip()[:200]}",
    )
    return f"(b) 删除被采用单元 artifact 后 merge 退出码={result.returncode}（缺片显式失败）"


def _assert_unverified_evidence_rejected(runtime: Runtime, plan2: dict[str, Any]) -> str:
    result = _run_constructed_recursion(runtime, plan2, "merge-s8-evidence", VARIANT_EVIDENCE)
    check(result.returncode == 1, "失败证据不成立时不得放行")
    check(
        "clean stage" in result.stderr,
        f"必须命中失败证据校验: {result.stderr.strip()[:200]}",
    )
    return f"(c) 失败证据不成立时 merge 退出码={result.returncode}（不得因缺失而放行）"


def _run_constructed_recursion(
    runtime: Runtime, plan2: dict[str, Any], name: str, variant: str
) -> subprocess.CompletedProcess[str]:
    merge = import_merge()
    work = _prepare_merge_workdir(runtime, name)
    plan_to_write = copy.deepcopy(plan2)
    if variant == VARIANT_EVIDENCE:
        _tamper_failure_record(runtime, plan_to_write)
    (work / "mutation-recovery/plans/mutation-retry-plan-r2.json").write_text(
        json.dumps(plan_to_write, ensure_ascii=False, sort_keys=True)
    )
    _write_constructed_original(runtime, merge, work)
    for artifact_name, path in runtime.evidence.recovery_artifacts().items():
        shutil.copy2(path, work / "mutation-results/recovery/round-1" / artifact_name)
    round_dir = work / "mutation-results/recovery/round-2"
    round_dir.mkdir(parents=True, exist_ok=True)
    _write_constructed_round(runtime, merge, plan_to_write, round_dir)
    if variant == VARIANT_MISSING:
        sorted(round_dir.iterdir())[0].unlink()
    return _run_merge(work, runtime.source_dir)


def _tamper_failure_record(runtime: Runtime, plan: dict[str, Any]) -> None:
    """[构造输入] 破坏失败证据并重算 plan digest，使 merge 走到证据校验而不是 digest 校验。"""
    for record in plan["jobs"] + plan["split_jobs"]:
        if record.get("reason") == "platform_shutdown":
            record["clean_audit"] = None
            plan["retry_plan_digest"] = runtime.collector.retry_plan_digest(plan)
            return
    raise AssertionFailure("构造输入缺少可篡改的 platform_shutdown 记录")


def _write_constructed_original(runtime: Runtime, merge: Any, work: Path) -> None:
    original_dir = work / "mutation-results/original"
    original_dir.mkdir(parents=True, exist_ok=True)
    retry_shards = set(runtime.evidence.retry_plan_r1()["retry_shards"])
    for index, names in runtime.context.assignments.items():
        if index in retry_shards:
            continue
        result = _constructed_result(runtime, merge, index, names)
        (original_dir / f"shard-{index:02d}.json").write_text(
            json.dumps(result, ensure_ascii=False, sort_keys=True)
        )


def _write_constructed_round(
    runtime: Runtime, merge: Any, plan: dict[str, Any], round_dir: Path
) -> None:
    for index in plan["retry_shards"]:
        result = _constructed_result(runtime, merge, index, runtime.context.assignments[index])
        (round_dir / f"shard-{index:02d}.json").write_text(
            json.dumps(result, ensure_ascii=False, sort_keys=True)
        )
    for entry in plan["splits"]:
        result = _constructed_result(runtime, merge, entry["shard_index"], entry["names"], entry)
        name = merge.subshard_result_name(entry["shard_index"], entry["subshard_index"])
        (round_dir / name).write_text(json.dumps(result, ensure_ascii=False, sort_keys=True))


def _constructed_result(
    runtime: Runtime,
    merge: Any,
    index: int,
    names: list[str],
    split_entry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """[构造输入] 生成满足 merge 全部结果校验的完整 shard/sub-shard 结果。"""
    context = runtime.context
    plan = context.plan
    baseline = context.baseline
    exit_code = _constructed_exit_code(merge)
    status = merge.status_by_exit_code[exit_code]
    results = [
        {
            "name": name,
            "source_path": context.baseline_by_name[name],
            "exit_code": exit_code,
            "status": status,
            "duration_seconds": 1.0,
            "type_check_error": None,
        }
        for name in names
    ]
    return {
        "format_version": merge.FORMAT_VERSION,
        "scope": plan["scope"],
        "shard_index": index,
        "shard_count": plan["shard_count"],
        "subshard_index": split_entry["subshard_index"] if split_entry else None,
        "subshard_count": split_entry["subshard_count"] if split_entry else None,
        "head_sha": baseline["head_sha"],
        "tree_sha": baseline["tree_sha"],
        "baseline_digest": plan["baseline_digest"],
        "plan_digest": plan["plan_digest"],
        "baseline_file_manifest_digest": context.baseline_manifest_digest,
        "started_at": CONSTRUCTED_TIMESTAMP_START,
        "finished_at": CONSTRUCTED_TIMESTAMP_END,
        "duration_seconds": 60.0,
        "clean_test_baseline_count": baseline["clean_test_count"],
        "clean_test_actual_count": baseline["clean_test_count"],
        "clean_test_started_at": CONSTRUCTED_TIMESTAMP_START,
        "clean_test_finished_at": CONSTRUCTED_TIMESTAMP_END,
        "clean_test_duration_seconds": 30.0,
        "clean_test_count_matches": True,
        "clean_stage_patch_hit": True,
        "clean_stage_patched_method": "ForkRunner.run_clean_tests",
        "mutmut_clean_noop_allowed": True,
        "expected_mutant_count": len(names),
        "executed_mutant_count": len(names),
        "extra_names": [],
        "complete": True,
        "results": results,
    }


def _constructed_exit_code(merge: Any) -> int:
    codes = sorted(code for code in merge.status_by_exit_code if isinstance(code, int))
    for code in codes:
        if merge.status_by_exit_code[code] not in merge.INCOMPLETE_STATUSES:
            return code
    raise AssertionFailure("找不到可用于构造结果的 exit_code")


CASES: dict[str, tuple[str, str, Callable[[Runtime], list[str]]]] = {
    "S1": (REAL_KIND, "上一轮部分重试失败但预算未耗尽 → 仍应进入下一轮", case_s1),
    "S2": (REAL_KIND, "轮次门禁表达式求值（新旧对比）", case_s2),
    "S3": (REAL_KIND, "merge/verdict 严格性回归（必须 fail closed）", case_s3),
    "S4": (CONSTRUCTED_KIND, "预算耗尽 → fail closed 且带可区分前缀", case_s4),
    "S5": (REAL_KIND, "重复失败升级为拆分 + 覆盖集合精确", case_s5),
    "S6": (CONSTRUCTED_KIND, "上一轮补跑全成功 → 空轮成功退出且下游跳过", case_s6),
    "S7": (REAL_KIND, "run 6 真实证据下 merge 仍 fail closed 且错误指明覆盖缺口", case_s7),
    "S8": (CONSTRUCTED_KIND, "递归补跑补齐后 merge 接受；缺片与证据不成立仍拒绝", case_s8),
}

NOT_APPLICABLE: dict[str, Callable[[Runtime], bool]] = {
    "S5": lambda runtime: runtime.semantics != "commit2",
    "S7": lambda runtime: not runtime.merge_relaxed,
    "S8": lambda runtime: not runtime.merge_relaxed,
}


def detect_semantics(runtime: Runtime) -> str:
    import inspect  # noqa: PLC0415

    runtime.ensure_loaded()
    parameters = inspect.signature(runtime.collector.schedule_shard).parameters
    return "commit2" if "failed_attempts" in parameters else "commit1"


def detect_merge_relaxation() -> bool:
    try:
        merge = import_merge()
    except Uncovered:
        return False
    return hasattr(merge, "verified_failed_result_names")


def _report(results: list[CaseResult]) -> int:
    print("\n=== 汇总 ===")
    for result in results:
        print(f"{result.name} [{result.kind}] {result.status}: {result.title}")
    if any(result.status == STATUS_FAIL for result in results):
        return EXIT_FAIL
    if any(result.status == STATUS_UNCOVERED for result in results):
        return EXIT_UNCOVERED
    return EXIT_OK


def _run_case(runtime: Runtime, name: str) -> CaseResult:
    kind, title, function = CASES[name]
    print(f"\n=== {name} [{kind}] {title} ===")
    try:
        details = function(runtime)
    except Uncovered as error:
        print(f"UNCOVERED: {error}")
        return CaseResult(name, kind, title, STATUS_UNCOVERED, [str(error)])
    except AssertionFailure as error:
        print(f"FAIL: {error}")
        return CaseResult(name, kind, title, STATUS_FAIL, [str(error)])
    except Exception as error:  # noqa: BLE001 - smoke 需要区分意外异常与断言失败
        print(f"FAIL: {type(error).__name__}: {error}")
        return CaseResult(name, kind, title, STATUS_FAIL, [f"{type(error).__name__}: {error}"])
    not_applicable = NOT_APPLICABLE.get(name)
    status = STATUS_NA if not_applicable is not None and not_applicable(runtime) else STATUS_PASS
    for detail in details:
        print(f"  {detail}")
    print(status)
    return CaseResult(name, kind, title, status, details)


def _uncovered_results(selected: list[str], message: str) -> list[CaseResult]:
    return [
        CaseResult(name, CASES[name][0], CASES[name][1], STATUS_UNCOVERED, [message])
        for name in selected
    ]


def _build_runtime(args: argparse.Namespace, scratch: Path) -> Runtime:
    evidence = Evidence([Path(entry).resolve() for entry in args.evidence_dir])
    repo = Path(args.repo).resolve()
    source_dir = materialize_source(repo, args.source_ref, scratch)
    runtime = Runtime(
        repo=repo,
        evidence=evidence,
        source_dir=source_dir,
        source_ref=args.source_ref,
        baseline_ref=args.baseline_ref,
        semantics=args.semantics,
        scratch=scratch,
    )
    if args.semantics == "auto":
        runtime.semantics = detect_semantics(runtime)
    runtime.merge_relaxed = detect_merge_relaxation()
    return runtime


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--evidence-dir", action="append", default=[])
    parser.add_argument("--source-ref", default="worktree")
    parser.add_argument("--baseline-ref", default="a52e13f897a0c7d06f08f67ebc812b3d5a8f2788")
    parser.add_argument("--semantics", choices=("auto", "commit1", "commit2"), default="auto")
    parser.add_argument("--case", action="append", default=[])
    args = parser.parse_args()

    if not args.evidence_dir:
        args.evidence_dir = [
            entry for entry in os.environ.get("SMOKE_EVIDENCE_DIRS", "").split(os.pathsep) if entry
        ]
    selected = args.case or list(CASES)
    scratch = Path(tempfile.mkdtemp(prefix="smoke-recovery-gate-"))
    try:
        if not args.evidence_dir:
            return _report(
                _uncovered_results(
                    selected, "未指定证据目录（--evidence-dir 或 SMOKE_EVIDENCE_DIRS）"
                )
            )
        try:
            runtime = _build_runtime(args, scratch)
        except Uncovered as error:
            return _report(_uncovered_results(selected, str(error)))
        print(f"被测源码={runtime.source_dir} 语义={runtime.semantics} 基线={runtime.baseline_ref}")
        results = [_run_case(runtime, name) for name in selected]
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return _report(results)


if __name__ == "__main__":
    raise SystemExit(main())
