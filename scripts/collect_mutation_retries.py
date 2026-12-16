#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime
from http.client import HTTPSConnection
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen

from mutation_shard_common import (
    CLEAN_AUDIT_PREFIX,
    JOB_TIMEOUT_SECONDS,
    JOB_TIMEOUT_TOKEN,
    MAX_PLATFORM_RETRIES,
    MAX_RECOVERY_JOBS,
    MAX_RECOVERY_ROUNDS,
    MAX_SUBSHARDS,
    MAX_TIMEOUT_SPLIT_SHARDS,
    MIN_SUBSHARDS,
    PLATFORM_CANCELLED_MESSAGE,
    PLATFORM_LOST_COMMUNICATION,
    PLATFORM_SHUTDOWN_SIGNAL,
    RETRY_FORMAT_VERSION,
    TIMEOUT_ANNOTATION_PATTERN,
    PlanContext,
    ValidationError,
    load_plan,
    read_json,
    retry_plan_digest,
    split_shard_assignment,
    write_json,
)

BASE_JOB_PATTERN = re.compile(r"^mutation \((\d+)\)$")
RETRY_JOB_PATTERN = re.compile(r"^mutation_retry_r(\d+) \((\d+)\)$")
SPLIT_JOB_PATTERN = re.compile(r"^mutation_split_r(\d+) \((\d+)-(\d+)\)$")
STEP_NAMES = {
    "base": ("Run mutation shard", "Upload shard result"),
    "retry": ("Run mutation shard retry", "Upload retry shard result"),
    "split": ("Run mutation sub-shard", "Upload split shard result"),
}
MAX_LOG_BYTES = 128 * 1024 * 1024
API_PAGE_SIZE = 100
HTTP_OK = 200
HTTP_NOT_FOUND = 404
HTTP_REDIRECTS = {301, 302, 303, 307, 308}
SCRIPT_ERROR_MARKERS = ("ERROR:", "ValidationError", "完整 clean suite 失败", "未完整执行")
RESOURCE_TRACKER_IGNORED = "Exception ignored in: <function ResourceTracker.__del__"
RESOURCE_TRACKER_ERROR = "ChildProcessError: [Errno 10] No child processes"
ALLOWED_GITHUB_ERRORS = {PLATFORM_SHUTDOWN_SIGNAL, PLATFORM_CANCELLED_MESSAGE}
ALLOWED_UPLOAD_CONCLUSIONS = {"skipped", "success", "cancelled"}
PENDING_UPLOAD_CONCLUSIONS = ALLOWED_UPLOAD_CONCLUSIONS | {None}
ALLOWED_FAILURE_ANNOTATIONS = (
    PLATFORM_SHUTDOWN_SIGNAL,
    PLATFORM_CANCELLED_MESSAGE,
    PLATFORM_LOST_COMMUNICATION,
)
RETRYABLE_REASONS = {"platform_shutdown", "platform_communication_loss"}
# 按设计 skipped 的前置步骤（replay 专用，full/smoke 模式下不执行）。只有步骤名在 allowlist
# 内且 conclusion 恰为 "skipped" 才放行；同一步骤的 failure/cancelled/缺结论与任何其它
# 前置步骤的非 success 仍然拒绝。
DESIGNED_SKIPPED_PREREQUISITE_STEPS = frozenset({"Overlay dispatched probe scripts"})


@dataclass(frozen=True)
class RunIdentity:
    repository: str
    run_id: int
    run_attempt: int


@dataclass(frozen=True)
class JobLog:
    available: bool
    status: int
    text: str


@dataclass(frozen=True)
class UnitJob:
    kind: str
    round: int
    shard_index: int
    subshard_index: int | None
    job: dict[str, Any]

    @property
    def unit_id(self) -> str:
        return unit_id(self.shard_index, self.subshard_index)

    @property
    def step_names(self) -> tuple[str, str]:
        return STEP_NAMES[self.kind]


def unit_id(shard_index: int, subshard_index: int | None) -> str:
    return str(shard_index) if subshard_index is None else f"{shard_index}-{subshard_index}"


@dataclass(frozen=True)
class FailureEvidence:
    logs: dict[int, JobLog]
    annotations: dict[int, list[dict[str, Any]]]


class GitHubApi:
    def __init__(self, repository: str, token: str) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
            raise ValidationError(f"非法 GitHub repository: {repository}")
        if not token:
            raise ValidationError("缺少 GITHUB_TOKEN")
        self.repository = repository
        self.token = token

    def _request(self, path: str) -> tuple[int, dict[str, str], bytes]:
        connection = HTTPSConnection("api.github.com", timeout=60)
        try:
            connection.request(
                "GET",
                path,
                headers={
                    "Accept": "application/vnd.github+json",
                    "Authorization": f"Bearer {self.token}",
                    "User-Agent": "ars-quality-nightly-retry-collector",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            )
            response = connection.getresponse()
            payload = response.read(MAX_LOG_BYTES + 1)
            headers = {key.lower(): value for key, value in response.getheaders()}
            return response.status, headers, payload
        finally:
            connection.close()

    @staticmethod
    def _decode(payload: bytes) -> str:
        if len(payload) > MAX_LOG_BYTES:
            raise ValidationError("GitHub 响应超过 128 MiB 上限")
        return payload.decode(errors="replace")

    def request_json(self, path: str, query: dict[str, Any]) -> Any:
        status, _, payload = self._request(f"{path}?{urlencode(query)}")
        if status != HTTP_OK:
            raise ValidationError(f"GitHub API 返回 HTTP {status}: {path}")
        return json.loads(self._decode(payload))

    def request_log(self, job_id: int) -> JobLog:
        path = f"/repos/{self.repository}/actions/jobs/{job_id}/logs"
        status, headers, payload = self._request(path)
        if status == HTTP_OK:
            return JobLog(True, status, self._decode(payload))
        if status == HTTP_NOT_FOUND:
            return JobLog(False, status, "")
        if status not in HTTP_REDIRECTS:
            raise ValidationError(f"job {job_id} 的日志请求返回 HTTP {status}")
        location = headers.get("location")
        if not location or urlparse(location).scheme != "https":
            raise ValidationError(f"job {job_id} 的日志重定向无效")
        request = Request(location, headers={"User-Agent": "ars-quality-nightly"})
        try:
            with urlopen(request, timeout=60) as response:
                return JobLog(True, response.status, self._decode(response.read(MAX_LOG_BYTES + 1)))
        except HTTPError as error:
            if error.code == HTTP_NOT_FOUND:
                return JobLog(False, error.code, "")
            raise ValidationError(f"job {job_id} 的日志下载返回 HTTP {error.code}") from error

    def fetch_jobs(self, run_id: int) -> list[dict[str, Any]]:
        jobs: list[dict[str, Any]] = []
        page = 1
        while True:
            payload = self.request_json(
                f"/repos/{self.repository}/actions/runs/{run_id}/jobs",
                {"filter": "latest", "per_page": API_PAGE_SIZE, "page": page},
            )
            page_jobs = payload["jobs"]
            jobs.extend(page_jobs)
            if len(page_jobs) < API_PAGE_SIZE:
                return jobs
            page += 1

    def fetch_annotations(self, job_id: int) -> list[dict[str, Any]]:
        annotations: list[dict[str, Any]] = []
        page = 1
        while True:
            page_items = self.request_json(
                f"/repos/{self.repository}/check-runs/{job_id}/annotations",
                {"per_page": API_PAGE_SIZE, "page": page},
            )
            annotations.extend(page_items)
            if len(page_items) < API_PAGE_SIZE:
                return annotations
            page += 1


def parse_timestamp(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ValidationError("job 缺少有效时间戳")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def duration_seconds(job: dict[str, Any]) -> float:
    completed = parse_timestamp(job.get("completed_at"))
    started = parse_timestamp(job.get("started_at"))
    duration = (completed - started).total_seconds()
    if duration < 0:
        raise ValidationError(f"job {job.get('id')} 的时长为负数")
    return duration


def find_step(job: dict[str, Any], name: str) -> dict[str, Any] | None:
    matches = [step for step in job.get("steps", []) if step.get("name") == name]
    if len(matches) > 1:
        raise ValidationError(f"job {job.get('id')} 含重复步骤: {name}")
    return matches[0] if matches else None


def github_error_messages(log: str) -> list[str]:
    return [line.split("##[error]", 1)[1] for line in log.splitlines() if "##[error]" in line]


def parse_clean_audit(log: str) -> dict[str, Any] | None:
    audits: list[dict[str, Any]] = []
    for line in log.splitlines():
        position = line.find(CLEAN_AUDIT_PREFIX)
        if position < 0:
            continue
        payload = line[position + len(CLEAN_AUDIT_PREFIX) :].split()
        try:
            fields = dict(item.split("=", 1) for item in payload)
            audits.append(
                {
                    "patch_hit": fields["patch_hit"] == "True",
                    "patched_method": fields["patched_method"],
                    "exit_code": int(fields["exit_code"]),
                    "test_count": int(fields["tests"]),
                    "started_at": fields["started_at"],
                    "finished_at": fields["finished_at"],
                    "noop_allowed": fields["noop_allowed"] == "True",
                }
            )
        except (KeyError, ValueError) as error:
            raise ValidationError("clean stage 审计标记格式无效") from error
    if len(audits) > 1:
        raise ValidationError("clean stage 审计标记重复")
    return audits[0] if audits else None


def has_unexpected_traceback(log: str) -> bool:
    lines = log.splitlines()
    for position, line in enumerate(lines):
        if "Traceback (most recent call last):" not in line:
            continue
        previous = lines[position - 1] if position else ""
        following = "\n".join(lines[position : position + 12])
        if RESOURCE_TRACKER_IGNORED in previous and RESOURCE_TRACKER_ERROR in following:
            continue
        return True
    return False


def validate_job_identity(job: dict[str, Any], context: PlanContext, run_attempt: int) -> list[str]:
    checks = {
        "job 未完成": job.get("status") != "completed",
        "job run_attempt 不匹配": job.get("run_attempt") != run_attempt,
        "job head_sha 不匹配": job.get("head_sha") != context.baseline["head_sha"],
    }
    return [reason for reason, failed in checks.items() if failed]


def validate_success(unit: UnitJob) -> list[str]:
    job = unit.job
    run_step_name, upload_step_name = unit.step_names
    run_step = find_step(job, run_step_name)
    upload_step = find_step(job, upload_step_name)
    checks = {
        "job conclusion 不是 success": job.get("conclusion") != "success",
        f"{run_step_name} 未成功": not run_step or run_step.get("conclusion") != "success",
        f"{upload_step_name} 未成功": not upload_step or upload_step.get("conclusion") != "success",
        f"job 达到 {JOB_TIMEOUT_SECONDS // 60} 分钟上限": duration_seconds(job)
        >= JOB_TIMEOUT_SECONDS,
    }
    return [reason for reason, failed in checks.items() if failed]


def prerequisite_step_reasons(job: dict[str, Any], run_step: dict[str, Any] | None) -> list[str]:
    if run_step is None:
        return []
    earlier = [step for step in job.get("steps", []) if step.get("number", 0) < run_step["number"]]
    unaccepted = any(
        step.get("conclusion") != "success"
        and not (
            step.get("conclusion") == "skipped"
            and step.get("name") in DESIGNED_SKIPPED_PREREQUISITE_STEPS
        )
        for step in earlier
    )
    return ["mutation 前置步骤未全部成功"] if unaccepted else []


def run_step_reasons(unit: UnitJob) -> list[str]:
    job = unit.job
    run_step_name, upload_step_name = unit.step_names
    run_step = find_step(job, run_step_name)
    upload_step = find_step(job, upload_step_name)
    reasons: list[str] = []
    if not run_step or run_step.get("conclusion") != "cancelled":
        reasons.append(f"{run_step_name} 不是取消")
    if not upload_step or upload_step.get("conclusion") not in ALLOWED_UPLOAD_CONCLUSIONS:
        reasons.append(f"{upload_step_name} 含非平台错误")
    reasons.extend(prerequisite_step_reasons(job, run_step))
    return reasons


def timeout_annotation_tokens(annotations: list[dict[str, Any]]) -> set[str]:
    return {
        match.group(1)
        for annotation in annotations
        if annotation.get("annotation_level") == "failure"
        for match in [TIMEOUT_ANNOTATION_PATTERN.search(annotation.get("message", ""))]
        if match
    }


def timeout_reasons(tokens: set[str], elapsed: float) -> list[str]:
    reasons: list[str] = []
    if not tokens:
        reasons.append("annotations 缺少 job timeout 标记")
    elif tokens != {JOB_TIMEOUT_TOKEN}:
        reasons.append(f"timeout 标记时长与 {JOB_TIMEOUT_TOKEN} 不匹配: {sorted(tokens)}")
    if elapsed < JOB_TIMEOUT_SECONDS:
        reasons.append(f"job 时长 {elapsed:.0f}s 未达到 {JOB_TIMEOUT_SECONDS}s 上限")
    return reasons


def clean_audit_reasons(clean_audit: dict[str, Any], context: PlanContext) -> list[str]:
    expected = {
        "patch_hit": True,
        "patched_method": "ForkRunner.run_clean_tests",
        "exit_code": 0,
        "test_count": context.baseline["clean_test_count"],
        "noop_allowed": True,
    }
    reasons = [
        f"clean stage 审计不匹配: {key}"
        for key, value in expected.items()
        if clean_audit.get(key) != value
    ]
    if not clean_audit.get("started_at") or not clean_audit.get("finished_at"):
        reasons.append("clean stage 审计缺少时间戳")
    return reasons


def common_log_reasons(log: str, context: PlanContext) -> tuple[dict[str, Any] | None, list[str]]:
    errors = github_error_messages(log)
    reasons: list[str] = []
    unexpected = [message for message in errors if message not in ALLOWED_GITHUB_ERRORS]
    if unexpected:
        reasons.append(f"日志含其它 GitHub error: {unexpected[:3]}")
    if any(marker in line for line in log.splitlines() for marker in SCRIPT_ERROR_MARKERS):
        reasons.append("日志含脚本、clean、patch 或 result 错误")
    if has_unexpected_traceback(log):
        reasons.append("日志含非 ResourceTracker 的代码 traceback")
    try:
        clean_audit = parse_clean_audit(log)
    except ValidationError as error:
        return None, reasons + [str(error)]
    if clean_audit is None:
        return None, reasons + ["日志缺少 patched clean stage 审计标记"]
    return clean_audit, reasons + clean_audit_reasons(clean_audit, context)


def failure_annotation_messages(annotations: list[dict[str, Any]]) -> list[str]:
    messages: list[str] = []
    for annotation in annotations:
        message = annotation.get("message")
        if annotation.get("annotation_level") == "failure" and isinstance(message, str):
            messages.append(message)
    return messages


def has_lost_communication_annotation(annotations: list[dict[str, Any]]) -> bool:
    return any(
        PLATFORM_LOST_COMMUNICATION in message
        for message in failure_annotation_messages(annotations)
    )


def unexpected_failure_annotations(
    annotations: list[dict[str, Any]], *, exclude_timeout: bool = False
) -> list[str]:
    """非平台 failure annotation。

    平台自身的 shutdown / canceled / 失联消息始终豁免。exclude_timeout 仅供 job_timeout 分支
    使用：额外豁免该分支自己预期的平台超时 annotation（其 token 由 timeout_reasons 校验）。
    """
    return [
        message
        for message in failure_annotation_messages(annotations)
        if not any(allowed in message for allowed in ALLOWED_FAILURE_ANNOTATIONS)
        and not (exclude_timeout and TIMEOUT_ANNOTATION_PATTERN.search(message))
    ]


def annotation_reasons(
    annotations: list[dict[str, Any]], *, exclude_timeout: bool = False
) -> list[str]:
    unexpected = unexpected_failure_annotations(annotations, exclude_timeout=exclude_timeout)
    return [f"annotations 含其它 failure: {unexpected[:3]}"] if unexpected else []


def communication_loss_shape(
    run_step: dict[str, Any] | None, log: JobLog, lost_communication: bool
) -> bool:
    """平台失联签名。

    runner 失联后 step 结论可能是 null，也可能仍被记为 failure。后者只有在同时出现
    失联 annotation 与日志 HTTP 404 时才按平台失联分类，避免把真实失败误判为可重试。
    """
    if run_step is None or run_step.get("started_at") is None:
        return False
    conclusion = run_step.get("conclusion")
    if conclusion is None:
        return lost_communication or not log.available
    return conclusion == "failure" and lost_communication and not log.available


def communication_loss_evidence(unit: UnitJob, log: JobLog, lost_communication: bool) -> bool:
    return communication_loss_shape(
        find_step(unit.job, unit.step_names[0]), log, lost_communication
    )


def communication_loss_reasons(
    unit: UnitJob, log: JobLog, annotations: list[dict[str, Any]], context: PlanContext
) -> tuple[dict[str, Any] | None, list[str]]:
    job = unit.job
    run_step_name, upload_step_name = unit.step_names
    run_step = find_step(job, run_step_name)
    upload_step = find_step(job, upload_step_name)
    reasons: list[str] = []
    if run_step is None or run_step.get("started_at") is None:
        reasons.append(f"{run_step_name} 未启动")
    elif not communication_loss_shape(
        run_step, log, has_lost_communication_annotation(annotations)
    ):
        reasons.append(f"{run_step_name} 已结束，不能按失联分类")
    if upload_step is not None and upload_step.get("conclusion") not in PENDING_UPLOAD_CONCLUSIONS:
        reasons.append(f"{upload_step_name} 含非平台错误")
    reasons.extend(prerequisite_step_reasons(job, run_step))
    reasons.extend(annotation_reasons(annotations))
    if not log.available:
        return None, reasons
    clean_audit, log_reasons = common_log_reasons(log.text, context)
    return clean_audit, reasons + log_reasons


def classify_failure(
    unit: UnitJob, log: JobLog, annotations: list[dict[str, Any]], context: PlanContext
) -> tuple[dict[str, Any], list[str]]:
    job = unit.job
    run_step_name, upload_step_name = unit.step_names
    run_step = find_step(job, run_step_name)
    upload_step = find_step(job, upload_step_name)
    elapsed = duration_seconds(job)
    errors = github_error_messages(log.text)
    shutdown_signal = PLATFORM_SHUTDOWN_SIGNAL in log.text
    tokens = timeout_annotation_tokens(annotations)
    lost_communication = has_lost_communication_annotation(annotations)
    if tokens or elapsed >= JOB_TIMEOUT_SECONDS:
        reason = "job_timeout"
        clean_audit, log_reasons = common_log_reasons(log.text, context)
        reasons = (
            run_step_reasons(unit)
            + log_reasons
            + timeout_reasons(tokens, elapsed)
            + annotation_reasons(annotations, exclude_timeout=True)
        )
        if shutdown_signal:
            reasons.append("timeout job 同时含 runner shutdown signal，无法分类")
    elif communication_loss_evidence(unit, log, lost_communication):
        reason = "platform_communication_loss"
        clean_audit, reasons = communication_loss_reasons(unit, log, annotations, context)
    else:
        reason = "platform_shutdown"
        clean_audit, log_reasons = common_log_reasons(log.text, context)
        reasons = run_step_reasons(unit) + log_reasons + annotation_reasons(annotations)
        if not shutdown_signal:
            reasons.append("日志缺少精确 runner shutdown signal")
        if PLATFORM_CANCELLED_MESSAGE not in errors:
            reasons.append("日志缺少 operation canceled")
    if job.get("conclusion") not in {"failure", "cancelled"}:
        reasons.append("job conclusion 不是 failure/cancelled")
    record = {
        "index": unit.shard_index,
        "subshard_index": unit.subshard_index,
        "unit": unit.unit_id,
        "kind": unit.kind,
        "attempt_round": unit.round,
        "job_id": job["id"],
        "original_conclusion": job.get("conclusion"),
        "started_at": job.get("started_at"),
        "completed_at": job.get("completed_at"),
        "duration_seconds": elapsed,
        "run_step_conclusion": run_step.get("conclusion") if run_step else None,
        "upload_step_conclusion": upload_step.get("conclusion") if upload_step else None,
        "shutdown_signal": shutdown_signal,
        "timeout": reason == "job_timeout",
        "clean_audit": clean_audit,
        "reason": reason,
        "retryable": not reasons and reason in RETRYABLE_REASONS,
        "splittable": not reasons and reason == "job_timeout",
        "log_available": log.available,
        "lost_communication": lost_communication,
    }
    return record, reasons


def unit_key(job: dict[str, Any]) -> tuple[str, tuple[int, ...]] | None:
    name = job.get("name", "")
    for kind, pattern in (
        ("base", BASE_JOB_PATTERN),
        ("retry", RETRY_JOB_PATTERN),
        ("split", SPLIT_JOB_PATTERN),
    ):
        match = pattern.fullmatch(name)
        if match:
            return kind, tuple(int(group) for group in match.groups())
    return None


@dataclass
class JobIndex:
    context: PlanContext
    round_number: int
    base: dict[int, UnitJob] = field(default_factory=dict)
    retry: dict[tuple[int, int], UnitJob] = field(default_factory=dict)
    split: dict[tuple[int, int, int], UnitJob] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def register(self, job: dict[str, Any]) -> None:
        key = unit_key(job)
        if key is None:
            return
        kind, numbers = key
        if kind == "base":
            self.register_base(job, numbers[0])
        elif kind == "retry":
            self.register_retry(job, numbers)
        else:
            self.register_split(job, numbers)

    def register_base(self, job: dict[str, Any], index: int) -> None:
        if index not in self.context.assignments:
            self.errors.append(f"存在计划外 mutation job: {job.get('name')}")
        elif index in self.base:
            self.errors.append(f"mutation job 重复: {index}")
        else:
            self.base[index] = UnitJob("base", 0, index, None, job)

    def register_retry(self, job: dict[str, Any], numbers: tuple[int, ...]) -> None:
        attempt_round, index = numbers
        if not 1 <= attempt_round < self.round_number:
            self.errors.append(f"retry job 轮次无效: {job.get('name')}")
        elif index not in self.context.assignments:
            self.errors.append(f"存在计划外 retry job: {job.get('name')}")
        elif (attempt_round, index) in self.retry:
            self.errors.append(f"retry job 重复: {job.get('name')}")
        else:
            self.retry[(attempt_round, index)] = UnitJob("retry", attempt_round, index, None, job)

    def register_split(self, job: dict[str, Any], numbers: tuple[int, ...]) -> None:
        attempt_round, index, subshard = numbers
        if not 1 <= attempt_round < self.round_number:
            self.errors.append(f"split job 轮次无效: {job.get('name')}")
        elif index not in self.context.assignments:
            self.errors.append(f"存在计划外 split job: {job.get('name')}")
        elif not 0 <= subshard < MAX_SUBSHARDS:
            self.errors.append(f"split job 子分片无效: {job.get('name')}")
        elif (attempt_round, index, subshard) in self.split:
            self.errors.append(f"split job 重复: {job.get('name')}")
        else:
            self.split[(attempt_round, index, subshard)] = UnitJob(
                "split", attempt_round, index, subshard, job
            )


def index_unit_jobs(
    jobs: list[dict[str, Any]], context: PlanContext, round_number: int
) -> tuple[
    dict[int, UnitJob],
    dict[tuple[int, int], UnitJob],
    dict[tuple[int, int, int], UnitJob],
    list[str],
]:
    registry = JobIndex(context, round_number)
    for job in jobs:
        registry.register(job)
    missing = sorted(set(context.assignments) - set(registry.base))
    if missing:
        registry.errors.append(f"mutation job 缺失: {missing}")
    return registry.base, registry.retry, registry.split, registry.errors


def latest_attempts(
    index: int,
    base: dict[int, UnitJob],
    retry: dict[tuple[int, int], UnitJob],
    split: dict[tuple[int, int, int], UnitJob],
    errors: list[str],
) -> list[UnitJob]:
    retry_rounds = {attempt_round for (attempt_round, shard) in retry if shard == index}
    split_rounds = {attempt_round for (attempt_round, shard, _) in split if shard == index}
    if retry_rounds & split_rounds:
        errors.append(f"shard {index} 同一轮同时重试与拆分")
    action_rounds = sorted(retry_rounds | split_rounds)
    if action_rounds and action_rounds != list(range(1, len(action_rounds) + 1)):
        errors.append(f"shard {index} 的补跑轮次不连续: {action_rounds}")
    if split_rounds:
        attempt_round = max(split_rounds)
        units = sorted(
            (
                unit
                for (round_index, shard, _), unit in split.items()
                if round_index == attempt_round and shard == index
            ),
            key=lambda unit: unit.subshard_index if unit.subshard_index is not None else -1,
        )
        if [unit.subshard_index for unit in units] != list(range(MAX_SUBSHARDS)):
            errors.append(f"shard {index} 的第 {attempt_round} 轮子分片集合不完整")
        return units
    if retry_rounds:
        return [retry[(max(retry_rounds), index)]]
    return [base[index]] if index in base else []


def classify_unit(
    unit: UnitJob, evidence: FailureEvidence, context: PlanContext, run_attempt: int
) -> tuple[dict[str, Any] | None, list[str]]:
    job = unit.job
    identity_reasons = validate_job_identity(job, context, run_attempt)
    conclusion = job.get("conclusion")
    if conclusion == "success":
        return None, identity_reasons + validate_success(unit)
    if conclusion not in {"failure", "cancelled"}:
        return None, identity_reasons + [f"未知 job conclusion: {conclusion}"]
    job_id = job.get("id")
    if (
        not isinstance(job_id, int)
        or job_id not in evidence.logs
        or job_id not in evidence.annotations
    ):
        return None, identity_reasons + ["失败 job 缺少日志或 annotations"]
    record, reasons = classify_failure(
        unit, evidence.logs[job_id], evidence.annotations[job_id], context
    )
    return record, identity_reasons + reasons


@dataclass(frozen=True)
class Classifier:
    evidence: FailureEvidence
    context: PlanContext
    run_attempt: int

    def classify(self, unit: UnitJob) -> tuple[dict[str, Any] | None, list[str]]:
        return classify_unit(unit, self.evidence, self.context, self.run_attempt)


@dataclass
class PlanDraft:
    rejected: list[dict[str, Any]] = field(default_factory=list)
    retry_jobs: list[dict[str, Any]] = field(default_factory=list)
    split_jobs: list[dict[str, Any]] = field(default_factory=list)


def schedule_shard(
    index: int, units: list[UnitJob], classifier: Classifier, draft: PlanDraft
) -> None:
    records: list[dict[str, Any]] = []
    shard_rejected = False
    for unit in units:
        record, reasons = classifier.classify(unit)
        if reasons:
            draft.rejected.append(
                {
                    "unit": unit.unit_id,
                    "index": index,
                    "subshard_index": unit.subshard_index,
                    "job_id": unit.job.get("id"),
                    "reasons": reasons,
                }
            )
            shard_rejected = True
        elif record is not None:
            records.append(record)
    if shard_rejected or not records:
        return
    if units[0].kind == "split":
        if any(record["reason"] == "job_timeout" for record in records):
            draft.rejected.append(
                {
                    "unit": units[0].unit_id,
                    "index": index,
                    "subshard_index": None,
                    "job_id": None,
                    "reasons": ["子分片超时且不支持再次拆分"],
                }
            )
            return
        draft.split_jobs.extend(records)
        return
    if records[0]["reason"] == "job_timeout":
        draft.split_jobs.append(records[0])
    else:
        draft.retry_jobs.append(records[0])


def cap_errors(
    retry_shards: list[int], split_shards: list[int], jobs_before: int
) -> tuple[list[str], int]:
    errors: list[str] = []
    if len(retry_shards) > MAX_PLATFORM_RETRIES:
        errors.append(
            f"平台中止 shard 数量 {len(retry_shards)} 超过每轮上限 {MAX_PLATFORM_RETRIES}"
        )
    if len(split_shards) > MAX_TIMEOUT_SPLIT_SHARDS:
        errors.append(
            f"超时 shard 数量 {len(split_shards)} 超过每轮上限 {MAX_TIMEOUT_SPLIT_SHARDS}"
        )
    used = jobs_before + len(retry_shards) + len(split_shards) * MAX_SUBSHARDS
    if used > MAX_RECOVERY_JOBS:
        errors.append(f"[budget-exhausted] 补跑 job 总数 {used} 超过上限 {MAX_RECOVERY_JOBS}")
    return errors, used


def build_retry_plan(
    context: PlanContext,
    jobs: list[dict[str, Any]],
    evidence: FailureEvidence,
    run: RunIdentity,
    round_number: int,
) -> dict[str, Any]:
    if not 1 <= round_number <= MAX_RECOVERY_ROUNDS:
        raise ValidationError(f"补跑轮次必须在 1..{MAX_RECOVERY_ROUNDS} 之间: {round_number}")
    base, retry, split, errors = index_unit_jobs(jobs, context, round_number)
    draft = PlanDraft()
    classifier = Classifier(evidence, context, run.run_attempt)
    for index in sorted(base):
        units = latest_attempts(index, base, retry, split, errors)
        schedule_shard(index, units, classifier, draft)
    candidate_retry_shards = [record["index"] for record in draft.retry_jobs]
    candidate_split_shards = sorted({record["index"] for record in draft.split_jobs})
    cap_messages, recovery_jobs_used = cap_errors(
        candidate_retry_shards, candidate_split_shards, len(retry) + len(split)
    )
    errors.extend(cap_messages)
    valid = not errors and not draft.rejected
    splits: list[dict[str, Any]] = []
    if valid:
        for index in candidate_split_shards:
            assignments = split_shard_assignment(context, index, MAX_SUBSHARDS)
            for assignment in assignments:
                splits.append(
                    {
                        "shard_index": index,
                        "subshard_index": assignment.index,
                        "subshard_count": len(assignments),
                        "mutant_count": len(assignment.names),
                        "estimated_seconds": assignment.estimated_seconds,
                        "names": assignment.names,
                    }
                )
    plan = {
        "format_version": RETRY_FORMAT_VERSION,
        "round": round_number,
        "valid": valid,
        "repository": run.repository,
        "run_id": run.run_id,
        "run_attempt": run.run_attempt,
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
        "max_recovery_rounds": MAX_RECOVERY_ROUNDS,
        "max_recovery_jobs": MAX_RECOVERY_JOBS,
        "recovery_jobs_used": recovery_jobs_used,
        "candidate_retry_shards": candidate_retry_shards,
        "retry_shards": candidate_retry_shards if valid else [],
        "jobs": draft.retry_jobs,
        "candidate_split_shards": candidate_split_shards,
        "split_shards": candidate_split_shards if valid else [],
        "split_jobs": draft.split_jobs,
        "splits": splits,
        "rejected_jobs": draft.rejected,
        "errors": errors,
    }
    plan["retry_plan_digest"] = retry_plan_digest(plan)
    return plan


def load_fixture(path: Path) -> tuple[list[dict[str, Any]], FailureEvidence]:
    fixture = read_json(path)
    logs: dict[int, JobLog] = {}
    for job_id, entry in fixture.get("logs", {}).items():
        status = entry.get("status") if isinstance(entry, dict) else None
        text = entry.get("text", "") if isinstance(entry, dict) else None
        if not isinstance(status, int) or isinstance(status, bool) or not isinstance(text, str):
            raise ValidationError("fixture 日志条目必须含整数 status 与字符串 text")
        if status not in {HTTP_OK, HTTP_NOT_FOUND}:
            raise ValidationError(f"fixture 日志 status 无效: {status}")
        logs[int(job_id)] = JobLog(status == HTTP_OK, status, text if status == HTTP_OK else "")
    evidence = FailureEvidence(
        logs=logs,
        annotations={
            int(job_id): items for job_id, items in fixture.get("annotations", {}).items()
        },
    )
    return fixture["jobs"], evidence


def fetch_evidence(api: GitHubApi, jobs: list[dict[str, Any]]) -> FailureEvidence:
    logs: dict[int, JobLog] = {}
    annotations: dict[int, list[dict[str, Any]]] = {}
    for job in jobs:
        name = job.get("name", "")
        is_unit = any(
            pattern.fullmatch(name)
            for pattern in (BASE_JOB_PATTERN, RETRY_JOB_PATTERN, SPLIT_JOB_PATTERN)
        )
        if is_unit and job.get("conclusion") in {"failure", "cancelled"}:
            logs[job["id"]] = api.request_log(job["id"])
            annotations[job["id"]] = api.fetch_annotations(job["id"])
    return FailureEvidence(logs=logs, annotations=annotations)


def write_github_output(path: str, plan: dict[str, Any]) -> None:
    retry_shards = plan["retry_shards"]
    split_ids = [f"{split['shard_index']}-{split['subshard_index']}" for split in plan["splits"]]
    with Path(path).open("a") as output:
        output.write(f"has_retries={str(bool(retry_shards)).lower()}\n")
        output.write(f"retry_shards={json.dumps(retry_shards)}\n")
        output.write(f"has_splits={str(bool(split_ids)).lower()}\n")
        output.write(f"split_ids={json.dumps(split_ids)}\n")


def write_collection_error(output: Path, error: Exception, round_number: int) -> None:
    write_json(
        output,
        {
            "format_version": RETRY_FORMAT_VERSION,
            "round": round_number,
            "valid": False,
            "errors": [str(error)],
        },
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--run-attempt", type=int, required=True)
    parser.add_argument("--round", type=int, required=True)
    parser.add_argument("--fixture")
    parser.add_argument("--output", required=True)
    parser.add_argument("--github-output")
    args = parser.parse_args()
    output = Path(args.output)
    run = RunIdentity(args.repository, args.run_id, args.run_attempt)
    try:
        context = load_plan(
            Path("mutants/mutation-plan/shards.json"),
            Path("mutants/mutation-plan/baseline.json"),
        )
        if args.fixture:
            jobs, evidence = load_fixture(Path(args.fixture))
        else:
            api = GitHubApi(run.repository, os.environ.get("GITHUB_TOKEN", ""))
            jobs = api.fetch_jobs(run.run_id)
            evidence = fetch_evidence(api, jobs)
        plan = build_retry_plan(context, jobs, evidence, run, args.round)
    except Exception as error:
        write_collection_error(output, error, args.round)
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    write_json(output, plan)
    if not plan["valid"]:
        print(f"ERROR: retry plan 无效: {plan['errors']} {plan['rejected_jobs']}", file=sys.stderr)
        return 1
    if args.github_output:
        write_github_output(args.github_output, plan)
    print(
        json.dumps(
            {
                "valid": True,
                "round": plan["round"],
                "retry_shards": plan["retry_shards"],
                "split_shards": plan["split_shards"],
                "split_ids": [
                    f"{split['shard_index']}-{split['subshard_index']}" for split in plan["splits"]
                ],
                "retry_plan_digest": plan["retry_plan_digest"],
                "recovery_jobs_used": plan["recovery_jobs_used"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
