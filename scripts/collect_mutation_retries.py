#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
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

MUTATION_JOB_PATTERN = re.compile(r"^mutation \((\d+)\)$")
RUN_STEP = "Run mutation shard"
UPLOAD_STEP = "Upload shard result"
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


def mutation_index(job: dict[str, Any]) -> int:
    match = MUTATION_JOB_PATTERN.fullmatch(job.get("name", ""))
    if match is None:
        raise ValidationError(f"非法 mutation job 名称: {job.get('name')}")
    return int(match.group(1))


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


def validate_success(job: dict[str, Any]) -> list[str]:
    run_step = find_step(job, RUN_STEP)
    upload_step = find_step(job, UPLOAD_STEP)
    checks = {
        "job conclusion 不是 success": job.get("conclusion") != "success",
        "Run mutation shard 未成功": not run_step or run_step.get("conclusion") != "success",
        "Upload shard result 未成功": not upload_step or upload_step.get("conclusion") != "success",
        f"job 达到 {JOB_TIMEOUT_SECONDS // 60} 分钟上限": duration_seconds(job)
        >= JOB_TIMEOUT_SECONDS,
    }
    return [reason for reason, failed in checks.items() if failed]


def run_step_reasons(job: dict[str, Any]) -> list[str]:
    run_step = find_step(job, RUN_STEP)
    upload_step = find_step(job, UPLOAD_STEP)
    reasons: list[str] = []
    if not run_step or run_step.get("conclusion") != "cancelled":
        reasons.append("Run mutation shard 不是取消")
    if not upload_step or upload_step.get("conclusion") not in ALLOWED_UPLOAD_CONCLUSIONS:
        reasons.append("Upload shard result 含非平台错误")
    if run_step:
        earlier = [
            step for step in job.get("steps", []) if step.get("number", 0) < run_step["number"]
        ]
        if any(step.get("conclusion") != "success" for step in earlier):
            reasons.append("mutation 前置步骤未全部成功")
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


def unexpected_failure_annotations(annotations: list[dict[str, Any]]) -> list[str]:
    return [
        message
        for message in failure_annotation_messages(annotations)
        if not any(allowed in message for allowed in ALLOWED_FAILURE_ANNOTATIONS)
    ]


def communication_loss_evidence(job: dict[str, Any], log: JobLog, lost_communication: bool) -> bool:
    run_step = find_step(job, RUN_STEP)
    return (
        run_step is not None
        and run_step.get("started_at") is not None
        and run_step.get("conclusion") is None
        and (lost_communication or not log.available)
    )


def communication_loss_reasons(
    job: dict[str, Any], log: JobLog, annotations: list[dict[str, Any]], context: PlanContext
) -> tuple[dict[str, Any] | None, list[str]]:
    run_step = find_step(job, RUN_STEP)
    upload_step = find_step(job, UPLOAD_STEP)
    reasons: list[str] = []
    if run_step is None or run_step.get("started_at") is None:
        reasons.append("Run mutation shard 未启动")
    elif run_step.get("conclusion") is not None:
        reasons.append("Run mutation shard 已结束，不能按失联分类")
    if upload_step is not None and upload_step.get("conclusion") not in PENDING_UPLOAD_CONCLUSIONS:
        reasons.append("Upload shard result 含非平台错误")
    if run_step is not None:
        earlier = [
            step for step in job.get("steps", []) if step.get("number", 0) < run_step["number"]
        ]
        if any(step.get("conclusion") != "success" for step in earlier):
            reasons.append("mutation 前置步骤未全部成功")
    unexpected = unexpected_failure_annotations(annotations)
    if unexpected:
        reasons.append(f"annotations 含其它 failure: {unexpected[:3]}")
    if not log.available:
        return None, reasons
    return common_log_reasons(log.text, context)


def classify_failure(
    job: dict[str, Any], log: JobLog, annotations: list[dict[str, Any]], context: PlanContext
) -> tuple[dict[str, Any], list[str]]:
    run_step = find_step(job, RUN_STEP)
    upload_step = find_step(job, UPLOAD_STEP)
    elapsed = duration_seconds(job)
    errors = github_error_messages(log.text)
    shutdown_signal = PLATFORM_SHUTDOWN_SIGNAL in log.text
    tokens = timeout_annotation_tokens(annotations)
    lost_communication = has_lost_communication_annotation(annotations)
    if tokens or elapsed >= JOB_TIMEOUT_SECONDS:
        reason = "job_timeout"
        clean_audit, log_reasons = common_log_reasons(log.text, context)
        reasons = run_step_reasons(job) + log_reasons + timeout_reasons(tokens, elapsed)
        if shutdown_signal:
            reasons.append("timeout job 同时含 runner shutdown signal，无法分类")
    elif communication_loss_evidence(job, log, lost_communication):
        reason = "platform_communication_loss"
        clean_audit, reasons = communication_loss_reasons(job, log, annotations, context)
    else:
        reason = "platform_shutdown"
        clean_audit, log_reasons = common_log_reasons(log.text, context)
        reasons = run_step_reasons(job) + log_reasons
        if not shutdown_signal:
            reasons.append("日志缺少精确 runner shutdown signal")
        if PLATFORM_CANCELLED_MESSAGE not in errors:
            reasons.append("日志缺少 operation canceled")
    if job.get("conclusion") not in {"failure", "cancelled"}:
        reasons.append("job conclusion 不是 failure/cancelled")
    record = {
        "index": mutation_index(job),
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


def index_mutation_jobs(
    jobs: list[dict[str, Any]], context: PlanContext
) -> tuple[dict[int, dict[str, Any]], list[str]]:
    jobs_by_index: dict[int, dict[str, Any]] = {}
    errors: list[str] = []
    for job in jobs:
        if MUTATION_JOB_PATTERN.fullmatch(job.get("name", "")) is None:
            continue
        index = mutation_index(job)
        if index not in context.assignments:
            errors.append(f"存在计划外 mutation job: {job.get('name')}")
        elif index in jobs_by_index:
            errors.append(f"mutation job 重复: {index}")
        else:
            jobs_by_index[index] = job
    missing = sorted(set(context.assignments) - set(jobs_by_index))
    if missing:
        errors.append(f"mutation job 缺失: {missing}")
    return jobs_by_index, errors


def classify_job(
    job: dict[str, Any], evidence: FailureEvidence, context: PlanContext, run_attempt: int
) -> tuple[dict[str, Any] | None, list[str]]:
    identity_reasons = validate_job_identity(job, context, run_attempt)
    conclusion = job.get("conclusion")
    if conclusion == "success":
        return None, identity_reasons + validate_success(job)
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
        job, evidence.logs[job_id], evidence.annotations[job_id], context
    )
    return record, identity_reasons + reasons


def build_retry_plan(
    context: PlanContext, jobs: list[dict[str, Any]], evidence: FailureEvidence, run: RunIdentity
) -> dict[str, Any]:
    jobs_by_index, errors = index_mutation_jobs(jobs, context)
    rejected: list[dict[str, Any]] = []
    retry_jobs: list[dict[str, Any]] = []
    split_jobs: list[dict[str, Any]] = []
    for index in sorted(jobs_by_index):
        job = jobs_by_index[index]
        record, reasons = classify_job(job, evidence, context, run.run_attempt)
        if reasons:
            rejected.append({"index": index, "job_id": job.get("id"), "reasons": reasons})
        elif record is not None:
            if record["reason"] == "job_timeout":
                split_jobs.append(record)
            else:
                retry_jobs.append(record)
    candidate_retry_shards = [record["index"] for record in retry_jobs]
    candidate_split_shards = [record["index"] for record in split_jobs]
    if len(candidate_retry_shards) > MAX_PLATFORM_RETRIES:
        errors.append(
            f"平台中止 shard 数量 {len(candidate_retry_shards)} 超过上限 {MAX_PLATFORM_RETRIES}"
        )
    if len(candidate_split_shards) > MAX_TIMEOUT_SPLIT_SHARDS:
        errors.append(
            f"超时 shard 数量 {len(candidate_split_shards)} 超过上限 {MAX_TIMEOUT_SPLIT_SHARDS}"
        )
    valid = not errors and not rejected
    splits: list[dict[str, Any]] = []
    if valid:
        for record in split_jobs:
            assignments = split_shard_assignment(context, record["index"], MAX_SUBSHARDS)
            for assignment in assignments:
                splits.append(
                    {
                        "shard_index": record["index"],
                        "subshard_index": assignment.index,
                        "subshard_count": len(assignments),
                        "mutant_count": len(assignment.names),
                        "estimated_seconds": assignment.estimated_seconds,
                        "names": assignment.names,
                    }
                )
    plan = {
        "format_version": RETRY_FORMAT_VERSION,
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
        "candidate_retry_shards": candidate_retry_shards,
        "retry_shards": candidate_retry_shards if valid else [],
        "jobs": retry_jobs,
        "candidate_split_shards": candidate_split_shards,
        "split_shards": candidate_split_shards if valid else [],
        "split_jobs": split_jobs,
        "splits": splits,
        "rejected_jobs": rejected,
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
        match = MUTATION_JOB_PATTERN.fullmatch(job.get("name", ""))
        if match and job.get("conclusion") in {"failure", "cancelled"}:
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


def write_collection_error(output: Path, error: Exception) -> None:
    write_json(
        output,
        {"format_version": RETRY_FORMAT_VERSION, "valid": False, "errors": [str(error)]},
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--run-attempt", type=int, required=True)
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
        plan = build_retry_plan(context, jobs, evidence, run)
    except Exception as error:
        write_collection_error(output, error)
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
                "retry_shards": plan["retry_shards"],
                "split_shards": plan["split_shards"],
                "split_ids": [
                    f"{split['shard_index']}-{split['subshard_index']}" for split in plan["splits"]
                ],
                "retry_plan_digest": plan["retry_plan_digest"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
