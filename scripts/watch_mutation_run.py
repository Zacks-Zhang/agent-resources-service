#!/usr/bin/env python3
"""监控 mutation run：发现不可重试失败时写出证据并请求取消 run。

分类逻辑与 collect_mutation_retries.py 同源（复用 classify_unit），不另写宽松规则。
只判定已完成且日志可得的失败 job；日志不可得的 job 交给 collector 决定，本脚本不取消。
"""

from __future__ import annotations

import argparse
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from collect_mutation_retries import (
    BASE_JOB_PATTERN,
    RETRY_JOB_PATTERN,
    SPLIT_JOB_PATTERN,
    FailureEvidence,
    GitHubApi,
    UnitJob,
    classify_unit,
    load_plan,
)
from mutation_shard_common import write_json

MAX_LOG_ATTEMPTS = 5


@dataclass
class WatchState:
    classified: dict[int, list[str]] = field(default_factory=dict)
    log_attempts: dict[int, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def unit_from_job(job: dict[str, Any]) -> UnitJob | None:
    name = job.get("name", "")
    match = BASE_JOB_PATTERN.fullmatch(name)
    if match:
        return UnitJob("base", 0, int(match.group(1)), None, job)
    match = RETRY_JOB_PATTERN.fullmatch(name)
    if match:
        return UnitJob("retry", int(match.group(1)), int(match.group(2)), None, job)
    match = SPLIT_JOB_PATTERN.fullmatch(name)
    if match:
        return UnitJob("split", int(match.group(1)), int(match.group(2)), int(match.group(3)), job)
    return None


def verdict_started(jobs: list[dict[str, Any]]) -> bool:
    return any(job.get("name") == "verdict" and job.get("status") != "queued" for job in jobs)


def scan(
    api: GitHubApi,
    jobs: list[dict[str, Any]],
    context: Any,
    run_attempt: int,
    state: WatchState,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for job in jobs:
        unit = unit_from_job(job)
        if unit is None or job.get("status") != "completed":
            continue
        if job.get("conclusion") not in {"failure", "cancelled"}:
            continue
        job_id = job.get("id")
        if not isinstance(job_id, int) or job_id in state.classified:
            continue
        if state.log_attempts.get(job_id, 0) >= MAX_LOG_ATTEMPTS:
            continue
        try:
            log = api.request_log(job_id)
            if not log.available:
                state.log_attempts[job_id] = state.log_attempts.get(job_id, 0) + 1
                continue
            annotations = api.fetch_annotations(job_id)
            record, reasons = classify_unit(
                unit,
                FailureEvidence(logs={job_id: log}, annotations={job_id: annotations}),
                context,
                run_attempt,
            )
        except Exception as error:
            state.errors.append(f"job {job_id}: {error}")
            continue
        state.classified[job_id] = reasons
        if reasons:
            findings.append(
                {
                    "unit": unit.unit_id,
                    "kind": unit.kind,
                    "round": unit.round,
                    "job_id": job_id,
                    "job_name": job.get("name"),
                    "reasons": reasons,
                    "record": record,
                }
            )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--run-attempt", type=int, required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--github-output")
    parser.add_argument("--poll-seconds", type=int, default=60)
    parser.add_argument("--max-minutes", type=int, default=330)
    args = parser.parse_args()
    deadline = time.monotonic() + args.max_minutes * 60
    state = WatchState()
    result: dict[str, Any] = {
        "run_id": args.run_id,
        "run_attempt": args.run_attempt,
        "cancel": False,
        "findings": [],
        "classified_jobs": {},
        "error": None,
    }
    try:
        context = load_plan(
            Path("mutants/mutation-plan/shards.json"),
            Path("mutants/mutation-plan/baseline.json"),
        )
        api = GitHubApi(args.repository, os.environ.get("GITHUB_TOKEN", ""))
        while time.monotonic() < deadline:
            try:
                jobs = api.fetch_jobs(args.run_id)
            except Exception as error:
                state.errors.append(f"fetch_jobs: {error}")
                time.sleep(args.poll_seconds)
                continue
            findings = scan(api, jobs, context, args.run_attempt, state)
            if findings:
                result["findings"] = findings
                result["cancel"] = True
                break
            if verdict_started(jobs):
                break
            time.sleep(args.poll_seconds)
    except Exception as error:
        result["error"] = str(error)
    result["classified_jobs"] = {
        str(job_id): reasons for job_id, reasons in state.classified.items()
    }
    result["transient_errors"] = state.errors
    write_json(Path(args.output), result)
    if args.github_output:
        with Path(args.github_output).open("a") as handle:
            handle.write(f"cancel={str(result['cancel']).lower()}\n")
    print(json.dumps({"cancel": result["cancel"], "error": result["error"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
