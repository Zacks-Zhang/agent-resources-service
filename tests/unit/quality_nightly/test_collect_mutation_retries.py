"""Quality Nightly 失败分类回归。

固定两条语义：

1. 按设计 skipped 的 `Overlay dispatched probe scripts` 不构成「mutation 前置步骤未全部成功」；
   其它任何前置步骤的 skipped/failure/cancelled/缺结论，以及该步骤自身的非 skipped 异常，仍拒绝。
2. 无 verdict 不等于 mutant 挂起或平台事件：拒绝与重试只依赖正面证据（精确 shutdown signal、
   失联 annotation、timeout annotation），早于 mutant 阶段的失败不可重试。
"""

from __future__ import annotations

import copy
import importlib.util
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest import mock

import pytest
import yaml

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SCRIPTS_DIR = _REPO_ROOT / "scripts"
_WORKFLOW_PATH = _REPO_ROOT / ".github/workflows/quality-nightly.yml"
_OVERLAY_STEP = "Overlay dispatched probe scripts"
_CHECKOUT_STEP = "Run actions/checkout@11d5960a326750d5838078e36cf38b85af677262"
_SETUP_PYTHON_STEP = "Run actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065"
_SETUP_UV_STEP = "Run astral-sh/setup-uv@d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86"
_DOWNLOAD_STEP = "Download baseline state"
_RUN_STEP = "Run mutation shard"
_UPLOAD_STEP = "Upload shard result"
_PREREQUISITE_REASON = "mutation 前置步骤未全部成功"
_SCRIPT_ERROR_REASON = "日志含脚本、clean、patch 或 result 错误"
_NO_SHUTDOWN_REASON = "日志缺少精确 runner shutdown signal"
_NO_TIMEOUT_REASON = "annotations 缺少 job timeout 标记"
_HEAD_SHA = "aaed1f69d6c48437532f63b935ca12d135aafe8a"
_TREE_SHA = "820d0e4c310a5e744b50e9418e424eaac5e97263"
_RUN_ID = 49464995493
_JOB_ID = 150690521966
_SHARD_INDEX = 12
_SHARD_COUNT = 48
_RUN_ATTEMPT = 1
_FIRST_ROUND = 1
_CLEAN_TEST_COUNT = 3131
_NOT_CHECKED_COUNT = 750
_HTTP_OK = 200
_HTTP_NOT_FOUND = 404
_JOB_STARTED_AT = "2026-12-15T06:18:01Z"
_JOB_COMPLETED_AT = "2026-12-15T06:59:08Z"
_STEP_STARTED_AT = "2026-12-15T06:18:10Z"
_TIMEOUT_JOB_STARTED_AT = "2026-12-15T04:57:00Z"
_TIMEOUT_JOB_COMPLETED_AT = "2026-12-15T06:30:00Z"
_TIMEOUT_ANNOTATION = "The job has exceeded the maximum execution time of 1h30m0s"
_MUTANT_NAMES = [f"ars.x.y:mutant_{index}" for index in range(_NOT_CHECKED_COUNT)]

ReasonGetter = Callable[[ModuleType, dict[str, Any]], list[str]]


def _load_script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, _SCRIPTS_DIR / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    with mock.patch.object(sys, "path", [str(_SCRIPTS_DIR), *sys.path]):
        spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def collector() -> ModuleType:
    return _load_script("collect_mutation_retries")


@pytest.fixture(scope="module")
def merger() -> ModuleType:
    return _load_script("merge_mutation_results")


def _step(number: int, name: str, conclusion: str | None) -> dict[str, Any]:
    return {
        "number": number,
        "name": name,
        "status": "completed",
        "conclusion": conclusion,
        "started_at": None if conclusion == "skipped" else _STEP_STARTED_AT,
    }


def _platform_shutdown_job() -> dict[str, Any]:
    """平台中止形态的 base job；步骤名与编号取自 run 49464995493 的真实 API 形状。"""
    return {
        "id": _JOB_ID,
        "name": f"mutation ({_SHARD_INDEX})",
        "status": "completed",
        "conclusion": "failure",
        "run_attempt": _RUN_ATTEMPT,
        "head_sha": _HEAD_SHA,
        "started_at": _JOB_STARTED_AT,
        "completed_at": _JOB_COMPLETED_AT,
        "steps": [
            _step(1, "Set up job", "success"),
            _step(2, _CHECKOUT_STEP, "success"),
            _step(3, _OVERLAY_STEP, "skipped"),
            _step(4, _SETUP_PYTHON_STEP, "success"),
            _step(5, _SETUP_UV_STEP, "success"),
            _step(6, "Verify fixed Linux Python fd APIs", "success"),
            _step(7, "Run uv sync --locked", "success"),
            _step(8, _DOWNLOAD_STEP, "success"),
            _step(9, _RUN_STEP, "cancelled"),
            _step(10, _UPLOAD_STEP, "skipped"),
        ],
    }


def _with_step(job: dict[str, Any], name: str, conclusion: str | None) -> dict[str, Any]:
    clone = copy.deepcopy(job)
    step = next(item for item in clone["steps"] if item["name"] == name)
    step.update(_step(step["number"], name, conclusion))
    return clone


def _clean_audit_line(collector: ModuleType) -> str:
    return (
        f"{collector.CLEAN_AUDIT_PREFIX} patch_hit=True "
        "patched_method=ForkRunner.run_clean_tests "
        f"exit_code=0 tests={_CLEAN_TEST_COUNT} started_at=2026-12-15T06:20:00Z "
        "finished_at=2026-12-15T06:25:00Z noop_allowed=True"
    )


def _shutdown_log(collector: ModuleType) -> str:
    return "\n".join(
        [
            _RUN_STEP,
            _clean_audit_line(collector),
            collector.PLATFORM_SHUTDOWN_SIGNAL,
            f"##[error]{collector.PLATFORM_CANCELLED_MESSAGE}",
        ]
    )


def _timeout_log(collector: ModuleType) -> str:
    """超时由平台取消：含 operation canceled，但不含 runner shutdown signal。"""
    return "\n".join(
        [
            _RUN_STEP,
            _clean_audit_line(collector),
            f"##[error]{collector.PLATFORM_CANCELLED_MESSAGE}",
        ]
    )


def _timeout_annotations() -> list[dict[str, Any]]:
    return [{"annotation_level": "failure", "message": _TIMEOUT_ANNOTATION}]


def _loss_annotations(collector: ModuleType) -> list[dict[str, Any]]:
    return [{"annotation_level": "failure", "message": collector.PLATFORM_LOST_COMMUNICATION}]


def _context(collector: ModuleType) -> Any:
    return collector.PlanContext(
        baseline={
            "clean_test_count": _CLEAN_TEST_COUNT,
            "head_sha": _HEAD_SHA,
            "tree_sha": _TREE_SHA,
        },
        plan={"baseline_digest": "baseline", "plan_digest": "plan", "shard_count": _SHARD_COUNT},
        assignments={_SHARD_INDEX: _MUTANT_NAMES},
        baseline_by_name=dict.fromkeys(_MUTANT_NAMES, "src/ars/x/y.py"),
        baseline_manifest_digest="manifest",
    )


def _unit(collector: ModuleType, job: dict[str, Any]) -> Any:
    return collector.UnitJob("base", 0, _SHARD_INDEX, None, job)


def _evidence(
    collector: ModuleType,
    job: dict[str, Any],
    log_text: str | None,
    annotations: list[dict[str, Any]],
) -> Any:
    available = log_text is not None
    status = _HTTP_OK if available else _HTTP_NOT_FOUND
    log = collector.JobLog(available, status, log_text or "")
    return collector.FailureEvidence(logs={job["id"]: log}, annotations={job["id"]: annotations})


def _classify(
    collector: ModuleType,
    job: dict[str, Any],
    log_text: str | None,
    annotations: list[dict[str, Any]],
) -> tuple[dict[str, Any] | None, list[str]]:
    classifier = collector.Classifier(
        _evidence(collector, job, log_text, annotations), _context(collector), _RUN_ATTEMPT
    )
    return classifier.classify(_unit(collector, job))


def _build_plan(
    collector: ModuleType,
    job: dict[str, Any],
    log_text: str | None,
    annotations: list[dict[str, Any]],
) -> dict[str, Any]:
    run = collector.RunIdentity("Zacks-Zhang/agent-resources-service", _RUN_ID, _RUN_ATTEMPT)
    plan = collector.build_retry_plan(
        _context(collector),
        [job],
        _evidence(collector, job, log_text, annotations),
        run,
        _FIRST_ROUND,
    )
    assert isinstance(plan, dict)
    return plan


def _shutdown_path_reasons(collector: ModuleType, job: dict[str, Any]) -> list[str]:
    return collector.run_step_reasons(_unit(collector, job))


def _loss_path_reasons(collector: ModuleType, job: dict[str, Any], log: Any) -> list[str]:
    return collector.communication_loss_reasons(
        _unit(collector, job), log, _loss_annotations(collector), _context(collector)
    )[1]


def _loss_path_reasons_log_404(collector: ModuleType, job: dict[str, Any]) -> list[str]:
    return _loss_path_reasons(collector, job, collector.JobLog(False, _HTTP_NOT_FOUND, ""))


def _loss_path_reasons_log_available(collector: ModuleType, job: dict[str, Any]) -> list[str]:
    log = collector.JobLog(True, _HTTP_OK, _clean_audit_line(collector))
    return _loss_path_reasons(collector, job, log)


def test_allowlist_matches_only_the_conditional_overlay_step(collector: ModuleType) -> None:
    workflow = yaml.safe_load(_WORKFLOW_PATH.read_text(encoding="utf-8"))
    jobs_with_overlay = [
        name
        for name, job in workflow["jobs"].items()
        if any(step.get("name") == _OVERLAY_STEP for step in job.get("steps", []))
    ]
    assert jobs_with_overlay == ["mutation"]
    overlay = next(
        step for step in workflow["jobs"]["mutation"]["steps"] if step.get("name") == _OVERLAY_STEP
    )
    assert isinstance(overlay["if"], str)
    assert getattr(collector, "DESIGNED_SKIPPED_PREREQUISITE_STEPS", frozenset()) == frozenset(
        {_OVERLAY_STEP}
    )


def test_designed_skipped_overlay_allows_platform_shutdown_retry(collector: ModuleType) -> None:
    record, reasons = _classify(collector, _platform_shutdown_job(), _shutdown_log(collector), [])
    assert _PREREQUISITE_REASON not in reasons
    assert reasons == []
    assert record is not None
    assert record["reason"] == "platform_shutdown"
    assert record["retryable"] is True


@pytest.mark.parametrize("log_text", [None, "clean audit"], ids=["log-404", "log-available"])
def test_designed_skipped_overlay_allows_communication_loss_retry(
    collector: ModuleType, log_text: str | None
) -> None:
    job = _with_step(_platform_shutdown_job(), _RUN_STEP, None)
    text = _clean_audit_line(collector) if log_text else None
    record, reasons = _classify(collector, job, text, _loss_annotations(collector))
    assert _PREREQUISITE_REASON not in reasons
    assert reasons == []
    assert record is not None
    assert record["reason"] == "platform_communication_loss"
    assert record["retryable"] is True


def test_designed_skipped_overlay_allows_job_timeout_split(collector: ModuleType) -> None:
    job = _platform_shutdown_job()
    job["started_at"] = _TIMEOUT_JOB_STARTED_AT
    job["completed_at"] = _TIMEOUT_JOB_COMPLETED_AT
    record, reasons = _classify(collector, job, _timeout_log(collector), _timeout_annotations())
    assert _PREREQUISITE_REASON not in reasons
    assert reasons == []
    assert record is not None
    assert record["reason"] == "job_timeout"
    assert record["splittable"] is True


@pytest.mark.parametrize(
    ("step_name", "conclusion", "rejected"),
    [
        (_OVERLAY_STEP, "skipped", False),
        (_OVERLAY_STEP, "success", False),
        (_OVERLAY_STEP, "failure", True),
        (_OVERLAY_STEP, "cancelled", True),
        (_OVERLAY_STEP, None, True),
        (_CHECKOUT_STEP, "skipped", True),
        (_DOWNLOAD_STEP, "skipped", True),
        (_DOWNLOAD_STEP, "failure", True),
        (_DOWNLOAD_STEP, "cancelled", True),
        (_DOWNLOAD_STEP, None, True),
    ],
)
@pytest.mark.parametrize(
    "reasons_of",
    [
        _shutdown_path_reasons,
        _loss_path_reasons_log_404,
        _loss_path_reasons_log_available,
    ],
    ids=[
        "run_step_reasons",
        "communication_loss_reasons[log-404]",
        "communication_loss_reasons[log-available]",
    ],
)
def test_prerequisite_anomaly_is_rejected_unless_it_is_the_designed_skip(
    collector: ModuleType,
    step_name: str,
    conclusion: str | None,
    rejected: bool,
    reasons_of: ReasonGetter,
) -> None:
    job = _with_step(_platform_shutdown_job(), step_name, conclusion)
    assert (_PREREQUISITE_REASON in reasons_of(collector, job)) is rejected


_LOSS_COUNTEREXAMPLES: list[tuple[str, tuple[str | None, str | None, bool, str]]] = [
    ("overlay-failure", (_OVERLAY_STEP, "failure", False, _PREREQUISITE_REASON)),
    ("overlay-cancelled", (_OVERLAY_STEP, "cancelled", False, _PREREQUISITE_REASON)),
    ("overlay-no-conclusion", (_OVERLAY_STEP, None, False, _PREREQUISITE_REASON)),
    ("download-failure", (_DOWNLOAD_STEP, "failure", False, _PREREQUISITE_REASON)),
    ("upload-failure", (_UPLOAD_STEP, "failure", False, f"{_UPLOAD_STEP} 含非平台错误")),
    ("non-platform-annotation", (None, None, True, "annotations 含其它 failure")),
]


def _loss_counterexample(
    collector: ModuleType, case: tuple[str | None, str | None, bool, str]
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    step_name, conclusion, non_platform_annotation, _ = case
    job = _with_step(_platform_shutdown_job(), _RUN_STEP, None)
    if step_name is not None:
        job = _with_step(job, step_name, conclusion)
    annotations = _loss_annotations(collector)
    if non_platform_annotation:
        annotations = annotations + [
            {"annotation_level": "failure", "message": "Process completed with exit code 1"}
        ]
    return job, annotations


@pytest.mark.parametrize("log_available", [True, False], ids=["log-available", "log-404"])
@pytest.mark.parametrize(
    "case",
    [counterexample for _, counterexample in _LOSS_COUNTEREXAMPLES],
    ids=[case_id for case_id, _ in _LOSS_COUNTEREXAMPLES],
)
def test_communication_loss_counterexamples_are_rejected_on_both_log_branches(
    collector: ModuleType, case: tuple[str | None, str | None, bool, str], log_available: bool
) -> None:
    """失联路径的前置步骤、upload 与 annotation 拒绝原因在日志可得与 404 两个分支同样生效。"""
    job, annotations = _loss_counterexample(collector, case)
    log_text = _clean_audit_line(collector) if log_available else None
    record, reasons = _classify(collector, job, log_text, annotations)
    expected_reason = case[3]
    assert any(reason.startswith(expected_reason) for reason in reasons)
    assert record is not None
    assert record["reason"] == "platform_communication_loss"
    assert record["retryable"] is False


def test_log_available_loss_with_overlay_failure_is_not_scheduled_for_retry(
    collector: ModuleType,
) -> None:
    case = dict(_LOSS_COUNTEREXAMPLES)["overlay-failure"]
    job, annotations = _loss_counterexample(collector, case)
    log_text = _clean_audit_line(collector)
    plan = _build_plan(collector, job, log_text, annotations)
    assert plan["valid"] is False
    assert plan["jobs"] == []
    assert plan["split_jobs"] == []
    assert _PREREQUISITE_REASON in plan["rejected_jobs"][0]["reasons"]


def test_real_script_failure_with_designed_skip_is_not_retryable(collector: ModuleType) -> None:
    job = _with_step(_platform_shutdown_job(), _RUN_STEP, "failure")
    log_text = f"{_RUN_STEP}\nERROR: shard result validation failed\n"
    record, reasons = _classify(collector, job, log_text, [])
    assert _PREREQUISITE_REASON not in reasons
    assert _SCRIPT_ERROR_REASON in reasons
    assert _NO_SHUTDOWN_REASON in reasons
    assert record is not None
    assert record["retryable"] is False
    plan = _build_plan(collector, job, log_text, [])
    assert plan["valid"] is False
    assert plan["jobs"] == []
    assert plan["split_jobs"] == []
    assert plan["rejected_jobs"] == [
        {
            "unit": str(_SHARD_INDEX),
            "index": _SHARD_INDEX,
            "subshard_index": None,
            "job_id": _JOB_ID,
            "reasons": reasons,
        }
    ]


def test_clean_stage_failure_before_mutants_is_not_a_platform_retry(collector: ModuleType) -> None:
    """D14 形态：baseline artifact 缺 golden 文件，clean stage 早期失败，mutant 阶段未开始。"""
    job = _with_step(_platform_shutdown_job(), _RUN_STEP, "failure")
    job["completed_at"] = "2026-12-15T06:19:30Z"
    log_text = (
        f"{_RUN_STEP}\nValidationError: baseline 文件缺失: contracts/common/golden/cursor.json\n"
    )
    record, reasons = _classify(collector, job, log_text, [])
    assert _PREREQUISITE_REASON not in reasons
    assert _NO_SHUTDOWN_REASON in reasons
    assert _SCRIPT_ERROR_REASON in reasons
    assert record is not None
    assert record["retryable"] is False
    assert record["splittable"] is False
    plan = _build_plan(collector, job, log_text, [])
    assert plan["valid"] is False
    assert plan["jobs"] == []
    assert plan["split_jobs"] == []
    assert plan["rejected_jobs"][0]["reasons"] == reasons


def test_missing_run_step_verdict_is_not_read_as_hang_or_platform_event(
    collector: ModuleType,
) -> None:
    """无 verdict ≠ mutant 挂起：run step 缺结论且无任何平台证据时不得推断为失联或超时。"""
    job = _with_step(_platform_shutdown_job(), _RUN_STEP, None)
    record, reasons = _classify(collector, job, _clean_audit_line(collector), [])
    assert _PREREQUISITE_REASON not in reasons
    assert f"{_RUN_STEP} 不是取消" in reasons
    assert _NO_SHUTDOWN_REASON in reasons
    assert record is not None
    assert record["retryable"] is False
    assert record["timeout"] is False
    assert record["splittable"] is False


def test_job_at_timeout_without_timeout_annotation_is_not_split(collector: ModuleType) -> None:
    job = _platform_shutdown_job()
    job["started_at"] = _TIMEOUT_JOB_STARTED_AT
    job["completed_at"] = _TIMEOUT_JOB_COMPLETED_AT
    record, reasons = _classify(collector, job, _timeout_log(collector), [])
    assert _PREREQUISITE_REASON not in reasons
    assert _NO_TIMEOUT_REASON in reasons
    assert record is not None
    assert record["retryable"] is False
    assert record["splittable"] is False


def test_not_checked_mutants_are_rejected_as_incomplete(
    collector: ModuleType, merger: ModuleType
) -> None:
    """mutant 阶段大量 not checked（无 verdict）显式判为未完成，不得被读作挂起或被采用。"""
    context = _context(collector)
    result = {
        "results": [
            {
                "name": name,
                "source_path": context.baseline_by_name[name],
                "exit_code": None,
                "status": "not checked",
            }
            for name in _MUTANT_NAMES
        ]
    }
    with pytest.raises(merger.ValidationError, match=r"mutant 未完成: \S+ \(not checked\)"):
        merger.verify_result_entries(result, context, _SHARD_INDEX, _MUTANT_NAMES)


_ANNOTATION_REASON = "annotations 含其它 failure: "


def _timeout_job() -> dict[str, Any]:
    job = _platform_shutdown_job()
    job["started_at"] = _TIMEOUT_JOB_STARTED_AT
    job["completed_at"] = _TIMEOUT_JOB_COMPLETED_AT
    return job


def _non_platform_failure_annotation() -> dict[str, Any]:
    return {"annotation_level": "failure", "message": "Process completed with exit code 1"}


def _platform_annotations(collector: ModuleType) -> list[dict[str, Any]]:
    return [
        {"annotation_level": "failure", "message": collector.PLATFORM_SHUTDOWN_SIGNAL},
        {"annotation_level": "failure", "message": collector.PLATFORM_CANCELLED_MESSAGE},
    ]


def _has_annotation_reason(reasons: list[str]) -> bool:
    return any(
        reason.startswith(_ANNOTATION_REASON) and "Process completed with exit code 1" in reason
        for reason in reasons
    )


def test_b1_timeout_with_only_platform_timeout_annotation_still_splits(
    collector: ModuleType,
) -> None:
    record, reasons = _classify(
        collector, _timeout_job(), _timeout_log(collector), _timeout_annotations()
    )
    assert reasons == []
    assert record is not None
    assert record["reason"] == "job_timeout"
    assert record["splittable"] is True


def test_b2_timeout_with_non_platform_failure_annotation_is_rejected(
    collector: ModuleType,
) -> None:
    annotations = _timeout_annotations() + [_non_platform_failure_annotation()]
    record, reasons = _classify(collector, _timeout_job(), _timeout_log(collector), annotations)
    assert _has_annotation_reason(reasons)
    assert record is not None
    assert record["reason"] == "job_timeout"
    assert record["retryable"] is False
    assert record["splittable"] is False
    plan = _build_plan(collector, _timeout_job(), _timeout_log(collector), annotations)
    assert plan["valid"] is False
    assert plan["split_jobs"] == []
    assert plan["jobs"] == []


def test_b3_shutdown_with_only_platform_annotations_still_retries(
    collector: ModuleType,
) -> None:
    record, reasons = _classify(
        collector,
        _platform_shutdown_job(),
        _shutdown_log(collector),
        _platform_annotations(collector),
    )
    assert reasons == []
    assert record is not None
    assert record["reason"] == "platform_shutdown"
    assert record["retryable"] is True


def test_b4_shutdown_with_non_platform_failure_annotation_is_rejected(
    collector: ModuleType,
) -> None:
    annotations = [_non_platform_failure_annotation()]
    record, reasons = _classify(
        collector, _platform_shutdown_job(), _shutdown_log(collector), annotations
    )
    assert _has_annotation_reason(reasons)
    assert record is not None
    assert record["reason"] == "platform_shutdown"
    assert record["retryable"] is False
    plan = _build_plan(collector, _platform_shutdown_job(), _shutdown_log(collector), annotations)
    assert plan["valid"] is False
    assert plan["jobs"] == []


def test_b5_communication_loss_with_non_platform_failure_annotation_is_rejected(
    collector: ModuleType,
) -> None:
    job = _with_step(_platform_shutdown_job(), _RUN_STEP, None)
    annotations = _loss_annotations(collector) + [_non_platform_failure_annotation()]
    for log_text in (None, _clean_audit_line(collector)):
        record, reasons = _classify(collector, job, log_text, annotations)
        assert _has_annotation_reason(reasons)
        assert record is not None
        assert record["retryable"] is False


def test_b6_log_404_with_loss_annotation_and_failed_run_step_is_still_communication_loss(
    collector: ModuleType,
) -> None:
    """不可判定边界：日志 404 + 失联 annotation + run step failure，无其它证据时仍按失联放行。"""
    job = _with_step(_platform_shutdown_job(), _RUN_STEP, "failure")
    record, reasons = _classify(collector, job, None, _loss_annotations(collector))
    assert reasons == []
    assert record is not None
    assert record["reason"] == "platform_communication_loss"
    assert record["retryable"] is True
    assert record["log_available"] is False
