"""AI PR Review workflow 的配置与脱敏观测契约回归。"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import types
from collections.abc import AsyncIterator, Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
import yaml

_REPO_ROOT = Path(__file__).resolve().parents[3]
_WORKFLOW_PATH = _REPO_ROOT / ".github/workflows/ai-pr-review.yml"
_PR_AGENT_IMAGE = (
    "pragent/pr-agent@sha256:548e894a88071180832b2f4233f734d0acd0db1a879e2fcbaa70bac8b8372ebe"
)
_PREFIX = "AI_REVIEW_OBSERVABILITY "
_SCHEMA = "ars.ai_review.observability.v1"
_MAX_LINE_BYTES = 1024
_MAX_OUTPUT_TOKENS = 64000
_RECORD_KEYS = {
    "schema",
    "event",
    "attempt",
    "status",
    "finish_reason",
    "failure_kind",
    "usage",
    "requested_max_output_tokens",
    "duration_ms",
}
_USAGE_KEYS = {
    "prompt_tokens",
    "completion_tokens",
    "total_tokens",
    "reasoning_tokens",
    "cached_input_tokens",
}
_FINISH_VALUE = {
    None,
    "stop",
    "length",
    "content_filter",
    "tool_calls",
    "function_call",
    "cancelled",
    "other",
}
_FAILURE_VALUE = {
    None,
    "empty_length",
    "timeout",
    "rate_limit",
    "provider_error",
    "cancelled",
    "other",
}
_SENTINELS = (
    "secret-sentinel",
    "prompt-sentinel",
    "answer-sentinel",
    "header-sentinel",
    "error-sentinel",
    "hidden-sentinel",
    "url-sentinel",
)
_REAL_OS_WRITE = os.write


def _workflow_text() -> str:
    return _WORKFLOW_PATH.read_text(encoding="utf-8")


def _load_workflow() -> dict[str, Any]:
    workflow = yaml.load(_workflow_text(), Loader=yaml.BaseLoader)
    assert isinstance(workflow, dict)
    return workflow


def _run_pr_agent_step() -> dict[str, Any]:
    workflow = _load_workflow()
    steps = workflow["jobs"]["review"]["steps"]
    assert isinstance(steps, list)
    matching_steps = [step for step in steps if step.get("name") == "Run PR Agent"]
    assert len(matching_steps) == 1
    return matching_steps[0]


def _run_pr_agent_env() -> dict[str, str]:
    env = _run_pr_agent_step()["env"]
    assert isinstance(env, dict)
    return env


def _named_step(name: str) -> dict[str, Any]:
    steps = _load_workflow()["jobs"]["review"]["steps"]
    assert isinstance(steps, list)
    matches = [step for step in steps if step.get("name") == name]
    assert len(matches) == 1
    return matches[0]


def _hook_source() -> str:
    script = _named_step("Prepare AI Review observability hook")["run"]
    source = script.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    assert "litellm.acompletion" in source
    return source


def _fake_convert(response_object: dict[str, Any] | None = None, **kwargs: Any) -> Any:
    raw = response_object or {}
    raw_usage = raw.get("usage")
    usage = raw_usage or {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    choice = (raw.get("choices") or [{}])[0]
    return _response(choice.get("message", {}).get("content", ""), choice["finish_reason"], usage)


class _FakeStreamWrapper:
    def __init__(self, chunks: list[Any], synthetic_usage: Any = None) -> None:
        self.chunks = chunks
        self._chunks = iter(chunks)
        self._synthetic_usage = synthetic_usage
        self._done = False
        self.closed = False
        self.restored = False

    def __aiter__(self) -> AsyncIterator[Any]:
        return self

    async def __anext__(self) -> Any:
        try:
            return next(self._chunks)
        except StopIteration as error:
            if self._done or self._synthetic_usage is None:
                raise StopAsyncIteration from error
            self._done = True
            await self._finalize_completed_stream(cache_hit=False)
            return _chunk({"content": None}, usage=self._synthetic_usage)

    async def _finalize_completed_stream(self, cache_hit: bool = False) -> None:
        return None

    async def aclose(self) -> None:
        self.closed = True

    def _restore_consumer_correlation_context(self) -> None:
        self.restored = True


def _fake_modules(acompletion: Any) -> tuple[Any, dict[str, Any]]:
    stream_class = type("FakeStreamWrapper", (_FakeStreamWrapper,), {})
    utils: Any = types.ModuleType("litellm.utils")
    utils.convert_to_model_response_object = _fake_convert
    gpt: Any = types.ModuleType("litellm.llms.openai.chat.gpt_transformation")
    gpt.convert_to_model_response_object = _fake_convert
    openai_module: Any = types.ModuleType("litellm.llms.openai.openai")
    openai_module.convert_to_model_response_object = _fake_convert
    streaming: Any = types.ModuleType("litellm.litellm_core_utils.streaming_handler")
    streaming.CustomStreamWrapper = stream_class
    litellm: Any = types.ModuleType("litellm")
    litellm.acompletion = acompletion
    litellm.utils = utils
    litellm._stream_class = stream_class
    modules = {
        "litellm": litellm,
        "litellm.utils": utils,
        "litellm.llms.openai.openai": openai_module,
        "litellm.llms.openai.chat.gpt_transformation": gpt,
        "litellm.litellm_core_utils.streaming_handler": streaming,
    }
    return litellm, modules


@contextmanager
def _loaded_hook(
    acompletion: Any,
) -> Generator[tuple[dict[str, Any], Any, list[bytes]], None, None]:
    captured: list[bytes] = []
    litellm, modules = _fake_modules(acompletion)

    def capture_write(fd: int, data: bytes) -> int:
        if fd == 1:
            captured.append(bytes(data))
            return len(data)
        return _REAL_OS_WRITE(fd, data)

    namespace: dict[str, Any] = {"__name__": "ars_test_sitecustomize"}
    with patch.dict(sys.modules, modules), patch.object(os, "write", capture_write):
        exec(compile(_hook_source(), "<sitecustomize.py>", "exec"), namespace)
        yield namespace, litellm, captured


def _records(captured: list[bytes]) -> list[dict[str, Any]]:
    records = []
    for raw in captured:
        assert raw.startswith(_PREFIX.encode("ascii"))
        assert raw.endswith(b"\n") and raw.count(b"\n") == 1 and len(raw) <= _MAX_LINE_BYTES
        record = json.loads(raw.removeprefix(_PREFIX.encode("ascii")))
        assert set(record) == _RECORD_KEYS and set(record["usage"]) == _USAGE_KEYS
        assert record["schema"] == _SCHEMA and record["event"] == "provider_attempt"
        assert record["status"] in {"success", "failure"}
        assert record["finish_reason"] in _FINISH_VALUE and record["failure_kind"] in _FAILURE_VALUE
        assert type(record["attempt"]) is int and record["attempt"] >= 1
        assert type(record["duration_ms"]) is int and record["duration_ms"] >= 0
        max_output = record["requested_max_output_tokens"]
        assert max_output is None or (type(max_output) is int and max_output > 0)
        assert all(
            type(value) is int and value >= 0
            for value in record["usage"].values()
            if value is not None
        )
        records.append(record)
    assert len(captured) == len(records)
    for sentinel in _SENTINELS:
        assert sentinel.encode("ascii") not in b"".join(captured)
    return records


def _chunk(delta: dict[str, Any], finish: str | None = None, usage: Any = None) -> Any:
    choice = types.SimpleNamespace(delta=types.SimpleNamespace(**delta), finish_reason=finish)
    return types.SimpleNamespace(
        choices=[choice], usage=usage, _hidden_params={"hidden-sentinel": "x"}
    )


def _response(content: str, finish: str, usage: Any = None) -> Any:
    choice = types.SimpleNamespace(
        message=types.SimpleNamespace(content=content), finish_reason=finish
    )
    return types.SimpleNamespace(choices=[choice], usage=usage, debug="hidden-sentinel")


def test_length_same_model_retry_is_explicitly_enabled() -> None:
    env = _run_pr_agent_env()

    assert env.get("config.retry_same_model_on_length") == "true", (
        "Run PR Agent 必须显式配置 config.retry_same_model_on_length: 'true'"
    )


def test_retry_count_is_explicitly_bounded() -> None:
    env = _run_pr_agent_env()

    assert env.get("config.num_retries") == "4", "Run PR Agent 必须显式固定 config.num_retries: '4'"


def test_max_output_token_uses_singular_secret_with_safe_default() -> None:
    env = _run_pr_agent_env()

    # `||` supplies 64000 only when the secret is unset/empty. Non-empty values are
    # passed to the fixed image, whose normalization is recorded in container evidence.
    assert env.get("config.max_output_tokens") == (
        "${{ secrets.AI_REVIEW_MAX_OUTPUT_TOKEN || '64000' }}"
    )


def test_legacy_plural_max_output_variable_is_removed() -> None:
    workflow_text = _workflow_text()

    assert "AI_REVIEW_MAX_OUTPUT_TOKENS" not in workflow_text
    assert "AI_REVIEW_MAX_OUTPUT_TOKEN" in workflow_text


def test_reasoning_effort_uses_verified_v050_config_key() -> None:
    env = _run_pr_agent_env()
    workflow_text = _workflow_text()

    # Empty values fall back to the v0.50.0 default here; other values are validated
    # or normalized only by the fixed PR-Agent image, not by local workflow logic.
    assert env.get("config.reasoning_effort") == (
        "${{ vars.AI_REVIEW_REASONING_EFFORT || 'medium' }}"
    )
    assert "config.model_effort" not in workflow_text
    assert "reviewer.effort" not in workflow_text
    assert "secrets.AI_REVIEW_REASONING_EFFORT" not in workflow_text
    assert "config.reasoning_effort" in _named_step("Run PR Agent")["run"]


def test_secret_is_referenced_only_by_name_without_value_extraction() -> None:
    workflow_text = _workflow_text()
    lowered = workflow_text.lower()

    assert workflow_text.count("secrets.AI_REVIEW_MAX_OUTPUT_TOKEN") == 1
    assert "gh secret" not in lowered
    assert "printenv" not in lowered
    assert "env |" not in lowered


def test_existing_review_semantics_are_preserved() -> None:
    env = _run_pr_agent_env()
    expected = {
        "litellm.custom_llm_provider": "openai",
        "litellm.force_streaming_custom_llm_provider": "openai",
        "litellm.force_streaming_api_base_substrings": (
            "[${{ toJSON(secrets.AI_REVIEW_BASE_URL || 'https://api.openai.com/v1') }}]"
        ),
        "config.model": "${{ secrets.AI_REVIEW_MODEL || 'gpt-6-astra' }}",
        "config.ai_timeout": "${{ vars.AI_REVIEW_MODEL_TIMEOUT_SECONDS || '3600' }}",
        "config.retry_same_model_on_timeout": "false",
        "config.custom_model_max_tokens": (
            "${{ secrets.AI_REVIEW_MAX_INPUT_TOKENS || '1000000' }}"
        ),
        "config.max_model_tokens": "${{ secrets.AI_REVIEW_PROMPT_TOKEN_BUDGET || '100000' }}",
        "config.max_output_tokens": ("${{ secrets.AI_REVIEW_MAX_OUTPUT_TOKEN || '64000' }}"),
        "config.reasoning_effort": ("${{ vars.AI_REVIEW_REASONING_EFFORT || 'medium' }}"),
        "config.fallback_models": "[]",
        "config.enable_auto_approval": "false",
        "github_action_config.pr_actions": (
            '["opened","reopened","synchronize","ready_for_review"]'
        ),
        "github_action_config.auto_review": "true",
        "github_action_config.auto_describe": "false",
        "github_action_config.auto_improve": "false",
        "pr_reviewer.persistent_comment": "true",
        "pr_reviewer.require_tests_review": "true",
        "pr_reviewer.require_security_review": "true",
    }

    assert {key: env.get(key) for key in expected} == expected
    assert "config.log_level" not in env and "log_level" not in env


def test_trigger_and_fixed_image_contract_are_preserved() -> None:
    workflow = _load_workflow()
    step = _run_pr_agent_step()

    assert workflow["on"] == {
        "pull_request_target": {"types": ["opened", "reopened", "synchronize", "ready_for_review"]},
        "issue_comment": {"types": ["created"]},
    }
    assert workflow["permissions"] == {
        "contents": "read",
        "issues": "write",
        "pull-requests": "write",
    }
    assert workflow["env"]["PR_AGENT_IMAGE"] == _PR_AGENT_IMAGE
    assert "uses" not in step and '"$PR_AGENT_IMAGE"' in step["run"]


def test_observability_hook_is_trusted_read_only_and_fail_closed() -> None:
    steps = _load_workflow()["jobs"]["review"]["steps"]
    names = [step.get("name") for step in steps]
    prepare, verify, run, cleanup = (
        "Prepare AI Review observability hook",
        "Verify AI Review observability hook",
        "Run PR Agent",
        "Clean up AI Review observability hook",
    )
    assert names.index(prepare) < names.index(verify) < names.index(run) < names.index(cleanup)
    assert all(not str(step.get("uses", "")).startswith("actions/checkout@") for step in steps)
    prepare_script, verify_script = _named_step(prepare)["run"], _named_step(verify)["run"]
    run_script, cleanup_step = _named_step(run)["run"], _named_step(cleanup)
    assert "sitecustomize.py" in prepare_script and "chmod 0444" in prepare_script
    assert "--network none" in verify_script and "--read-only" in verify_script
    assert "_ars_ai_review_observability_wrapped" in verify_script
    assert "--env GITHUB_ACTIONS=true" in run_script
    assert (
        "dst=/opt/ars-observability,readonly" in verify_script
        and "dst=/opt/ars-observability,readonly" in run_script
    )
    assert all(
        "PYTHONPATH=/opt/ars-observability:/app" in script for script in (verify_script, run_script)
    )
    assert cleanup_step["if"] == "always()" and 'rm -rf -- "$HOOK_DIR"' in cleanup_step["run"]


def test_streaming_empty_length_emits_before_close_without_leaking_content() -> None:
    chunks = [
        _chunk({"content": None, "reasoning_content": "answer-sentinel hidden"}),
        _chunk(
            {"content": None},
            "length",
            {
                "prompt_tokens": 100,
                "completion_tokens": 64000,
                "total_tokens": 64100,
                "completion_tokens_details": {
                    "reasoning_tokens": 64000,
                    "debug": "hidden-sentinel",
                },
                "leak": "hidden-sentinel",
            },
        ),
    ]
    holder: dict[str, Any] = {}

    async def fake_acompletion(*args: Any, **kwargs: Any) -> Any:
        return holder["stream"]

    with _loaded_hook(fake_acompletion) as (_, litellm, captured):
        stream = litellm._stream_class(chunks)
        holder["stream"] = stream

        async def consume() -> list[Any]:
            observed = await litellm.acompletion(
                api_key="secret-sentinel",
                messages=[{"content": "prompt-sentinel"}],
                api_base="https://url-sentinel.invalid/v1",
                extra_headers={"Authorization": "Bearer header-sentinel"},
                max_completion_tokens=_MAX_OUTPUT_TOKENS,
                stream=True,
            )
            received = [chunk async for chunk in observed]
            await observed.aclose()
            restore = getattr(type(observed), "_restore_consumer_correlation_context", None)
            assert callable(restore)
            restore(observed)
            return received

        received = asyncio.run(consume())

    assert all(actual is expected for actual, expected in zip(received, chunks, strict=True))
    assert stream.closed is True
    assert stream.restored is True
    record = _records(captured)[0]
    assert (record["status"], record["finish_reason"], record["failure_kind"]) == (
        "failure",
        "length",
        "empty_length",
    )
    assert record["usage"] == {
        "prompt_tokens": 100,
        "completion_tokens": 64000,
        "total_tokens": 64100,
        "reasoning_tokens": 64000,
        "cached_input_tokens": None,
    }
    assert record["requested_max_output_tokens"] == _MAX_OUTPUT_TOKENS


def test_non_streaming_success_whitelists_usage_and_preserves_missing_values() -> None:
    responses = iter(
        [
            _response(
                "answer-sentinel",
                "stop",
                {
                    "prompt_tokens": 12,
                    "completion_tokens": 3,
                    "total_tokens": 15,
                    "prompt_tokens_details": {"cached_tokens": 4, "debug": "hidden-sentinel"},
                },
            ),
            _response("ok", "provider-specific-extension"),
        ]
    )
    expected = [next(responses), next(responses)]
    calls = iter(expected)

    async def fake_acompletion(*args: Any, **kwargs: Any) -> Any:
        return next(calls)

    with _loaded_hook(fake_acompletion) as (_, litellm, captured):
        first = asyncio.run(
            litellm.acompletion(api_key="secret-sentinel", max_completion_tokens=_MAX_OUTPUT_TOKENS)
        )
        second = asyncio.run(litellm.acompletion(api_key="secret-sentinel"))

    assert first is expected[0] and second is expected[1]
    first_record, second_record = _records(captured)
    assert first_record["status"] == "success" and first_record["finish_reason"] == "stop"
    assert first_record["usage"] == {
        "prompt_tokens": 12,
        "completion_tokens": 3,
        "total_tokens": 15,
        "reasoning_tokens": None,
        "cached_input_tokens": 4,
    }
    assert first_record["requested_max_output_tokens"] == _MAX_OUTPUT_TOKENS
    assert (
        second_record["finish_reason"] == "other"
        and second_record["requested_max_output_tokens"] is None
    )
    assert set(second_record["usage"].values()) == {None}


def test_synthesized_non_streaming_usage_is_reported_as_missing() -> None:
    raw = {"choices": [{"message": {"content": "answer-sentinel"}, "finish_reason": "stop"}]}
    holder: dict[str, Any] = {}

    async def fake_acompletion(*args: Any, **kwargs: Any) -> Any:
        converter = holder["litellm"].utils.convert_to_model_response_object
        return converter(response_object=raw)

    with _loaded_hook(fake_acompletion) as (_, litellm, captured):
        holder["litellm"] = litellm
        response = asyncio.run(litellm.acompletion(api_key="secret-sentinel"))

    assert response.usage["total_tokens"] == 0
    assert set(_records(captured)[0]["usage"].values()) == {None}


def test_synthesized_streaming_usage_is_reported_as_missing() -> None:
    chunks = [_chunk({"content": "answer-sentinel"}), _chunk({}, "stop")]
    synthesized = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    holder: dict[str, Any] = {}

    async def fake_acompletion(*args: Any, **kwargs: Any) -> Any:
        return holder["litellm"]._stream_class(chunks, synthesized)

    with _loaded_hook(fake_acompletion) as (_, litellm, captured):
        holder["litellm"] = litellm

        async def consume() -> list[Any]:
            observed = await litellm.acompletion(api_key="secret-sentinel", stream=True)
            received = [chunk async for chunk in observed]
            await observed.aclose()
            return received

        received = asyncio.run(consume())

    assert len(received) == len(chunks) + 1 and received[-1].usage == synthesized
    assert set(_records(captured)[0]["usage"].values()) == {None}


class _RateLimitError(Exception):
    pass


@pytest.mark.parametrize(
    ("error_type", "expected_kind"),
    [
        (TimeoutError, "timeout"),
        (_RateLimitError, "rate_limit"),
        (ConnectionError, "provider_error"),
        (ValueError, "other"),
        (asyncio.CancelledError, "cancelled"),
    ],
)
def test_provider_exception_is_classified_and_reraised(
    error_type: type[BaseException], expected_kind: str
) -> None:
    error = error_type("error-sentinel https://url-sentinel.invalid")

    async def fake_acompletion(*args: Any, **kwargs: Any) -> Any:
        raise error

    with (
        _loaded_hook(fake_acompletion) as (_, litellm, captured),
        pytest.raises(error_type) as caught,
    ):
        asyncio.run(litellm.acompletion(api_key="secret-sentinel", max_tokens=_MAX_OUTPUT_TOKENS))
    assert caught.value is error
    record = _records(captured)[0]
    assert record["status"] == "failure" and record["failure_kind"] == expected_kind
    assert (
        record["finish_reason"] is None
        and record["requested_max_output_tokens"] == _MAX_OUTPUT_TOKENS
    )


def test_runtime_emit_failure_does_not_replace_provider_response() -> None:
    response = _response("answer-sentinel", "stop")

    async def fake_acompletion(*args: Any, **kwargs: Any) -> Any:
        return response

    with (
        _loaded_hook(fake_acompletion) as (_, litellm, captured),
        patch.object(os, "write", side_effect=OSError("error-sentinel")),
    ):
        actual = asyncio.run(litellm.acompletion(api_key="secret-sentinel"))
    assert actual is response and captured == []


def test_origin_callback_failure_does_not_replace_provider_response() -> None:
    class BadUsage:
        @property
        def usage(self) -> Any:
            raise RuntimeError("error-sentinel")

    holder: dict[str, Any] = {}
    expected = _response("answer-sentinel", "stop", {"total_tokens": 0})

    def safe_convert(response_object: Any = None, **kwargs: Any) -> Any:
        return expected

    async def fake_acompletion(*args: Any, **kwargs: Any) -> Any:
        converter = holder["litellm"].utils.convert_to_model_response_object
        return converter(response_object=BadUsage())

    with (
        patch.object(sys.modules[__name__], "_fake_convert", safe_convert),
        _loaded_hook(fake_acompletion) as (_, litellm, captured),
    ):
        holder["litellm"] = litellm
        actual = asyncio.run(litellm.acompletion(api_key="secret-sentinel"))
    assert actual is expected and _records(captured)[0]["status"] == "success"


def test_hook_registration_fails_closed_when_litellm_interface_is_missing() -> None:
    with (
        patch.dict(sys.modules, {"litellm": types.SimpleNamespace(acompletion=None)}),
        pytest.raises(RuntimeError, match="acompletion"),
    ):
        exec(
            compile(_hook_source(), "<sitecustomize.py>", "exec"),
            {"__name__": "ars_test_sitecustomize"},
        )
