"""AI PR Review workflow 与默认分支本地配置契约回归。"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
import types
import unittest
from collections.abc import AsyncIterator, Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
import yaml

_REPO_ROOT = Path(__file__).resolve().parents[3]
_WORKFLOW_PATH = _REPO_ROOT / ".github/workflows/ai-pr-review.yml"
_CONFIG_PATH = _REPO_ROOT / ".pr_agent.toml"
_PR_AGENT_IMAGE = (
    "pragent/pr-agent@sha256:548e894a88071180832b2f4233f734d0acd0db1a879e2fcbaa70bac8b8372ebe"
)
_ALLOWED_REPOSITORY_SECRETS = {"OPENAI_API_KEY", "AI_REVIEW_BASE_URL"}
_EXPECTED_LOCAL_CONFIG = {
    "config": {
        "model": "openai/gpt-6-astra",
        "custom_model_max_tokens": 1000000,
        "max_model_tokens": 1000000,
        "max_output_tokens": 384000,
        "ai_timeout": 3600,
        "retry_same_model_on_timeout": False,
        "retry_same_model_on_length": True,
        "num_retries": 4,
    },
    "litellm": {
        "custom_llm_provider": "openai",
        "force_streaming_custom_llm_provider": "openai",
    },
}
_FORCE_STREAMING_ENV = "LITELLM__FORCE_STREAMING_API_BASE_SUBSTRINGS"
_EXPECTED_FORCE_STREAMING_SUBSTRINGS = (
    "[${{ toJSON(secrets.AI_REVIEW_BASE_URL || 'https://api.openai.com/v1') }}]"
)
_DUMMY_OPENAI_BASE = "dummy-openai-base-sentinel"
_EXPECTED_PR_AGENT_ENV = {
    "OPENAI_KEY": "${{ secrets.OPENAI_API_KEY }}",
    "OPENAI__API_BASE": ("${{ secrets.AI_REVIEW_BASE_URL || 'https://api.openai.com/v1' }}"),
    _FORCE_STREAMING_ENV: _EXPECTED_FORCE_STREAMING_SUBSTRINGS,
    "GITHUB_TOKEN": "${{ github.token }}",
    "github_action_config.auto_review": "true",
    "github_action_config.auto_describe": "false",
    "github_action_config.auto_improve": "false",
    "github_action_config.handle_push_trigger": "true",
    "github_action_config.push_commands": '["/review"]',
}
_EXPECTED_IMAGE_DEFAULTS: dict[str, Any] = {
    "config.ai_timeout": 120,
    "config.retry_same_model_on_timeout": True,
    "config.retry_same_model_on_length": False,
    "config.num_retries": 4,
    "config.fallback_models": ["gpt-6-luna"],
    "config.reasoning_effort": "medium",
    "config.enable_auto_approval": False,
    "litellm.custom_llm_provider": "",
    "litellm.force_streaming_custom_llm_provider": "",
    "litellm.force_streaming_api_base_substrings": [],
    "pr_reviewer.persistent_comment": True,
    "pr_reviewer.require_tests_review": True,
    "pr_reviewer.require_security_review": True,
}
_IMAGE_LOADER_SCRIPT = r"""
import json

from pr_agent.config_loader import get_settings
from pr_agent.git_providers.git_provider import get_config_branch
from pr_agent.git_providers.utils import _apply_repo_settings_file, _reapply_env_overrides

KEYS = [
    "config.model",
    "config.custom_model_max_tokens",
    "config.max_model_tokens",
    "config.max_output_tokens",
    "config.ai_timeout",
    "config.retry_same_model_on_timeout",
    "config.retry_same_model_on_length",
    "config.num_retries",
    "config.fallback_models",
    "config.reasoning_effort",
    "config.enable_auto_approval",
    "litellm.custom_llm_provider",
    "litellm.force_streaming_custom_llm_provider",
    "litellm.force_streaming_api_base_substrings",
    "pr_reviewer.persistent_comment",
    "pr_reviewer.require_tests_review",
    "pr_reviewer.require_security_review",
    "github_action_config.auto_review",
    "github_action_config.auto_describe",
    "github_action_config.auto_improve",
    "github_action_config.handle_push_trigger",
    "github_action_config.push_commands",
    "openai.api_base",
]


def snapshot():
    settings = get_settings()
    return {key: settings.get(key.upper(), "__UNSET__") for key in KEYS}


branch = get_config_branch()
before = snapshot()
_apply_repo_settings_file("/workspace/.pr_agent.toml")
_reapply_env_overrides()
after = snapshot()
print("PR_AGENT_RESULT=" + json.dumps({"branch": branch, "before": before, "after": after}))
"""
_REQUEST_MAPPING_IMAGE_SCRIPT = r"""
import asyncio
import json

from pr_agent.algo.ai_handlers.litellm_ai_handler import LiteLLMAIHandler
from pr_agent.algo.token_budget import AttemptTokenBudget
from pr_agent.config_loader import get_settings
from pr_agent.git_providers.utils import _apply_repo_settings_file

_apply_repo_settings_file("/workspace/.pr_agent.toml")
handler = LiteLLMAIHandler()
captured = {}


class _CapturedRequest(BaseException):
    pass


async def _capture_completion(**kwargs):
    captured.update(kwargs)
    raise _CapturedRequest


handler._get_completion = _capture_completion
try:
    asyncio.run(handler.chat_completion("openai/gpt-6-astra", "system", "user"))
except _CapturedRequest:
    pass

budget = AttemptTokenBudget.for_attempt(
    "openai/gpt-6-astra",
    token_handler=None,
    output_token_reserve=handler.get_output_token_reserve,
)
print(
    "REQUEST_MAPPING_RESULT="
    + json.dumps(
        {
            "config_max_output_tokens": get_settings().config.max_output_tokens,
            "configured_max_output_tokens": handler._configured_max_output_tokens(),
            "resolved_output_token_limit": handler._resolve_output_token_limit("gpt-6-astra", None),
            "output_token_limit_param": handler._output_token_limit_param("gpt-6-astra", "openai"),
            "request_max_completion_tokens": captured.get("max_completion_tokens"),
            "request_has_max_tokens": "max_tokens" in captured,
            "request_has_max_output_tokens": "max_output_tokens" in captured,
            "output_token_reserve": handler.get_output_token_reserve("openai/gpt-6-astra", 128000),
            "context_window": budget.context_window,
            "available_tokens": budget.available_tokens(128000, prompt_tokens=1),
        },
        sort_keys=True,
    )
)
"""
_FAKE_GH_SCRIPT = r"""#!/usr/bin/env python3
import base64
import json
import os
import sys

args = sys.argv[1:]
with open(os.environ["FAKE_GH_CALLS"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps(args) + "\n")

repository = os.environ["REPOSITORY"]
default_branch_url = f"repos/{repository}"
contents_url = (
    f"repos/{repository}/contents/.pr_agent.toml?ref={os.environ['FAKE_GH_ENCODED_BRANCH']}"
)

if args[:2] == ["api", default_branch_url]:
    mode = os.environ["FAKE_GH_DEFAULT_MODE"]
    if mode == "fail":
        sys.stderr.write("default branch API failed\n")
        raise SystemExit(1)
    if mode == "empty":
        raise SystemExit(0)
    if mode == "ok":
        print(os.environ["FAKE_GH_DEFAULT_BRANCH"])
        raise SystemExit(0)
    raise SystemExit(64)

if args[:2] == ["api", contents_url]:
    mode = os.environ["FAKE_GH_CONTENTS_MODE"]
    if mode == "fail":
        sys.stderr.write("contents API failed\n")
        raise SystemExit(1)
    if mode == "not_found":
        sys.stderr.write("gh: Not Found (HTTP 404)\n")
        raise SystemExit(22)
    if mode == "wrong_encoding":
        print(json.dumps({"encoding": "utf-8", "content": "ignored"}))
        raise SystemExit(0)
    if mode == "non_string_content":
        print(json.dumps({"encoding": "base64", "content": 123}))
        raise SystemExit(0)
    if mode == "invalid_base64":
        print(json.dumps({"encoding": "base64", "content": "A"}))
        raise SystemExit(0)
    if mode == "empty":
        print(json.dumps({"encoding": "base64", "content": ""}))
        raise SystemExit(0)
    if mode == "ok":
        content = base64.b64encode(os.environ["FAKE_GH_CONFIG_TEXT"].encode()).decode()
        print(json.dumps({"encoding": "base64", "content": content}))
        raise SystemExit(0)
    raise SystemExit(64)

sys.stderr.write(f"unexpected gh call: {args!r}\n")
raise SystemExit(64)
"""


def _workflow_text() -> str:
    return _WORKFLOW_PATH.read_text(encoding="utf-8")


def _load_workflow() -> dict[str, Any]:
    workflow = yaml.load(_workflow_text(), Loader=yaml.BaseLoader)
    assert isinstance(workflow, dict)
    return workflow


def _workflow_step(name: str) -> dict[str, Any]:
    steps = _load_workflow()["jobs"]["review"]["steps"]
    assert isinstance(steps, list)
    matching_steps = [step for step in steps if step.get("name") == name]
    assert len(matching_steps) == 1
    return matching_steps[0]


def _run_pr_agent_env() -> dict[str, str]:
    env = _workflow_step("Run PR Agent")["env"]
    assert isinstance(env, dict)
    return env


def _load_local_config() -> dict[str, Any]:
    return tomllib.loads(_CONFIG_PATH.read_text(encoding="utf-8"))


def _docker_server_available() -> bool:
    if shutil.which("docker") is None:
        return False
    completed = subprocess.run(
        ["docker", "info", "--format", "{{.ServerVersion}}"],
        capture_output=True,
        check=False,
        text=True,
        timeout=15,
    )
    return completed.returncode == 0


def _load_with_fixed_pr_agent_image(env: dict[str, str]) -> dict[str, Any]:
    assert _CONFIG_PATH.is_file(), ".pr_agent.toml 必须位于仓库根目录"
    command = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--entrypoint",
        "/app/.venv/bin/python",
        "-v",
        f"{_CONFIG_PATH.resolve()}:/workspace/.pr_agent.toml:ro",
    ]
    for key, value in env.items():
        command.extend(["-e", f"{key}={value}"])
    command.extend([_PR_AGENT_IMAGE, "-c", _IMAGE_LOADER_SCRIPT])
    completed = subprocess.run(
        command,
        capture_output=True,
        check=False,
        text=True,
        timeout=300,
    )
    assert completed.returncode == 0, (
        f"固定 PR-Agent 镜像加载失败: stdout={completed.stdout!r}, stderr={completed.stderr!r}"
    )
    result_lines = [
        line.removeprefix("PR_AGENT_RESULT=")
        for line in completed.stdout.splitlines()
        if line.startswith("PR_AGENT_RESULT=")
    ]
    assert len(result_lines) == 1
    result = json.loads(result_lines[0])
    assert isinstance(result, dict)
    return result


def _load_request_mapping_from_fixed_image(env: dict[str, str]) -> dict[str, Any]:
    assert _CONFIG_PATH.is_file(), ".pr_agent.toml 必须位于仓库根目录"
    command = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--entrypoint",
        "/app/.venv/bin/python",
        "-v",
        f"{_CONFIG_PATH.resolve()}:/workspace/.pr_agent.toml:ro",
    ]
    for key, value in env.items():
        command.extend(["-e", f"{key}={value}"])
    command.extend([_PR_AGENT_IMAGE, "-c", _REQUEST_MAPPING_IMAGE_SCRIPT])
    completed = subprocess.run(
        command,
        capture_output=True,
        check=False,
        text=True,
        timeout=300,
    )
    assert completed.returncode == 0, (
        f"固定 PR-Agent 请求映射探针失败: stdout={completed.stdout!r}, stderr={completed.stderr!r}"
    )
    result_lines = [
        line.removeprefix("REQUEST_MAPPING_RESULT=")
        for line in completed.stdout.splitlines()
        if line.startswith("REQUEST_MAPPING_RESULT=")
    ]
    assert len(result_lines) == 1
    result = json.loads(result_lines[0])
    assert isinstance(result, dict)
    return result


def _config_text(**overrides: str) -> str:
    values = {
        "model": '"openai/gpt-6-astra"',
        "custom_model_max_tokens": "1000000",
        "max_model_tokens": "1000000",
        "max_output_tokens": "384000",
        "ai_timeout": "3600",
        "retry_same_model_on_timeout": "false",
        "retry_same_model_on_length": "true",
        "num_retries": "4",
    }
    values.update(overrides)
    body = "\n".join(f"{key} = {value}" for key, value in values.items())
    return (
        f"[config]\n{body}\n\n"
        "[litellm]\n"
        'custom_llm_provider = "openai"\n'
        'force_streaming_custom_llm_provider = "openai"\n'
    )


def _run_preflight_shell(
    tmp_path: Path,
    config_text: str,
    *,
    default_mode: str = "ok",
    contents_mode: str = "ok",
) -> tuple[subprocess.CompletedProcess[str], list[list[str]], Path]:
    preflight_step = _workflow_step("Verify default-branch PR-Agent configuration")
    preflight_script = preflight_step["run"]
    assert isinstance(preflight_script, str)
    bash = shutil.which("bash")
    assert bash is not None

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_gh = bin_dir / "gh"
    fake_gh.write_text(_FAKE_GH_SCRIPT, encoding="utf-8")
    fake_gh.chmod(0o755)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    calls_file = tmp_path / "gh-calls.jsonl"
    env = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
        "GH_TOKEN": "test-token",
        "REPOSITORY": "acme/demo",
        "TMPDIR": f"{scratch}{os.sep}",
        "FAKE_GH_CALLS": str(calls_file),
        "FAKE_GH_DEFAULT_MODE": default_mode,
        "FAKE_GH_DEFAULT_BRANCH": "release/default",
        "FAKE_GH_ENCODED_BRANCH": "release%2Fdefault",
        "FAKE_GH_CONTENTS_MODE": contents_mode,
        "FAKE_GH_CONFIG_TEXT": config_text,
    }
    completed = subprocess.run(
        [bash, "-c", preflight_script],
        capture_output=True,
        check=False,
        env=env,
        text=True,
        timeout=30,
    )
    calls = (
        [json.loads(line) for line in calls_file.read_text(encoding="utf-8").splitlines()]
        if calls_file.exists()
        else []
    )
    return completed, calls, scratch


def _assert_preflight_rejected(
    tmp_path: Path,
    config_text: str,
    *,
    default_mode: str = "ok",
    contents_mode: str = "ok",
) -> subprocess.CompletedProcess[str]:
    completed, calls, scratch = _run_preflight_shell(
        tmp_path,
        config_text,
        default_mode=default_mode,
        contents_mode=contents_mode,
    )

    assert completed.returncode != 0
    assert list(scratch.iterdir()) == []
    expected_calls = 1 if default_mode in {"fail", "empty"} else 2
    assert len(calls) == expected_calls
    return completed


def test_local_config_contains_only_the_required_overrides() -> None:
    assert _load_local_config() == _EXPECTED_LOCAL_CONFIG


def test_local_config_excludes_credentials_and_provider_endpoint() -> None:
    lowered = _CONFIG_PATH.read_text(encoding="utf-8").lower()

    for forbidden in (
        "http://",
        "https://",
        "api_key",
        "apikey",
        "base_url",
        "openai_key",
        "github_token",
        "secret",
    ):
        assert forbidden not in lowered


def test_workflow_uses_only_the_two_allowed_repository_secrets() -> None:
    secret_names = set(re.findall(r"\bsecrets\.([A-Za-z_][A-Za-z0-9_]*)", _workflow_text()))

    assert secret_names == _ALLOWED_REPOSITORY_SECRETS
    assert "github.token" in _workflow_text()


def test_workflow_has_no_actions_variables_or_removed_ai_review_settings() -> None:
    workflow_text = _workflow_text()

    assert "vars." not in workflow_text
    ai_review_names = set(re.findall(r"\bAI_REVIEW_[A-Z0-9_]+\b", workflow_text))
    assert ai_review_names - {"AI_REVIEW_OBSERVABILITY"} == {"AI_REVIEW_BASE_URL"}
    assert not any(
        key.startswith(("config.", "litellm.", "pr_reviewer.")) for key in _run_pr_agent_env()
    )


def test_workflow_keeps_only_allowed_pr_agent_run_controls() -> None:
    assert _run_pr_agent_env() == _EXPECTED_PR_AGENT_ENV


def test_force_streaming_substring_is_derived_at_runtime_without_local_secret_data() -> None:
    assert _run_pr_agent_env()[_FORCE_STREAMING_ENV] == _EXPECTED_FORCE_STREAMING_SUBSTRINGS
    config_text = _CONFIG_PATH.read_text(encoding="utf-8")
    assert "force_streaming_api_base_substrings" not in config_text
    assert "AI_REVIEW_BASE_URL" not in config_text


def test_config_is_loaded_from_the_trusted_default_branch() -> None:
    workflow_text = _workflow_text()

    assert "PR_AGENT_CONFIG_BRANCH" not in workflow_text
    assert "--config-branch" not in workflow_text
    assert "GITHUB_HEAD_REF" not in workflow_text
    assert "github.head_ref" not in workflow_text
    assert "github.event.pull_request.head.ref" not in workflow_text


def test_trigger_permissions_and_read_only_boundary_are_preserved() -> None:
    workflow = _load_workflow()
    job = workflow["jobs"]["review"]
    steps = job["steps"]
    run_step = _workflow_step("Run PR Agent")
    check_step = _workflow_step("Check AI Review configuration")
    permission_step = _workflow_step("Check issue comment author permission")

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
    assert "uses" not in run_step
    assert '"$PR_AGENT_IMAGE"' in run_step["run"]
    assert "timeout-minutes" not in job
    assert "continue-on-error" not in run_step
    assert all("checkout" not in str(step.get("uses", "")) for step in steps)
    assert "GITHUB_ACTIONS" not in run_step["env"]
    assert "--env GITHUB_ACTIONS=true" in run_step["run"]
    assert check_step["env"] == {"HAS_OPENAI_API_KEY": "${{ secrets.OPENAI_API_KEY != '' }}"}
    assert permission_step["env"]["GH_TOKEN"] == "${{ github.token }}"
    assert "github.event.sender.type != 'Bot'" in job["if"]
    assert "github.event.pull_request.draft == false" in job["if"]
    assert "github.event.pull_request.head.repo.full_name == github.repository" in job["if"]
    assert "github.event.issue.pull_request" in job["if"]
    assert "github.event.comment.author_association == 'OWNER'" in job["if"]
    assert "github.event.comment.author_association == 'MEMBER'" in job["if"]
    assert "github.event.comment.author_association == 'COLLABORATOR'" in job["if"]
    assert "admin|maintain|write" in permission_step["run"]
    assert "collaborators/$encoded_author/permission" in permission_step["run"]


def test_default_branch_configuration_preflight_fails_closed() -> None:
    workflow = _load_workflow()
    steps = workflow["jobs"]["review"]["steps"]
    step_names = [step.get("name") for step in steps]
    preflight_step = _workflow_step("Verify default-branch PR-Agent configuration")
    run_step = _workflow_step("Run PR Agent")
    preflight_run = preflight_step["run"]

    preflight_index = step_names.index("Verify default-branch PR-Agent configuration")
    prepare_index = step_names.index("Prepare AI Review observability hook")
    verify_index = step_names.index("Verify AI Review observability hook")
    run_index = step_names.index("Run PR Agent")
    assert preflight_index < prepare_index < verify_index < run_index
    assert preflight_step["if"].strip() == run_step["if"].strip()
    assert "continue-on-error" not in preflight_step
    assert "continue-on-error" not in run_step
    for status_override in ("always()", "failure()", "cancelled()"):
        assert status_override not in run_step["if"]
    assert preflight_step["env"] == {
        "GH_TOKEN": "${{ github.token }}",
        "REPOSITORY": "${{ github.repository }}",
    }
    assert "secrets." not in str(preflight_step)
    assert 'gh api "repos/$REPOSITORY" --jq .default_branch' in preflight_run
    assert "contents/.pr_agent.toml?ref=$encoded_branch" in preflight_run
    assert "exit 1" in preflight_run
    assert "tomllib.loads" in preflight_run
    for key in (
        "custom_model_max_tokens",
        "max_model_tokens",
        "max_output_tokens",
        "ai_timeout",
        "retry_same_model_on_timeout",
        "retry_same_model_on_length",
        "num_retries",
        "custom_llm_provider",
        "force_streaming_custom_llm_provider",
    ):
        assert key in preflight_run


def test_preflight_accepts_valid_default_branch_config(tmp_path: Path) -> None:
    completed, calls, scratch = _run_preflight_shell(
        tmp_path,
        _CONFIG_PATH.read_text(encoding="utf-8"),
    )

    assert completed.returncode == 0, completed.stderr
    assert calls == [
        ["api", "repos/acme/demo", "--jq", ".default_branch"],
        ["api", "repos/acme/demo/contents/.pr_agent.toml?ref=release%2Fdefault"],
    ]
    assert list(scratch.iterdir()) == []


@pytest.mark.parametrize("default_mode", ["fail", "empty"])
def test_preflight_rejects_default_branch_api_failures(tmp_path: Path, default_mode: str) -> None:
    _assert_preflight_rejected(
        tmp_path,
        _CONFIG_PATH.read_text(encoding="utf-8"),
        default_mode=default_mode,
    )


@pytest.mark.parametrize(
    "contents_mode",
    [
        "fail",
        "not_found",
        "wrong_encoding",
        "non_string_content",
        "invalid_base64",
        "empty",
    ],
)
def test_preflight_rejects_contents_api_missing_toml_and_bad_payload(
    tmp_path: Path, contents_mode: str
) -> None:
    _assert_preflight_rejected(
        tmp_path,
        _CONFIG_PATH.read_text(encoding="utf-8"),
        contents_mode=contents_mode,
    )


@pytest.mark.parametrize(
    "config_text",
    [
        pytest.param("[config\nmodel = 'x'\n", id="bad-toml"),
        pytest.param('model = "openai/gpt-6-astra"\n', id="missing-config-table"),
        pytest.param(
            "[config]\ncustom_model_max_tokens = 1000000\n"
            "max_model_tokens = 1000000\nmax_output_tokens = 128000\n",
            id="missing-model",
        ),
        pytest.param(_config_text(model='"   "'), id="empty-model"),
        pytest.param(_config_text(model="true"), id="boolean-model"),
    ],
)
def test_preflight_rejects_invalid_toml_and_model(tmp_path: Path, config_text: str) -> None:
    _assert_preflight_rejected(tmp_path, config_text)


@pytest.mark.parametrize(
    "key",
    ["custom_model_max_tokens", "max_model_tokens", "max_output_tokens"],
)
@pytest.mark.parametrize(
    "literal",
    ["true", '"128000"', "0", "-1"],
)
def test_preflight_rejects_invalid_integer_values(tmp_path: Path, key: str, literal: str) -> None:
    _assert_preflight_rejected(tmp_path, _config_text(**{key: literal}))


@pytest.mark.parametrize(
    ("key", "literal"),
    [
        pytest.param("ai_timeout", "true", id="timeout-boolean"),
        pytest.param("ai_timeout", '"3600"', id="timeout-string"),
        pytest.param("ai_timeout", "120", id="timeout-wrong-value"),
        pytest.param("retry_same_model_on_timeout", "true", id="timeout-retry-enabled"),
        pytest.param("retry_same_model_on_timeout", '"false"', id="timeout-retry-string"),
        pytest.param("retry_same_model_on_length", "false", id="length-retry-disabled"),
        pytest.param("retry_same_model_on_length", "0", id="length-retry-integer"),
        pytest.param("num_retries", "4.0", id="retries-float"),
        pytest.param("num_retries", "3", id="retries-wrong-value"),
    ],
)
def test_preflight_rejects_invalid_restored_tuning(tmp_path: Path, key: str, literal: str) -> None:
    _assert_preflight_rejected(tmp_path, _config_text(**{key: literal}))


@pytest.mark.parametrize(
    "config_text",
    [
        pytest.param(
            _config_text().replace("ai_timeout = 3600\n", ""),
            id="missing-ai-timeout",
        ),
        pytest.param(_config_text().replace("[litellm]\n", ""), id="missing-litellm-table"),
        pytest.param(
            _config_text().replace(
                'force_streaming_custom_llm_provider = "openai"',
                'force_streaming_custom_llm_provider = ""',
            ),
            id="empty-force-streaming-provider",
        ),
        pytest.param(
            _config_text().replace(
                'force_streaming_custom_llm_provider = "openai"',
                'force_streaming_custom_llm_provider = "openai"\n'
                'force_streaming_api_base_substrings = ["dummy-sentinel"]',
            ),
            id="runtime-substrings-stored-in-config",
        ),
    ],
)
def test_preflight_rejects_missing_or_literal_force_streaming_config(
    tmp_path: Path, config_text: str
) -> None:
    _assert_preflight_rejected(tmp_path, config_text)


def test_fixed_image_loads_local_config_and_runtime_streaming_settings() -> None:
    if not _docker_server_available():
        raise unittest.SkipTest("需要可用的 Docker daemon 才能运行固定 PR-Agent 镜像")

    runtime_env = {
        key: value
        for key, value in _run_pr_agent_env().items()
        if key.startswith("github_action_config.")
    }
    runtime_env.update(
        {
            "OPENAI__API_BASE": _DUMMY_OPENAI_BASE,
            _FORCE_STREAMING_ENV: json.dumps([_DUMMY_OPENAI_BASE]),
        }
    )
    result = _load_with_fixed_pr_agent_image(runtime_env)
    before = result["before"]
    after = result["after"]

    assert result["branch"] == ""
    for key, expected in _EXPECTED_IMAGE_DEFAULTS.items():
        if key == "litellm.force_streaming_api_base_substrings":
            continue
        assert before[key] == expected
    expected_after = dict(_EXPECTED_IMAGE_DEFAULTS)
    for table, values in _EXPECTED_LOCAL_CONFIG.items():
        for key, value in values.items():
            expected_after[f"{table}.{key}"] = value
    expected_after["openai.api_base"] = _DUMMY_OPENAI_BASE
    expected_after["litellm.force_streaming_api_base_substrings"] = [_DUMMY_OPENAI_BASE]
    for key, expected in expected_after.items():
        assert after[key] == expected
    assert after["litellm.force_streaming_api_base_substrings"] == [after["openai.api_base"]]
    assert after["github_action_config.auto_review"] is True
    assert after["github_action_config.auto_describe"] is False
    assert after["github_action_config.auto_improve"] is False
    assert after["github_action_config.handle_push_trigger"] is True
    assert after["github_action_config.push_commands"] == ["/review"]


def test_fixed_image_maps_config_budget_to_max_completion_tokens_request() -> None:
    if not _docker_server_available():
        raise unittest.SkipTest("需要可用的 Docker daemon 才能运行固定 PR-Agent 镜像")

    result = _load_request_mapping_from_fixed_image(
        {
            "OPENAI__API_BASE": _DUMMY_OPENAI_BASE,
            _FORCE_STREAMING_ENV: json.dumps([_DUMMY_OPENAI_BASE]),
        }
    )

    assert result == {
        "config_max_output_tokens": 384000,
        "configured_max_output_tokens": 384000,
        "resolved_output_token_limit": 384000,
        "output_token_limit_param": "max_completion_tokens",
        "request_max_completion_tokens": 384000,
        "request_has_max_tokens": False,
        "request_has_max_output_tokens": False,
        "output_token_reserve": 384000,
        "context_window": 1000000,
        "available_tokens": 615999,
    }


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


def _hook_source() -> str:
    script = _workflow_step("Prepare AI Review observability hook")["run"]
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
    prepare_script, verify_script = _workflow_step(prepare)["run"], _workflow_step(verify)["run"]
    run_script, cleanup_step = _workflow_step(run)["run"], _workflow_step(cleanup)
    assert "sitecustomize.py" in prepare_script and "chmod 0444" in prepare_script
    assert "--network none" in verify_script and "--read-only" in verify_script
    assert "_ars_ai_review_observability_wrapped" in verify_script
    assert "--env GITHUB_ACTIONS=true" in run_script
    docker_env = run_script.split("docker_env=(", 1)[1].split(")", 1)[0].split()
    required_context = ["GITHUB_REPOSITORY", "GITHUB_SERVER_URL", "GITHUB_API_URL"]
    required_context += ["GITHUB_REF", "GITHUB_SHA", "GITHUB_RUN_ID"]
    assert set(required_context) <= set(docker_env)
    assert "PR_AGENT_CONFIG_BRANCH" not in run_script
    assert re.search(r"(?m)^\s+(?:config\.|litellm\.|pr_reviewer\.)", run_script) is None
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
