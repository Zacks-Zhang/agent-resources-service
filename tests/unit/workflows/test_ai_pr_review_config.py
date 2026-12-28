"""AI PR Review workflow 与默认分支本地配置契约回归。"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tomllib
import unittest
from pathlib import Path
from typing import Any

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
        "max_output_tokens": 128000,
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


def _config_text(**overrides: str) -> str:
    values = {
        "model": '"openai/gpt-6-astra"',
        "custom_model_max_tokens": "1000000",
        "max_model_tokens": "1000000",
        "max_output_tokens": "128000",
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
    assert set(re.findall(r"\bAI_REVIEW_[A-Z0-9_]+\b", workflow_text)) == {"AI_REVIEW_BASE_URL"}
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
    assert run_step["uses"] == f"docker://{_PR_AGENT_IMAGE}"
    assert "timeout-minutes" not in job
    assert "continue-on-error" not in run_step
    assert all("checkout" not in str(step.get("uses", "")) for step in steps)
    assert "GITHUB_ACTIONS" not in run_step["env"]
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
    run_index = step_names.index("Run PR Agent")
    assert run_index == preflight_index + 1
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
