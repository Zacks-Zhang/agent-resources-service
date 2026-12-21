"""AI PR Review workflow 的配置契约回归。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

_REPO_ROOT = Path(__file__).resolve().parents[3]
_WORKFLOW_PATH = _REPO_ROOT / ".github/workflows/ai-pr-review.yml"


def _load_workflow() -> dict[str, Any]:
    workflow = yaml.load(_WORKFLOW_PATH.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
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


def test_length_same_model_retry_is_explicitly_enabled() -> None:
    env = _run_pr_agent_env()

    assert env.get("config.retry_same_model_on_length") == "true", (
        "Run PR Agent 必须显式配置 config.retry_same_model_on_length: 'true'"
    )


def test_retry_count_is_explicitly_bounded() -> None:
    env = _run_pr_agent_env()

    assert env.get("config.num_retries") == "4", "Run PR Agent 必须显式固定 config.num_retries: '4'"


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
        "config.max_output_tokens": "${{ vars.AI_REVIEW_MAX_OUTPUT_TOKENS || '64000' }}",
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


def test_trigger_and_fixed_image_contract_are_preserved() -> None:
    workflow = _load_workflow()
    step = _run_pr_agent_step()

    assert workflow["on"] == {
        "pull_request_target": {"types": ["opened", "reopened", "synchronize", "ready_for_review"]},
        "issue_comment": {"types": ["created"]},
    }
    assert step["uses"] == (
        "docker://pragent/pr-agent@"
        "sha256:548e894a88071180832b2f4233f734d0acd0db1a879e2fcbaa70bac8b8372ebe"
    )
