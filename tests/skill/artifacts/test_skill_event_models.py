"""Skill 域事件测试：payload 不含正文与凭据，事件域固定为 skill。"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from ars.domains.skill import CallerScope, skill_event

SCOPE = CallerScope(tenant_id="tenant-a", caller_id="caller-a")
NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)


class TestSkillEvent:
    def test_event_targets_the_skill_domain(self) -> None:
        event = skill_event(
            SCOPE,
            "skill-1",
            "skill.version.created",
            {"version_id": "version-1"},
            occurred_at=NOW,
        )

        assert event.aggregate.domain == "skill"
        assert event.aggregate.tenant_id == "tenant-a"
        assert event.aggregate.caller_id == "caller-a"
        assert event.aggregate.aggregate_id == "skill-1"

    def test_event_carries_identifiers_and_states_only(self) -> None:
        event = skill_event(
            SCOPE,
            "skill-1",
            "skill.release.published",
            {"release_id": "release-1", "state": "published"},
            occurred_at=NOW,
        )

        assert event.payload == {"release_id": "release-1", "state": "published"}
        assert event.payload_hash is not None

    @pytest.mark.parametrize(
        "key",
        ["content", "script", "manifest", "token", "assertion", "secret", "credential"],
    )
    def test_event_refuses_content_and_credential_payloads(self, key: str) -> None:
        with pytest.raises(ValueError, match="payload must not carry"):
            skill_event(
                SCOPE,
                "skill-1",
                "skill.version.created",
                {key: "secret-value"},
                occurred_at=NOW,
            )

    def test_event_requires_an_aware_timestamp(self) -> None:
        with pytest.raises(ValueError):
            skill_event(
                SCOPE,
                "skill-1",
                "skill.version.created",
                {"version_id": "version-1"},
                occurred_at=datetime(2026, 12, 16, 12, 0),
            )

    def test_event_ids_and_traces_are_unique(self) -> None:
        first = skill_event(
            SCOPE, "skill-1", "skill.version.created", {"version_id": "v1"}, occurred_at=NOW
        )
        second = skill_event(
            SCOPE, "skill-1", "skill.version.created", {"version_id": "v1"}, occurred_at=NOW
        )

        assert first.event_id != second.event_id
        assert first.trace_id != second.trace_id

    def test_event_type_must_follow_the_kernel_pattern(self) -> None:
        with pytest.raises(ValueError):
            skill_event(SCOPE, "skill-1", "Not Valid", {}, occurred_at=NOW)
