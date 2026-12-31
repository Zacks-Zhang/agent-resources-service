"""管理/诊断端点的真实 FastAPI 入口测试（服务层为可注入夹具）。"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from http import HTTPStatus
from typing import Literal

import pytest
from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
from mcp.capability.capability_support import (
    DIGEST_B,
    DIGEST_C,
    NOW,
    MappingSpec,
    SnapshotSpec,
    make_entry,
    make_key,
    make_mapping,
    make_snapshot,
)
from sqlalchemy.exc import IntegrityError

from ars.domains.mcp.api import router
from ars.domains.mcp.api.auth import (
    ADMIN_SCOPE,
    CALLER_SCOPE,
    PLATFORM_ADMIN_SCOPE,
    SCOPE_HEADER,
    CallerScopeAuthenticator,
    encode_scope_token,
)
from ars.domains.mcp.api.container import HeadDiagnostics, RevokedKey, ViewDiagnostics
from ars.domains.mcp.api.router import _validation_message
from ars.domains.mcp.api.schemas import view_response
from ars.domains.mcp.application.ports import ExpectedBase, RefreshTask
from ars.domains.mcp.domain.catalog import SourceBinding
from ars.domains.mcp.domain.errors import (
    ExpectedBaseMismatch,
    KeyEventGap,
    SigningKeyUnusable,
)
from ars.domains.mcp.domain.identity import ControlFacts, control_facts_digest
from ars.domains.mcp.domain.keys import KeyEvent, KeyState, SigningKey
from ars.domains.mcp.domain.overlay import RouteAvailabilityOverlay
from ars.domains.mcp.domain.overlay_builder import overlay_digest
from ars.domains.mcp.domain.scope import CallerScope
from ars.domains.mcp.domain.view import ViewHandle

KEY = b"k" * 32
HEAD_EPOCH = 3
SNAPSHOT_REVISION = 2
OVERLAY_REVISION = 4
KEY_REVISION = 1
BINDING_REVISION = 2
TRUST_REVISION = 3
HEALTH_REVISION = 4
BINDING_COUNT = 2
BASE = "/api/v1/callers/caller-a/mcp/workspaces/ws-1"


def _handle(
    *,
    state: KeyState = KeyState.ACTIVE,
    overlay_digest_value: str = DIGEST_C,
    snapshot_digest_value: str = DIGEST_B,
) -> ViewHandle:
    valid = state is not KeyState.REVOKED
    return ViewHandle(
        head_epoch=3,
        snapshot_revision=2,
        snapshot_digest=snapshot_digest_value,
        overlay_revision=4,
        overlay_digest=overlay_digest_value,
        basis_digest=DIGEST_B,
        signing_key_id="key-1",
        signing_key_revision=1,
        key_state=state,
        control_facts_digest=control_facts_digest(
            ControlFacts(
                signing_key_id="key-1",
                key_revision=1,
                state=state,
                binding_control_revisions={"binding-1": 2},
                trust_view_revision=3,
                health_revision=4,
            )
        ),
        signature_valid=valid,
        usable=valid,
    )


def _diagnostics(*, state: KeyState = KeyState.ACTIVE) -> tuple[HeadDiagnostics, ViewDiagnostics]:
    mapping = make_mapping()
    snapshot = make_snapshot([mapping], SnapshotSpec(revision=2))
    entry = make_entry(mapping, available=False, reason="upstream_unavailable")
    digest = overlay_digest("ws-1", 2, (entry,))
    overlay = RouteAvailabilityOverlay(
        workspace_id="ws-1",
        snapshot_revision=2,
        overlay_revision=4,
        overlay_digest=digest,
        basis_digest=DIGEST_B,
        mapping_count=1,
        entries=(entry,),
        created_at=NOW,
    )
    handle = _handle(
        state=state,
        overlay_digest_value=digest,
        snapshot_digest_value=snapshot.snapshot_digest,
    )
    return (
        HeadDiagnostics(
            handle=handle,
            binding_control_revisions={"binding-1": 2},
            trust_view_revision=3,
            health_revision=4,
        ),
        ViewDiagnostics(handle=handle, snapshot=snapshot, overlay=overlay),
    )


def _event(*, revision: int = 2, state: KeyState = KeyState.REVOKED) -> KeyEvent:
    return KeyEvent(
        event_id=f"event-{revision}",
        key_id="key-1",
        key_revision=revision,
        state=state,
        effective_at=NOW,
        revocation_id="rev-1" if state is KeyState.REVOKED else None,
        reason="revoked" if state is KeyState.REVOKED else "retired",
        evidence_ref="evidence-1",
    )


@dataclass
class FakeServices:
    head_diagnostics: HeadDiagnostics
    view_diagnostics: ViewDiagnostics
    task: RefreshTask | None = None
    events: tuple[KeyEvent, ...] = ()
    revoked: RevokedKey | None = None
    error: Exception | None = None
    expected: ExpectedBase | None = None
    binding_count: int = 0
    idempotency_keys: list[str | None] = field(default_factory=list)

    def _maybe_raise(self) -> None:
        if self.error is not None:
            raise self.error

    async def head(self, scope: CallerScope) -> HeadDiagnostics:
        del scope
        self._maybe_raise()
        return self.head_diagnostics

    async def view(
        self, scope: CallerScope, *, snapshot_revision: int, overlay_revision: int
    ) -> ViewDiagnostics:
        del scope, snapshot_revision, overlay_revision
        self._maybe_raise()
        return self.view_diagnostics

    async def start_refresh(
        self, scope: CallerScope, *, expected: ExpectedBase, idempotency_key: str | None
    ) -> RefreshTask:
        del scope
        self._maybe_raise()
        self.expected = expected
        self.idempotency_keys.append(idempotency_key)
        return self.task or RefreshTask(
            task_id="task-1", status="queued", snapshot_revision=None, error_code=None
        )

    async def refresh_task(self, scope: CallerScope, task_id: str) -> RefreshTask | None:
        del scope
        if self.task is not None and self.task.task_id == task_id:
            return self.task
        return None

    async def revoke_key(
        self,
        *,
        key_id: str,
        reason: str,
        evidence_ref: str,
        revocation_id: str | None,
    ) -> RevokedKey:
        del key_id, reason, evidence_ref, revocation_id
        self._maybe_raise()
        assert self.revoked is not None
        return self.revoked

    async def replay_events(
        self, *, key_id: str, after_revision: int, limit: int
    ) -> tuple[KeyEvent, ...]:
        del key_id, after_revision, limit
        self._maybe_raise()
        return self.events

    async def replace_bindings(
        self,
        scope: CallerScope,
        *,
        bindings: tuple[SourceBinding, ...],
        exposure_config_revision: int,
        alias_config_revision: int,
    ) -> int:
        del scope, bindings, exposure_config_revision, alias_config_revision
        self._maybe_raise()
        return self.binding_count


def _client(
    services: FakeServices,
    *,
    scopes: tuple[str, ...] = (CALLER_SCOPE, ADMIN_SCOPE, PLATFORM_ADMIN_SCOPE),
) -> TestClient:
    app = FastAPI()
    app.include_router(router)
    app.state.mcp_caller_scope_authenticator = CallerScopeAuthenticator(key=KEY, clock=lambda: NOW)
    app.state.mcp_control_plane_services = services
    token = encode_scope_token(
        tenant_id="tenant-1",
        caller_id="caller-a",
        scopes=scopes,
        expires_at=NOW + timedelta(hours=1),
        key=KEY,
    )
    client = TestClient(app)
    client.headers[SCOPE_HEADER] = token
    return client


def _services() -> FakeServices:
    head, view = _diagnostics()
    return FakeServices(head_diagnostics=head, view_diagnostics=view)


def test_head_reports_revoked_key_as_unusable() -> None:
    head, view = _diagnostics(state=KeyState.REVOKED)
    client = _client(FakeServices(head_diagnostics=head, view_diagnostics=view))
    response = client.get(f"{BASE}/capability-view/head")
    assert response.status_code == HTTPStatus.OK
    body = response.json()
    assert body["usable"] is False
    assert body["signature_valid"] is False
    assert body["signing_key"] == {"key_id": "key-1", "key_revision": 1, "state": "REVOKED"}
    assert body["control_facts"] == {
        "binding_control_revisions": {"binding-1": 2},
        "trust_view_revision": 3,
        "health_revision": 4,
    }


def test_head_returns_digests_and_revision() -> None:
    client = _client(_services())
    body = client.get(f"{BASE}/capability-view/head").json()
    assert body["head_epoch"] == HEAD_EPOCH
    assert body["snapshot_revision"] == SNAPSHOT_REVISION
    assert body["snapshot_digest"] == _diagnostics()[0].handle.snapshot_digest
    assert body["overlay_revision"] == OVERLAY_REVISION
    assert body["overlay_digest"] == _diagnostics()[1].overlay.overlay_digest
    assert body["usable"] is True


def test_view_hides_upstream_locator_without_admin_scope() -> None:
    client = _client(_services(), scopes=(CALLER_SCOPE,))
    body = client.get(f"{BASE}/capability-view/2/4").json()
    assert body["mapping_count"] == 1
    assert body["mappings"][0]["upstream_locator"] is None
    assert body["mappings"][0]["route"]["available"] is False
    assert body["mappings"][0]["route"]["reason"] == "upstream_unavailable"


def test_view_includes_upstream_locator_for_admin() -> None:
    client = _client(_services())
    body = client.get(f"{BASE}/capability-view/2/4").json()
    assert body["mappings"][0]["upstream_locator"] == "tool://alpha"


def test_refresh_accepts_if_match_and_returns_task_location() -> None:
    services = _services()
    client = _client(services)
    response = client.post(f"{BASE}/capability-snapshots:refresh", headers={"If-Match": "2:4:3"})
    assert response.status_code == HTTPStatus.ACCEPTED
    assert response.json() == {"task_id": "task-1", "status": "queued"}
    assert (
        response.headers["Location"]
        == "/api/v1/mcp/capability-view-refresh-tasks/task-1?workspace_id=ws-1"
    )
    assert services.expected == ExpectedBase(head_epoch=3, snapshot_revision=2, overlay_revision=4)


def test_refresh_accepts_expected_base_body() -> None:
    services = _services()
    client = _client(services)
    response = client.post(
        f"{BASE}/capability-snapshots:refresh",
        json={"expected_base": {"head_epoch": 3, "snapshot_revision": 2, "overlay_revision": 4}},
    )
    assert response.status_code == HTTPStatus.ACCEPTED
    assert services.expected is not None
    assert services.expected.head_epoch == HEAD_EPOCH


@pytest.mark.parametrize(
    ("status", "snapshot_revision", "error_code"),
    [("succeeded", 2, None), ("failed", None, "refresh_failed")],
)
def test_refresh_endpoint_replays_existing_terminal_task_status(
    status: Literal["succeeded", "failed"],
    snapshot_revision: int | None,
    error_code: str | None,
) -> None:
    services = _services()
    services.task = RefreshTask(
        task_id="task-1",
        status=status,
        snapshot_revision=snapshot_revision,
        error_code=error_code,
    )
    response = _client(services).post(
        f"{BASE}/capability-snapshots:refresh",
        headers={"If-Match": "2:4:3", "Idempotency-Key": "k"},
    )
    assert response.status_code == HTTPStatus.ACCEPTED
    assert response.json() == {"task_id": "task-1", "status": status}
    assert services.idempotency_keys == ["k"]


def test_refresh_requires_expected_base() -> None:
    response = _client(_services()).post(f"{BASE}/capability-snapshots:refresh")
    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json()["error"]["code"] == "expected_base_required"


def test_refresh_rejects_client_availability() -> None:
    response = _client(_services()).post(
        f"{BASE}/capability-snapshots:refresh",
        json={
            "expected_base": {"head_epoch": 3, "snapshot_revision": 2, "overlay_revision": 4},
            "available": True,
        },
    )
    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json()["error"]["code"] == "availability_not_accepted"


@pytest.mark.parametrize(
    "extra",
    [
        {"enabled": False},
        {"disabled": True},
        {"retry_after": "PT1S"},
        {"reason": "x"},
        {"unknown": 1},
    ],
)
def test_refresh_rejects_any_extra_field(extra: dict[str, object]) -> None:
    services = _services()
    response = _client(services).post(
        f"{BASE}/capability-snapshots:refresh",
        json={
            "expected_base": {"head_epoch": 3, "snapshot_revision": 2, "overlay_revision": 4},
            **extra,
        },
    )
    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json()["error"]["code"] == "availability_not_accepted"
    assert services.expected is None


def test_refresh_rejects_invalid_if_match() -> None:
    response = _client(_services()).post(
        f"{BASE}/capability-snapshots:refresh", headers={"If-Match": "bad"}
    )
    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json()["error"]["code"] == "invalid_if_match"


def test_refresh_maps_stale_base_to_409() -> None:
    head, view = _diagnostics()
    services = FakeServices(
        head_diagnostics=head, view_diagnostics=view, error=ExpectedBaseMismatch()
    )
    response = _client(services).post(
        f"{BASE}/capability-snapshots:refresh", headers={"If-Match": "2:4:3"}
    )
    assert response.status_code == HTTPStatus.CONFLICT
    assert response.json()["error"]["code"] == "expected_base_mismatch"


def test_refresh_task_is_found_or_indistinguishable() -> None:
    task = RefreshTask(task_id="task-1", status="succeeded", snapshot_revision=2, error_code=None)
    client = _client(FakeServices(*_diagnostics(), task=task))
    found = client.get("/api/v1/mcp/capability-view-refresh-tasks/task-1?workspace_id=ws-1")
    assert found.status_code == HTTPStatus.OK
    assert found.json()["status"] == "succeeded"
    missing = client.get("/api/v1/mcp/capability-view-refresh-tasks/other?workspace_id=ws-1")
    assert missing.status_code == HTTPStatus.NOT_FOUND
    assert missing.json()["error"]["code"] == "refresh_task_not_found"


def test_revoke_returns_revoked_key_and_event() -> None:
    template = make_key()
    revoked_key = SigningKey(
        key_id="key-1",
        key_revision=2,
        public_key_jwk=template.public_key_jwk,
        state=KeyState.REVOKED,
        not_before=template.not_before,
        not_after=template.not_after,
        revocation_id="rev-1",
        revocation_reason="revoked",
        evidence_ref="evidence-1",
        supersedes_revision=1,
    )
    services = FakeServices(*_diagnostics(), revoked=RevokedKey(key=revoked_key, event=_event()))
    response = _client(services).post(
        "/api/v1/mcp/capability-view-signing-keys/key-1:revoke",
        json={"reason": "revoked", "evidence_ref": "evidence-1", "revocation_id": "rev-1"},
    )
    assert response.status_code == HTTPStatus.OK
    assert response.json() == {
        "key_id": "key-1",
        "key_revision": 2,
        "state": "REVOKED",
        "event_id": "event-2",
    }


def test_revoke_reports_already_revoked_key() -> None:
    services = FakeServices(*_diagnostics(), error=SigningKeyUnusable())
    response = _client(services).post(
        "/api/v1/mcp/capability-view-signing-keys/key-1:revoke",
        json={"reason": "again", "evidence_ref": "evidence-1"},
    )
    assert response.status_code == HTTPStatus.CONFLICT
    assert response.json()["error"]["code"] == "signing_key_unusable"


def test_replay_returns_events_and_cursor() -> None:
    services = FakeServices(*_diagnostics(), events=(_event(revision=1), _event(revision=2)))
    response = _client(services).get(
        "/api/v1/mcp/capability-view-signing-keys/key-1/events:replay?after_revision=0&limit=10"
    )
    assert response.status_code == HTTPStatus.OK
    body = response.json()
    assert body["next_after_revision"] == KEY_REVISION + 1
    assert [event["key_revision"] for event in body["events"]] == [KEY_REVISION, 2]
    assert body["events"][1]["state"] == "REVOKED"


def test_replay_reports_gap() -> None:
    services = FakeServices(*_diagnostics(), error=KeyEventGap())
    response = _client(services).get("/api/v1/mcp/capability-view-signing-keys/key-1/events:replay")
    assert response.status_code == HTTPStatus.CONFLICT
    assert response.json()["error"]["code"] == "key_event_gap"


def test_replace_bindings_returns_count() -> None:
    services = FakeServices(*_diagnostics(), binding_count=2)
    response = _client(services).put(
        f"{BASE}/bindings",
        json={
            "bindings": [
                {
                    "binding_id": "b1",
                    "binding_revision": "1",
                    "source_type": "upstream_server",
                },
                {
                    "binding_id": "b2",
                    "binding_revision": "1",
                    "source_type": "upstream_server",
                },
            ],
            "exposure_config_revision": 1,
            "alias_config_revision": 1,
        },
    )
    assert response.status_code == HTTPStatus.OK
    assert response.json() == {"binding_count": 2}


def test_replace_bindings_rejects_unknown_source_type() -> None:
    response = _client(_services()).put(
        f"{BASE}/bindings",
        json={
            "bindings": [{"binding_id": "b1", "binding_revision": "1", "source_type": "mystery"}],
            "exposure_config_revision": 1,
            "alias_config_revision": 1,
        },
    )
    assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    assert response.json()["error"]["code"] == "invalid_request"


def test_malformed_refresh_body_is_invalid_request() -> None:
    response = _client(_services()).post(
        f"{BASE}/capability-snapshots:refresh",
        json={"expected_base": {"head_epoch": "three"}},
    )
    assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    assert response.json()["error"]["code"] == "invalid_request"


def test_validation_message_handles_empty_errors() -> None:
    assert _validation_message(RequestValidationError([])) == (
        "request body is not valid for this endpoint"
    )


def test_platform_admin_scope_is_required_for_key_endpoints() -> None:
    client = _client(_services(), scopes=(CALLER_SCOPE, ADMIN_SCOPE))
    response = client.get("/api/v1/mcp/capability-view-signing-keys/key-1/events:replay")
    assert response.status_code == HTTPStatus.FORBIDDEN
    assert response.json()["error"]["code"] == "permission_denied"


def test_tenant_admin_cannot_revoke_a_global_key() -> None:
    response = _client(_services(), scopes=(CALLER_SCOPE, ADMIN_SCOPE)).post(
        "/api/v1/mcp/capability-view-signing-keys/key-1:revoke",
        json={"reason": "compromised", "evidence_ref": "test:revoke"},
    )
    assert response.status_code == HTTPStatus.FORBIDDEN


def test_domain_value_error_is_rejected_as_invalid_request() -> None:
    services = _services()
    services.error = ValueError("padded reason")
    response = _client(services).post(
        "/api/v1/mcp/capability-view-signing-keys/key-1:revoke",
        json={"reason": "compromised", "evidence_ref": "test:revoke"},
    )
    assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    assert response.json()["error"]["code"] == "invalid_request"


def test_integrity_error_is_translated_to_conflict() -> None:
    services = _services()
    services.error = IntegrityError("stmt", {}, Exception("duplicate"))
    response = _client(services).put(
        f"{BASE}/bindings",
        json={
            "bindings": [],
            "exposure_config_revision": 1,
            "alias_config_revision": 1,
        },
    )
    assert response.status_code == HTTPStatus.CONFLICT
    assert response.json()["error"]["code"] == "capability_view_changed"


def test_caller_scope_is_required_for_task_endpoint() -> None:
    client = _client(_services(), scopes=(ADMIN_SCOPE,))
    response = client.get("/api/v1/mcp/capability-view-refresh-tasks/task-1?workspace_id=ws-1")
    assert response.status_code == HTTPStatus.FORBIDDEN
    assert response.json()["error"]["code"] == "permission_denied"


def test_admin_scope_is_required_for_bindings() -> None:
    response = _client(_services(), scopes=(CALLER_SCOPE,)).put(
        f"{BASE}/bindings",
        json={
            "bindings": [],
            "exposure_config_revision": 1,
            "alias_config_revision": 1,
        },
    )
    assert response.status_code == HTTPStatus.FORBIDDEN
    assert response.json()["error"]["code"] == "permission_denied"


def test_caller_scope_is_required_for_refresh() -> None:
    response = _client(_services(), scopes=(ADMIN_SCOPE,)).post(
        f"{BASE}/capability-snapshots:refresh", headers={"If-Match": "2:4:3"}
    )
    assert response.status_code == HTTPStatus.FORBIDDEN


@pytest.mark.parametrize("value", ["a:b:c", "1:2:-3"])
def test_if_match_rejects_non_numeric_or_negative(value: str) -> None:
    response = _client(_services()).post(
        f"{BASE}/capability-snapshots:refresh", headers={"If-Match": value}
    )
    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json()["error"]["code"] == "invalid_if_match"


def test_missing_services_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARS_CALLER_SCOPE_HMAC_KEY", KEY.decode())
    app = FastAPI()
    app.include_router(router)
    app.state.mcp_caller_scope_authenticator = CallerScopeAuthenticator(key=KEY, clock=lambda: NOW)
    token = encode_scope_token(
        tenant_id="tenant-1",
        caller_id="caller-a",
        scopes=(CALLER_SCOPE,),
        expires_at=NOW + timedelta(hours=1),
        key=KEY,
    )
    response = TestClient(app).get(f"{BASE}/capability-view/head", headers={SCOPE_HEADER: token})
    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert response.json()["error"]["code"] == "control_plane_unavailable"


def test_view_response_requires_complete_overlay() -> None:
    _head, view = _diagnostics()
    other = make_mapping(MappingSpec(original_locator="tool://beta"))
    incomplete = ViewDiagnostics(
        handle=view.handle,
        snapshot=view.snapshot,
        overlay=RouteAvailabilityOverlay(
            workspace_id="ws-1",
            snapshot_revision=SNAPSHOT_REVISION,
            overlay_revision=OVERLAY_REVISION,
            overlay_digest=DIGEST_C,
            basis_digest=DIGEST_B,
            mapping_count=1,
            entries=(make_entry(other),),
            created_at=NOW,
        ),
    )
    with pytest.raises(ValueError):
        view_response(incomplete, include_upstream=False)
