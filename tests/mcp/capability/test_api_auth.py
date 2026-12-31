"""CallerScope 令牌鉴权的 API 边界。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from typing import cast

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ars.domains.mcp.api import router
from ars.domains.mcp.api.auth import (
    ADMIN_SCOPE,
    CALLER_SCOPE,
    SCOPE_HEADER,
    AuthenticatedCallerScope,
    CallerScopeAuthenticator,
    decode_scope_token,
    encode_scope_token,
)
from ars.domains.mcp.api.errors import AuthenticationRequired
from ars.domains.mcp.api.router import _clock

KEY = b"k" * 32
NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
HEAD_PATH = "/api/v1/callers/caller-a/mcp/workspaces/ws-1/capability-view/head"


def token(
    *,
    caller_id: str = "caller-a",
    scopes: tuple[str, ...] = (CALLER_SCOPE,),
    expires_at: datetime | None = None,
    key: bytes = KEY,
) -> str:
    return encode_scope_token(
        tenant_id="tenant-1",
        caller_id=caller_id,
        scopes=scopes,
        expires_at=expires_at or NOW + timedelta(hours=1),
        key=key,
    )


@pytest.fixture
def client() -> TestClient:
    app = FastAPI()
    app.include_router(router)
    app.state.mcp_caller_scope_authenticator = CallerScopeAuthenticator(key=KEY, clock=lambda: NOW)
    return TestClient(app)


def test_encode_and_decode_round_trip() -> None:
    value = token(scopes=(CALLER_SCOPE, ADMIN_SCOPE))
    scope = decode_scope_token(value, key=KEY, now=NOW)
    assert scope.tenant_id == "tenant-1"
    assert scope.caller_id == "caller-a"
    assert scope.scopes == frozenset({CALLER_SCOPE, ADMIN_SCOPE})
    assert scope.expires_at == NOW + timedelta(hours=1)


def test_missing_header_is_unauthenticated(client: TestClient) -> None:
    response = client.get(HEAD_PATH)
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.json() == {
        "error": {"code": "authentication_required", "message": f"{SCOPE_HEADER} is required"}
    }


@pytest.mark.parametrize(
    "value",
    [
        "not-a-token",
        "v2.abc.def",
        "v1.abc",
        "v1.abc.def.ghi",
        "v1.a.x",
    ],
)
def test_malformed_tokens_are_rejected(client: TestClient, value: str) -> None:
    response = client.get(HEAD_PATH, headers={SCOPE_HEADER: value})
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.json()["error"]["code"] == "authentication_required"


def test_tampered_signature_is_rejected(client: TestClient) -> None:
    value = token()
    payload = value.split(".")[1]
    forged = f"v1.{payload}.{base64.urlsafe_b64encode(b'x' * 32).decode().rstrip('=')}"
    response = client.get(HEAD_PATH, headers={SCOPE_HEADER: forged})
    assert response.status_code == HTTPStatus.UNAUTHORIZED


def test_non_ascii_signature_is_rejected_as_unauthenticated() -> None:
    with pytest.raises(AuthenticationRequired):
        decode_scope_token("v1.abc.ü", key=KEY, now=NOW)


def test_expired_token_is_rejected(client: TestClient) -> None:
    value = token(expires_at=NOW - timedelta(seconds=1))
    response = client.get(HEAD_PATH, headers={SCOPE_HEADER: value})
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.json()["error"]["code"] == "authentication_required"


@pytest.mark.parametrize(
    "overrides",
    [
        {"tenant_id": "Tenant 1"},
        {"caller_id": "caller b"},
    ],
)
def test_signed_token_with_invalid_identity_is_unauthenticated(
    client: TestClient, overrides: dict[str, str]
) -> None:
    payload: dict[str, object] = {
        "tenant_id": "tenant-1",
        "caller_id": "caller-a",
        "scopes": [CALLER_SCOPE],
        "exp": int((NOW + timedelta(hours=1)).timestamp()),
    }
    payload.update(overrides)
    value = _signed(payload)
    response = client.get(HEAD_PATH, headers={SCOPE_HEADER: value})
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.json()["error"]["code"] == "authentication_required"
    with pytest.raises(AuthenticationRequired):
        decode_scope_token(value, key=KEY, now=NOW)


@pytest.mark.parametrize("expiry", [10**30, -(10**30), 253402300800])
def test_signed_token_with_out_of_range_expiry_is_unauthenticated(
    client: TestClient, expiry: int
) -> None:
    value = _signed(
        {
            "tenant_id": "tenant-1",
            "caller_id": "caller-a",
            "scopes": [CALLER_SCOPE],
            "exp": expiry,
        }
    )
    response = client.get(HEAD_PATH, headers={SCOPE_HEADER: value})
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.json()["error"]["code"] == "authentication_required"
    with pytest.raises(AuthenticationRequired):
        decode_scope_token(value, key=KEY, now=NOW)


def test_authenticated_scope_expired_token_message_unchanged(client: TestClient) -> None:
    value = token(expires_at=NOW - timedelta(seconds=1))
    response = client.get(HEAD_PATH, headers={SCOPE_HEADER: value})
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.json() == {
        "error": {
            "code": "authentication_required",
            "message": "caller scope token has expired",
        }
    }
    with pytest.raises(AuthenticationRequired) as error:
        decode_scope_token(value, key=KEY, now=NOW)
    assert str(error.value) == "caller scope token has expired"


def test_extra_payload_member_is_rejected(client: TestClient) -> None:
    payload = json.dumps(
        {
            "tenant_id": "tenant-1",
            "caller_id": "caller-a",
            "scopes": [CALLER_SCOPE],
            "exp": int((NOW + timedelta(hours=1)).timestamp()),
            "extra": True,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    encoded = base64.urlsafe_b64encode(payload).decode().rstrip("=")
    signature = base64.urlsafe_b64encode(hmac.new(KEY, b"v1." + payload, hashlib.sha256).digest())
    value = f"v1.{encoded}.{signature.decode().rstrip('=')}"
    response = client.get(HEAD_PATH, headers={SCOPE_HEADER: value})
    assert response.status_code == HTTPStatus.UNAUTHORIZED


def test_path_caller_must_match_token_caller(client: TestClient) -> None:
    response = client.get(
        HEAD_PATH.replace("caller-a", "caller-b"), headers={SCOPE_HEADER: token()}
    )
    assert response.status_code == HTTPStatus.NOT_FOUND
    assert response.json() == {
        "error": {
            "code": "caller_scope_mismatch",
            "message": "caller scope does not match the requested resource",
        }
    }


def test_missing_caller_scope_is_forbidden(client: TestClient) -> None:
    response = client.get(HEAD_PATH, headers={SCOPE_HEADER: token(scopes=(ADMIN_SCOPE,))})
    assert response.status_code == HTTPStatus.FORBIDDEN
    assert response.json()["error"]["code"] == "permission_denied"


def test_missing_key_configuration_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARS_CALLER_SCOPE_HMAC_KEY", raising=False)
    app = FastAPI()
    app.include_router(router)
    response = TestClient(app).get(HEAD_PATH, headers={SCOPE_HEADER: token()})
    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert response.json()["error"]["code"] == "caller_scope_unavailable"


def test_short_key_configuration_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARS_CALLER_SCOPE_HMAC_KEY", "too-short")
    app = FastAPI()
    app.include_router(router)
    response = TestClient(app).get(HEAD_PATH, headers={SCOPE_HEADER: token()})
    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert response.json()["error"]["code"] == "caller_scope_unavailable"


def _signed(payload: object) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    encoded = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    signature = (
        base64.urlsafe_b64encode(hmac.new(KEY, b"v1." + raw, hashlib.sha256).digest())
        .decode()
        .rstrip("=")
    )
    return f"v1.{encoded}.{signature}"


def test_authenticated_scope_rejects_invalid_values() -> None:
    with pytest.raises(ValueError):
        AuthenticatedCallerScope("tenant-1", "caller-a", frozenset({""}), NOW)
    with pytest.raises(TypeError):
        AuthenticatedCallerScope(
            "tenant-1",
            "caller-a",
            cast("frozenset[str]", {"mcp:caller"}),
            NOW.replace(tzinfo=None),
        )
    with pytest.raises(ValueError):
        AuthenticatedCallerScope(
            "tenant-1", "caller-a", frozenset({CALLER_SCOPE}), NOW.replace(tzinfo=None)
        )


def test_encode_rejects_invalid_scopes_and_expiry() -> None:
    with pytest.raises(ValueError):
        encode_scope_token(
            tenant_id="tenant-1",
            caller_id="caller-a",
            scopes=(),
            expires_at=NOW + timedelta(hours=1),
            key=KEY,
        )
    with pytest.raises(ValueError):
        encode_scope_token(
            tenant_id="tenant-1",
            caller_id="caller-a",
            scopes=(CALLER_SCOPE,),
            expires_at=NOW.replace(tzinfo=None),
            key=KEY,
        )
    with pytest.raises(ValueError):
        encode_scope_token(
            tenant_id="tenant-1",
            caller_id="caller-a",
            scopes=(CALLER_SCOPE,),
            expires_at=NOW + timedelta(hours=1),
            key=b"short",
        )


def test_invalid_base64_payload_is_rejected(client: TestClient) -> None:
    response = client.get(HEAD_PATH, headers={SCOPE_HEADER: "v1.@@@.@@@"})
    assert response.status_code == HTTPStatus.UNAUTHORIZED


@pytest.mark.parametrize(
    "payload",
    [
        {"tenant_id": 1, "caller_id": "caller-a", "scopes": [CALLER_SCOPE], "exp": 1},
        {"tenant_id": "tenant-1", "caller_id": "caller-a", "scopes": [], "exp": 1},
        {"tenant_id": "tenant-1", "caller_id": "caller-a", "scopes": [1], "exp": 1},
        {"tenant_id": "tenant-1", "caller_id": "caller-a", "scopes": [CALLER_SCOPE], "exp": True},
        {"tenant_id": "tenant-1", "caller_id": "caller-a", "scopes": [CALLER_SCOPE]},
    ],
)
def test_signed_but_invalid_payload_is_rejected(
    client: TestClient, payload: dict[str, object]
) -> None:
    response = client.get(HEAD_PATH, headers={SCOPE_HEADER: _signed(payload)})
    assert response.status_code == HTTPStatus.UNAUTHORIZED


def test_signed_non_json_payload_is_rejected(client: TestClient) -> None:
    raw = b"not-json"
    encoded = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    signature = (
        base64.urlsafe_b64encode(hmac.new(KEY, b"v1." + raw, hashlib.sha256).digest())
        .decode()
        .rstrip("=")
    )
    response = client.get(HEAD_PATH, headers={SCOPE_HEADER: f"v1.{encoded}.{signature}"})
    assert response.status_code == HTTPStatus.UNAUTHORIZED


def test_environment_key_is_used_when_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARS_CALLER_SCOPE_HMAC_KEY", KEY.decode())
    app = FastAPI()
    app.include_router(router)
    # 环境变量回退路径使用真实时钟，令牌时效必须与该时钟同源。
    expires_at = _clock() + timedelta(hours=1)
    response = TestClient(app).get(HEAD_PATH, headers={SCOPE_HEADER: token(expires_at=expires_at)})
    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert response.json()["error"]["code"] == "control_plane_unavailable"
