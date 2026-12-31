"""网关签发的 caller scope 令牌校验；不另造身份模型。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from ars.domains.mcp.api.errors import (
    AuthenticationRequired,
    CallerScopeUnavailable,
)
from ars.domains.mcp.domain._validation import ensure_identifier

SCOPE_HEADER = "X-ARS-Caller-Scope"
TOKEN_PREFIX = "v1"
ENV_KEY = "ARS_CALLER_SCOPE_HMAC_KEY"
MIN_KEY_BYTES = 32
CALLER_SCOPE = "mcp:caller"
ADMIN_SCOPE = "mcp:admin"
PLATFORM_ADMIN_SCOPE = "mcp:platform-admin"
_PAYLOAD_MEMBERS = frozenset({"tenant_id", "caller_id", "scopes", "exp"})
_TOKEN_SEGMENTS = 3


@dataclass(frozen=True, slots=True)
class AuthenticatedCallerScope:
    """已验证的调用方作用域；tenant/caller 用于 RLS 与路径一致性校验。"""

    tenant_id: str
    caller_id: str
    scopes: frozenset[str]
    expires_at: datetime

    def __post_init__(self) -> None:
        ensure_identifier(self.tenant_id, "tenant_id")
        ensure_identifier(self.caller_id, "caller_id")
        if not isinstance(self.scopes, frozenset):
            raise TypeError("scopes must be a frozenset")
        if any(not isinstance(scope, str) or not scope for scope in self.scopes):
            raise ValueError("scopes must be non-empty strings")
        if self.expires_at.tzinfo is None or self.expires_at.utcoffset() is None:
            raise ValueError("expires_at must be timezone-aware")

    def allows(self, scope: str) -> bool:
        return scope in self.scopes


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _unb64url(value: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, TypeError) as error:
        raise AuthenticationRequired("caller scope token is malformed") from error


def _payload(
    *, tenant_id: str, caller_id: str, scopes: Sequence[str], expires_at: datetime
) -> bytes:
    ensure_identifier(tenant_id, "tenant_id")
    ensure_identifier(caller_id, "caller_id")
    if not scopes or any(not isinstance(scope, str) or not scope for scope in scopes):
        raise ValueError("scopes must be a non-empty sequence of strings")
    if expires_at.tzinfo is None or expires_at.utcoffset() is None:
        raise ValueError("expires_at must be timezone-aware")
    return json.dumps(
        {
            "tenant_id": tenant_id,
            "caller_id": caller_id,
            "scopes": sorted(set(scopes)),
            "exp": int(expires_at.timestamp()),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _signature(payload: bytes, key: bytes) -> str:
    signed = b"".join((TOKEN_PREFIX.encode(), b".", payload))
    return _b64url(hmac.new(key, signed, hashlib.sha256).digest())


def encode_scope_token(
    *,
    tenant_id: str,
    caller_id: str,
    scopes: Sequence[str],
    expires_at: datetime,
    key: bytes,
) -> str:
    """签发 caller scope 令牌；生产签发属 Foundation/G02，本函数供网关与测试使用。"""

    if len(key) < MIN_KEY_BYTES:
        raise ValueError(f"caller scope key must be at least {MIN_KEY_BYTES} bytes")
    payload = _payload(
        tenant_id=tenant_id, caller_id=caller_id, scopes=scopes, expires_at=expires_at
    )
    encoded = _b64url(payload)
    return f"{TOKEN_PREFIX}.{encoded}.{_signature(payload, key)}"


def _strict_payload(value: object) -> tuple[str, str, tuple[str, ...], int]:
    if not isinstance(value, dict) or set(value) != _PAYLOAD_MEMBERS:
        raise AuthenticationRequired("caller scope payload members are invalid")
    if not all(isinstance(value[name], str) for name in ("tenant_id", "caller_id")):
        raise AuthenticationRequired("caller scope identity is invalid")
    scopes = value["scopes"]
    if not isinstance(scopes, list) or not scopes:
        raise AuthenticationRequired("caller scope scopes are invalid")
    if any(not isinstance(scope, str) or not scope for scope in scopes):
        raise AuthenticationRequired("caller scope scopes are invalid")
    expiry = value["exp"]
    if isinstance(expiry, bool) or not isinstance(expiry, int):
        raise AuthenticationRequired("caller scope expiry is invalid")
    return (
        str(value["tenant_id"]),
        str(value["caller_id"]),
        tuple(str(scope) for scope in scopes),
        expiry,
    )


def decode_scope_token(token: str, *, key: bytes, now: datetime) -> AuthenticatedCallerScope:
    """验证签名、成员、有效期与身份格式；任何不符都是 401。"""

    parts = token.split(".")
    if len(parts) != _TOKEN_SEGMENTS or parts[0] != TOKEN_PREFIX:
        raise AuthenticationRequired("caller scope token is malformed")
    payload = _unb64url(parts[1])
    if not hmac.compare_digest(_signature(payload, key).encode("utf-8"), parts[2].encode("utf-8")):
        raise AuthenticationRequired("caller scope token signature is invalid")
    try:
        parsed = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AuthenticationRequired("caller scope payload is invalid") from error
    tenant_id, caller_id, scopes, expiry = _strict_payload(parsed)
    try:
        expires_at = datetime.fromtimestamp(expiry, UTC)
    except (OverflowError, OSError, ValueError):
        raise AuthenticationRequired("caller scope expiry is invalid") from None
    if expires_at <= now:
        raise AuthenticationRequired("caller scope token has expired")
    try:
        return AuthenticatedCallerScope(
            tenant_id=tenant_id,
            caller_id=caller_id,
            scopes=frozenset(scopes),
            expires_at=expires_at,
        )
    except (TypeError, ValueError):
        raise AuthenticationRequired("caller scope identity is invalid") from None


@dataclass(frozen=True, slots=True)
class CallerScopeAuthenticator:
    """从请求头验证 caller scope；密钥缺失时 fail closed 为 503。"""

    key: bytes
    clock: Callable[[], datetime]

    @classmethod
    def from_environment(cls, clock: Callable[[], datetime]) -> CallerScopeAuthenticator:
        configured = os.environ.get(ENV_KEY)
        if configured is None:
            raise CallerScopeUnavailable(f"{ENV_KEY} is not configured")
        key = configured.encode("utf-8")
        if len(key) < MIN_KEY_BYTES:
            raise CallerScopeUnavailable(f"{ENV_KEY} must be at least {MIN_KEY_BYTES} bytes")
        return cls(key=key, clock=clock)

    def authenticate(self, header: str | None) -> AuthenticatedCallerScope:
        if header is None:
            raise AuthenticationRequired(f"{SCOPE_HEADER} is required")
        return decode_scope_token(header, key=self.key, now=self.clock())
