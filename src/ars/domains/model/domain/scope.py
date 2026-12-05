"""模型域 CallerScope：调用身份只来自已验证令牌，请求体不能切换 caller。"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ars.contracts.canonicalization import canonical_bytes

from .models import IDENTIFIER

MODEL_CALLER_SCOPE = "model:caller"
MODEL_ADMIN_SCOPE = "model:admin"
_CREDENTIAL_DOMAIN = b"model-credential/v1"


@dataclass(frozen=True, slots=True, kw_only=True)
class CallerScope:
    tenant_id: str
    caller_id: str

    def __post_init__(self) -> None:
        for name in ("tenant_id", "caller_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or IDENTIFIER.fullmatch(value) is None:
                raise ValueError(f"{name} is not a safe identifier")

    @property
    def key(self) -> tuple[str, str]:
        return (self.tenant_id, self.caller_id)


def credential_digest(raw_credential: str) -> str:
    """凭据主体摘要：只记录 sha256，不保留令牌原文。"""

    if not isinstance(raw_credential, str) or not raw_credential or "\x00" in raw_credential:
        raise ValueError("raw_credential must be a non-empty string")
    material = _CREDENTIAL_DOMAIN + canonical_bytes({"token": raw_credential})
    return "sha256:" + hashlib.sha256(material).hexdigest()
