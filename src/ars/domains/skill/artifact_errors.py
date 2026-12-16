"""Skill 域制品层错误分类；消息与 details 不得包含正文、凭据或断言。"""

from __future__ import annotations

from collections.abc import Mapping

__all__ = [
    "ArtifactNotFound",
    "ContentDigestMismatch",
    "ImmutableArtifact",
    "InvalidRequest",
    "SkillError",
    "UnauthorizedCaller",
]


class SkillError(Exception):
    """Skill 域失败基类：code 与 HTTP 语义稳定，供 API 层直接映射。"""

    code = "skill_error"
    status_code = 500
    message = "skill error"
    retryable = False

    def __init__(
        self, message: str | None = None, *, details: Mapping[str, object] | None = None
    ) -> None:
        super().__init__(message or self.message)
        self.details: dict[str, object] = dict(details) if details is not None else {}

    @property
    def detail(self) -> str:
        return str(self.args[0]) if self.args else self.message

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.code!r})"


class InvalidRequest(SkillError):
    code = "invalid_request"
    status_code = 422
    message = "skill request is invalid"


class ArtifactNotFound(SkillError):
    code = "artifact_not_found"
    status_code = 404
    message = "skill artifact is not found"


class UnauthorizedCaller(SkillError):
    code = "unauthorized_caller"
    status_code = 403
    message = "caller is not allowed to access this skill artifact"


class ImmutableArtifact(SkillError):
    code = "immutable_artifact"
    status_code = 409
    message = "skill artifact is immutable and cannot be modified"


class ContentDigestMismatch(SkillError):
    code = "content_digest_mismatch"
    status_code = 422
    message = "content digest does not match the stored artifact"
