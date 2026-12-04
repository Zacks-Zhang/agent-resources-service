from __future__ import annotations

from enum import StrEnum


class EgressErrorCode(StrEnum):
    POLICY_DENIED = "policy_denied"
    INVALID_TARGET = "invalid_target"
    TOO_MANY_REDIRECTS = "too_many_redirects"
    REQUEST_TOO_LARGE = "request_too_large"
    RESPONSE_TOO_LARGE = "response_too_large"
    TIMEOUT = "timeout"
    TRANSPORT_FAILURE = "transport_failure"
    UNAVAILABLE = "unavailable"
    SECRET_REFLECTION = "secret_reflection"
    INVALID_RESPONSE = "invalid_response"


_MESSAGES = {
    EgressErrorCode.POLICY_DENIED: "The upstream target is not allowed",
    EgressErrorCode.INVALID_TARGET: "The upstream target is invalid",
    EgressErrorCode.TOO_MANY_REDIRECTS: "The redirect limit was exceeded",
    EgressErrorCode.REQUEST_TOO_LARGE: "The request body exceeded a limit",
    EgressErrorCode.RESPONSE_TOO_LARGE: "The upstream response exceeded a limit",
    EgressErrorCode.TIMEOUT: "The upstream request timed out",
    EgressErrorCode.TRANSPORT_FAILURE: "The upstream transport failed",
    EgressErrorCode.UNAVAILABLE: "The upstream connection pool is unavailable",
    EgressErrorCode.SECRET_REFLECTION: "The upstream response exposed a secret",
    EgressErrorCode.INVALID_RESPONSE: "The upstream response is invalid",
}


class EgressError(Exception):
    """Stable, sanitized network or policy failure."""

    def __init__(
        self,
        code: EgressErrorCode,
        *,
        outcome_unknown: bool = False,
    ) -> None:
        self.code = EgressErrorCode(code)
        self.outcome_unknown = outcome_unknown
        super().__init__(_MESSAGES[self.code])
