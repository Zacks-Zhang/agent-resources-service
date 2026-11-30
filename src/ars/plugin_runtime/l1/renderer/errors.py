from __future__ import annotations

from enum import StrEnum


class ErrorCode(StrEnum):
    INVALID_CONFIG = "invalid_config"
    TIMEOUT = "timeout"
    RESOURCE_EXHAUSTED = "resource_exhausted"
    WORKER_CRASHED = "worker_crashed"
    UNAVAILABLE = "unavailable"


_MESSAGES = {
    ErrorCode.INVALID_CONFIG: "The declarative template is invalid",
    ErrorCode.TIMEOUT: "The renderer deadline was exceeded",
    ErrorCode.RESOURCE_EXHAUSTED: "A renderer resource limit was exceeded",
    ErrorCode.WORKER_CRASHED: "The renderer worker terminated unexpectedly",
    ErrorCode.UNAVAILABLE: "The renderer is unavailable",
}


class RendererError(Exception):
    """A stable, sanitized renderer failure."""

    def __init__(self, code: ErrorCode) -> None:
        self.code = ErrorCode(code)
        super().__init__(_MESSAGES[self.code])
