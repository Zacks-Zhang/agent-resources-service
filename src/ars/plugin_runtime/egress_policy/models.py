from __future__ import annotations

import math
from dataclasses import dataclass
from enum import StrEnum

_HTTP_STATUS_MIN = 100
_HTTP_STATUS_MAX = 599


class HttpMethod(StrEnum):
    GET = "GET"
    HEAD = "HEAD"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"

    @property
    def has_side_effect(self) -> bool:
        return self in {HttpMethod.POST, HttpMethod.PUT, HttpMethod.PATCH, HttpMethod.DELETE}


@dataclass(frozen=True, slots=True)
class EndpointDefinition:
    name: str
    base_url: str
    methods: frozenset[HttpMethod]
    allow_plaintext_secrets: bool = False

    def __post_init__(self) -> None:
        if not self.name or not self.base_url or not self.methods:
            raise ValueError("endpoint name, base_url, and methods are required")
        if any(not isinstance(method, HttpMethod) for method in self.methods):
            raise TypeError("endpoint methods must be HttpMethod values")
        if not isinstance(self.allow_plaintext_secrets, bool):
            raise TypeError("allow_plaintext_secrets must be a boolean")


@dataclass(frozen=True, slots=True)
class Header:
    name: str
    value: str


@dataclass(frozen=True, slots=True)
class PinnedTarget:
    requested_url: str
    connect_url: str
    origin: str
    host: str
    host_header: str
    sni_hostname: str
    ip_address: str
    method: HttpMethod


@dataclass(frozen=True, slots=True)
class RawHttpResponse:
    status_code: int
    headers: tuple[Header, ...]
    body: bytes

    def __post_init__(self) -> None:
        if (
            isinstance(self.status_code, bool)
            or not _HTTP_STATUS_MIN <= self.status_code <= _HTTP_STATUS_MAX
        ):
            raise ValueError("status_code must be between 100 and 599")
        if not isinstance(self.body, bytes):
            raise TypeError("response body must be bytes")


@dataclass(frozen=True, slots=True)
class PoolKey:
    domain: str
    provider: str
    caller: str
    host: str

    def __post_init__(self) -> None:
        if not self.domain or not self.provider or not self.caller or not self.host:
            raise ValueError("pool partitions require domain, provider, caller, and host")


@dataclass(frozen=True, slots=True)
class EgressLimits:
    max_redirects: int = 5
    max_request_body_bytes: int = 1024 * 1024
    max_response_header_bytes: int = 64 * 1024
    max_response_body_bytes: int = 8 * 1024 * 1024
    max_decompressed_body_bytes: int = 8 * 1024 * 1024
    total_timeout_seconds: float = 10.0
    connect_timeout_seconds: float = 3.0

    def __post_init__(self) -> None:
        integer_limits = (
            self.max_redirects,
            self.max_request_body_bytes,
            self.max_response_header_bytes,
            self.max_response_body_bytes,
            self.max_decompressed_body_bytes,
        )
        if any(isinstance(value, bool) or not isinstance(value, int) for value in integer_limits):
            raise TypeError("egress byte and redirect limits must be integers")
        if any(value < 1 for value in integer_limits):
            raise ValueError("egress limits must be positive")
        for name, value in (
            ("total_timeout_seconds", self.total_timeout_seconds),
            ("connect_timeout_seconds", self.connect_timeout_seconds),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value <= 0
            ):
                raise ValueError(f"{name} must be finite and positive")


@dataclass(frozen=True, slots=True)
class PoolLimits:
    max_partitions: int = 1024
    max_connections: int = 4
    max_keepalive_connections: int = 2
    acquire_timeout_seconds: float = 1.0
    fault_cooldown_seconds: float = 1.0

    def __post_init__(self) -> None:
        if (
            isinstance(self.max_partitions, bool)
            or not isinstance(self.max_partitions, int)
            or self.max_partitions < 1
            or isinstance(self.max_connections, bool)
            or not isinstance(self.max_connections, int)
            or self.max_connections < 1
            or isinstance(self.max_keepalive_connections, bool)
            or not isinstance(self.max_keepalive_connections, int)
            or not 0 <= self.max_keepalive_connections <= self.max_connections
        ):
            raise ValueError("pool connection limits are invalid")
        for name, value in (
            ("acquire_timeout_seconds", self.acquire_timeout_seconds),
            ("fault_cooldown_seconds", self.fault_cooldown_seconds),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value < 0
                or name == "acquire_timeout_seconds"
                and value == 0
            ):
                raise ValueError(f"{name} must be finite and positive where required")


@dataclass(frozen=True, slots=True)
class PoolStats:
    in_flight: int
    waiters: int
    faulted: bool


@dataclass(frozen=True, slots=True)
class SecretMaterial:
    _value: str

    def __post_init__(self) -> None:
        if not self._value:
            raise ValueError("secret material cannot be empty")

    @property
    def revealed(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "SecretMaterial(<redacted>)"
