from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Sequence
from typing import Protocol
from urllib.parse import unquote, urlencode, urlsplit, urlunsplit

from .errors import EgressError, EgressErrorCode
from .models import EndpointDefinition, HttpMethod, PinnedTarget

IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
_METADATA_HOSTS = frozenset({"metadata", "metadata.google.internal"})
_METADATA_ADDRESSES = frozenset({"169.254.169.254", "100.100.100.200", "fd00:ec2::254"})
_ASCII_CONTROL_LIMIT = 32
_IPV6_VERSION = 6
_IPV6_TRANSITION_NETWORKS = tuple(
    ipaddress.ip_network(value) for value in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16")
)


def _authority(host: str, port: int, default_port: int) -> str:
    host_text = f"[{host}]" if ":" in host else host
    return host_text if port == default_port else f"{host_text}:{port}"


class Resolver(Protocol):
    async def resolve(self, host: str, port: int) -> Sequence[str]: ...


class SystemResolver:
    async def resolve(self, host: str, port: int) -> Sequence[str]:
        try:
            records = await asyncio.get_running_loop().getaddrinfo(
                host,
                port,
                type=socket.SOCK_STREAM,
                proto=socket.IPPROTO_TCP,
            )
        except OSError as error:
            raise EgressError(EgressErrorCode.INVALID_TARGET) from error
        return tuple(dict.fromkeys(str(record[4][0]) for record in records))


def _dangerous(address: IpAddress) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and any(
        address in network for network in _IPV6_TRANSITION_NETWORKS
    ):
        return True
    mapped = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) else None
    candidates = (address,) if mapped is None else (address, mapped)
    return any(
        not candidate.is_global
        or candidate.is_loopback
        or candidate.is_private
        or candidate.is_link_local
        or candidate.is_multicast
        or candidate.is_reserved
        or candidate.is_unspecified
        or str(candidate) in _METADATA_ADDRESSES
        for candidate in candidates
    )


def _parse_address(value: str) -> IpAddress:
    try:
        if "%" in value:
            raise ValueError
        return ipaddress.ip_address(value)
    except ValueError as error:
        raise EgressError(EgressErrorCode.INVALID_TARGET) from error


def _parse_target(url: str) -> tuple[str, str, int, str, str]:
    if any(ord(character) < _ASCII_CONTROL_LIMIT for character in url) or "\\" in url:
        raise EgressError(EgressErrorCode.INVALID_TARGET)
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as error:
        raise EgressError(EgressErrorCode.INVALID_TARGET) from error
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise EgressError(EgressErrorCode.INVALID_TARGET)
    if port is not None and port < 1:
        raise EgressError(EgressErrorCode.INVALID_TARGET)
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        raise EgressError(EgressErrorCode.INVALID_TARGET)
    try:
        host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as error:
        raise EgressError(EgressErrorCode.INVALID_TARGET) from error
    if not host or host in _METADATA_HOSTS or host.endswith(".metadata.google.internal"):
        raise EgressError(EgressErrorCode.INVALID_TARGET)
    scheme = parsed.scheme.lower()
    effective_port = port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    decoded_path = unquote(path)
    if (
        not path.startswith("/")
        or "%2f" in path.lower()
        or "%5c" in path.lower()
        or "%3f" in path.lower()
        or "%23" in path.lower()
        or "%25" in path.lower()
        or any(segment in {".", ".."} for segment in decoded_path.split("/"))
        or "//" in decoded_path
        or any(ord(character) < _ASCII_CONTROL_LIMIT for character in decoded_path)
    ):
        raise EgressError(EgressErrorCode.INVALID_TARGET)
    return scheme, host, effective_port, path, parsed.query


def _canonical_base(base_url: str) -> tuple[str, str, int, str]:
    scheme, host, port, path, query = _parse_target(base_url)
    if query:
        raise EgressError(EgressErrorCode.INVALID_TARGET)
    return scheme, host, port, path.rstrip("/") or "/"


class EgressPolicy:
    """Resolve one target to a validated IP while retaining the original identity."""

    def __init__(
        self,
        endpoints: Sequence[EndpointDefinition],
        *,
        resolver: Resolver | None = None,
    ) -> None:
        self._endpoints = {endpoint.name: endpoint for endpoint in endpoints}
        if not self._endpoints or len(self._endpoints) != len(endpoints):
            raise ValueError("endpoint names must be present and unique")
        self._canonical = {
            name: _canonical_base(endpoint.base_url) for name, endpoint in self._endpoints.items()
        }
        self._resolver = resolver or SystemResolver()

    def endpoint(self, name: str) -> EndpointDefinition:
        try:
            return self._endpoints[name]
        except KeyError as error:
            raise EgressError(EgressErrorCode.POLICY_DENIED) from error

    def endpoint_origin(self, name: str) -> str:
        self.endpoint(name)
        scheme, host, port, _ = self._canonical[name]
        default_port = 443 if scheme == "https" else 80
        return f"{scheme}://{_authority(host, port, default_port)}"

    def allows_plaintext_secrets(self, name: str) -> bool:
        return self.endpoint(name).allow_plaintext_secrets

    def build_url(self, endpoint_name: str, path: str, query: Sequence[tuple[str, str]]) -> str:
        self.endpoint(endpoint_name)
        scheme, host, port, base_path = self._canonical[endpoint_name]
        if (
            not path.startswith("/")
            or any(character in path for character in "?#\\")
            or any(ord(character) < _ASCII_CONTROL_LIMIT for character in path)
        ):
            raise EgressError(EgressErrorCode.INVALID_TARGET)
        full_path = (base_path.rstrip("/") + path) or "/"
        default_port = 443 if scheme == "https" else 80
        return urlunsplit(
            (scheme, _authority(host, port, default_port), full_path, urlencode(query), "")
        )

    def _allowed(self, method: HttpMethod, origin: str, path: str) -> None:
        for name, endpoint in self._endpoints.items():
            scheme, host, port, base_path = self._canonical[name]
            default_port = 443 if scheme == "https" else 80
            endpoint_origin = f"{scheme}://{_authority(host, port, default_port)}"
            if origin != endpoint_origin or method not in endpoint.methods:
                continue
            if path == base_path or path.startswith(base_path.rstrip("/") + "/"):
                return
        raise EgressError(EgressErrorCode.POLICY_DENIED)

    async def validate(self, method: HttpMethod, url: str) -> PinnedTarget:
        scheme, host, port, path, query = _parse_target(url)
        default_port = 443 if scheme == "https" else 80
        origin = f"{scheme}://{_authority(host, port, default_port)}"
        self._allowed(method, origin, path)
        try:
            literal = _parse_address(host)
        except EgressError:
            records = tuple(await self._resolver.resolve(host, port))
            if not records:
                raise EgressError(EgressErrorCode.INVALID_TARGET) from None
            addresses = tuple(_parse_address(record) for record in records)
        else:
            addresses = (literal,)
        if any(_dangerous(address) for address in addresses):
            raise EgressError(EgressErrorCode.POLICY_DENIED)
        selected = min(addresses, key=lambda item: (item.version, item.packed))
        ip_text = str(selected)
        connect_host = f"[{ip_text}]" if selected.version == _IPV6_VERSION else ip_text
        connect_port = "" if port == default_port else f":{port}"
        connect_url = urlunsplit((scheme, f"{connect_host}{connect_port}", path, query, ""))
        host_port = f"[{host}]" if ":" in host else host
        host_header = host_port if port == default_port else f"{host_port}:{port}"
        return PinnedTarget(
            requested_url=url,
            connect_url=connect_url,
            origin=origin,
            host=host,
            host_header=host_header,
            sni_hostname=host,
            ip_address=ip_text,
            method=method,
        )
