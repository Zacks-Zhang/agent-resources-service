from __future__ import annotations

import pytest

from ars.plugin_runtime.egress_policy import (
    EgressError,
    EgressErrorCode,
    EgressPolicy,
    EndpointDefinition,
    HttpMethod,
    SystemResolver,
)


class Resolver:
    def __init__(self, values: dict[str, tuple[str, ...]]) -> None:
        self.values = values
        self.calls: list[tuple[str, int]] = []

    async def resolve(self, host: str, port: int):
        self.calls.append((host, port))
        return self.values.get(host, ())


def policy(*, extra: tuple[EndpointDefinition, ...] = ()) -> tuple[EgressPolicy, Resolver]:
    resolver = Resolver(
        {
            "api.example.test": ("8.8.8.8", "2606:4700:4700::1111"),
            "other.example.test": ("1.1.1.1",),
        }
    )
    endpoints = (
        EndpointDefinition(
            "api",
            "https://api.example.test",
            frozenset({HttpMethod.GET, HttpMethod.POST}),
        ),
        *extra,
    )
    return EgressPolicy(endpoints, resolver=resolver), resolver


@pytest.mark.asyncio
async def test_domain_resolution_validates_all_records_and_pins_ipv4() -> None:
    subject, resolver = policy()
    target = await subject.validate(HttpMethod.GET, "https://api.example.test/v1/users?x=1")
    assert resolver.calls == [("api.example.test", 443)]
    assert target.connect_url == "https://8.8.8.8/v1/users?x=1"
    assert target.host_header == "api.example.test"
    assert target.sni_hostname == "api.example.test"
    assert target.origin == "https://api.example.test"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "record",
    [
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "224.0.0.1",
        "240.0.0.1",
        "0.0.0.0",
        "::ffff:127.0.0.1",
        "fe80::1%lo0",
        "100.64.0.1",
        "192.0.0.8",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b:1::a9fe:a9fe",
        "2002:a9fe:a9fe::",
    ],
)
async def test_dangerous_dns_answers_are_rejected(record: str) -> None:
    subject, resolver = policy()
    resolver.values["api.example.test"] = (record,)
    with pytest.raises(EgressError) as raised:
        await subject.validate(HttpMethod.GET, "https://api.example.test/v1")
    assert raised.value.code in {
        EgressErrorCode.INVALID_TARGET,
        EgressErrorCode.POLICY_DENIED,
    }


@pytest.mark.asyncio
async def test_mixed_public_and_private_records_fail_closed() -> None:
    subject, resolver = policy()
    resolver.values["api.example.test"] = ("8.8.8.8", "127.0.0.1")
    with pytest.raises(EgressError, match="not allowed"):
        await subject.validate(HttpMethod.GET, "https://api.example.test/v1")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "ftp://api.example.test/v1",
        "https://user@api.example.test/v1",
        "https://api.example.test/v1#fragment",
        "https://metadata.google.internal/v1",
        "https://api.example.test/a/../b",
        "https://api.example.test/a%2fb",
        "https://api.example.test//b",
        "https://api.example.test:bad/v1",
        "https://api.example.test:0/v1",
        "https:\\api.example.test\\v1",
        "https://api.example.test/%00",
        "https://api.example.test/v1%3fadmin=1",
        "https://api.example.test/v1/users/..%252f..%252fadmin",
        "https://api.example.test/v1/users/segment%2523fragment",
        "https://\ud800.example.test/v1",
    ],
)
async def test_invalid_url_shapes_are_rejected(url: str) -> None:
    subject, _ = policy()
    with pytest.raises(EgressError):
        await subject.validate(HttpMethod.GET, url)


@pytest.mark.asyncio
async def test_allowlist_denies_origin_path_and_method() -> None:
    subject, _ = policy()
    for method, url in (
        (HttpMethod.GET, "https://unlisted.example.test/v1"),
        (HttpMethod.DELETE, "https://api.example.test/v1"),
    ):
        with pytest.raises(EgressError, match="not allowed"):
            await subject.validate(method, url)
    restricted = EgressPolicy(
        (
            EndpointDefinition(
                "restricted",
                "https://api.example.test/v1",
                frozenset({HttpMethod.GET}),
            ),
        ),
        resolver=Resolver({"api.example.test": ("8.8.8.8",)}),
    )
    target = await restricted.validate(
        HttpMethod.GET,
        "https://api.example.test/v1/users",
    )
    assert target.ip_address == "8.8.8.8"
    with pytest.raises(EgressError, match="not allowed"):
        await restricted.validate(HttpMethod.GET, "https://api.example.test/private")


@pytest.mark.asyncio
async def test_empty_and_malformed_dns_answers_are_invalid_targets() -> None:
    subject, resolver = policy()
    resolver.values["api.example.test"] = ()
    with pytest.raises(EgressError, match="invalid"):
        await subject.validate(HttpMethod.GET, "https://api.example.test/v1")
    resolver.values["api.example.test"] = ("not-an-ip",)
    with pytest.raises(EgressError, match="invalid"):
        await subject.validate(HttpMethod.GET, "https://api.example.test/v1")


def test_build_url_keeps_allowlisted_origin_and_encodes_query() -> None:
    subject, _ = policy()
    assert (
        subject.build_url("api", "/v1/users", (("include", "a b"),))
        == "https://api.example.test/v1/users?include=a+b"
    )
    assert subject.endpoint_origin("api") == "https://api.example.test"
    with pytest.raises(ValueError):
        EgressPolicy(())
    with pytest.raises(EgressError):
        subject.build_url("missing", "/v1", ())
    with pytest.raises(EgressError):
        subject.build_url("api", "relative", ())


@pytest.mark.asyncio
async def test_base_query_duplicate_endpoint_and_system_resolver_paths() -> None:
    with pytest.raises(EgressError):
        EgressPolicy(
            (
                EndpointDefinition(
                    "query",
                    "https://api.example.test?fixed=1",
                    frozenset({HttpMethod.GET}),
                ),
            ),
            resolver=Resolver({}),
        )
    with pytest.raises(ValueError):
        EgressPolicy(
            (
                EndpointDefinition(
                    "api",
                    "https://api.example.test",
                    frozenset({HttpMethod.GET}),
                ),
                EndpointDefinition(
                    "api",
                    "https://other.example.test",
                    frozenset({HttpMethod.GET}),
                ),
            ),
            resolver=Resolver({}),
        )
    resolver = SystemResolver()
    assert await resolver.resolve("localhost", 80)
    with pytest.raises(EgressError):
        await resolver.resolve("bad host", -1)


@pytest.mark.asyncio
async def test_literal_ipv6_is_pinned_with_bracketed_host_header() -> None:
    subject = EgressPolicy(
        (
            EndpointDefinition(
                "v6",
                "https://[2606:4700:4700::1111]",
                frozenset({HttpMethod.GET}),
            ),
        )
    )
    target = await subject.validate(HttpMethod.GET, "https://[2606:4700:4700::1111]/v1")
    assert subject.build_url("v6", "/v1", ()) == "https://[2606:4700:4700::1111]/v1"
    assert target.connect_url == "https://[2606:4700:4700::1111]/v1"
    assert target.host_header == "[2606:4700:4700::1111]"
