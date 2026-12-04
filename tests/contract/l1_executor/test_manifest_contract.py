from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import pytest
import yaml

from ars.plugin_runtime.egress_policy import EgressPolicy, EndpointDefinition, HttpMethod
from ars.plugin_runtime.l1.executor import (
    ExecutorError,
    ExecutorErrorCode,
    RevisionBuilder,
    RevisionValidator,
    SecretDestination,
    SecretLocation,
)
from ars.plugin_runtime.l1.renderer import ErrorCode, L1Renderer, RendererError

PLUGIN = Path("plugins/l1/generic-rest-tool/plugin.yaml")


class Resolver:
    async def resolve(self, host: str, port: int):
        del host, port
        return ("8.8.8.8",)


def base_document() -> dict[str, Any]:
    return yaml.safe_load(PLUGIN.read_text())


def source(document: dict[str, Any]) -> str:
    return yaml.safe_dump(document, sort_keys=False)


@pytest.mark.asyncio
async def test_manifest_rejects_every_unknown_or_unsafe_contract_shape() -> None:
    cases: list[tuple[str, Callable[[dict[str, Any]], None]]] = [
        ("root", lambda item: item.__setitem__("extra", True)),
        ("schema", lambda item: item.__setitem__("schema", "other")),
        ("plugin", lambda item: item.__setitem__("plugin_id", "")),
        ("operations-empty", lambda item: item.__setitem__("operations", [])),
        ("operations-type", lambda item: item.__setitem__("operations", {})),
        ("duplicate-op", lambda item: item["operations"].append(deepcopy(item["operations"][0]))),
        ("input-empty", lambda item: item["input"].__setitem__("properties", {})),
        ("input-type", lambda item: item["input"]["properties"].__setitem__("user_id", "number")),
        ("input-unknown-required", lambda item: item["input"].__setitem__("required", ["other"])),
        (
            "input-required-shape",
            lambda item: item["input"].__setitem__("required", ["user_id", "user_id"]),
        ),
        ("method", lambda item: item["operations"][0].__setitem__("method", "TRACE")),
        ("query-type", lambda item: item["operations"][0].__setitem__("query", [])),
        ("header", lambda item: item["operations"][0]["headers"].__setitem__("Host", "x")),
        (
            "header-encoding",
            lambda item: item["operations"][0]["headers"].__setitem__(
                "Accept-Encoding",
                "deflate",
            ),
        ),
        ("body-type", lambda item: item["operations"][0].__setitem__("body_template", 1)),
        ("statuses-empty", lambda item: item["operations"][0].__setitem__("allowed_statuses", [])),
        ("statuses-type", lambda item: item["operations"][0].__setitem__("allowed_statuses", [99])),
        (
            "statuses-duplicate",
            lambda item: item["operations"][0].__setitem__("allowed_statuses", [200, 200]),
        ),
        ("secrets-type", lambda item: item["operations"][0].__setitem__("secrets", {})),
        (
            "secret-location",
            lambda item: item["operations"][0]["secrets"][0].__setitem__("location", "url"),
        ),
        (
            "secret-prefix",
            lambda item: item["operations"][0]["secrets"][0].__setitem__("prefix", 1),
        ),
        (
            "secret-header-path",
            lambda item: item["operations"][0]["secrets"][0].__setitem__("body_path", ["x"]),
        ),
        (
            "secret-body-path-empty",
            lambda item: item["operations"][0]["secrets"][0].update(
                location="body",
                name="body",
            ),
        ),
        ("output-empty", lambda item: item["operations"][0].__setitem__("output", {})),
        (
            "output-pointer",
            lambda item: item["operations"][0]["output"].__setitem__("id", "data.id"),
        ),
    ]
    renderer = L1Renderer()
    await renderer.__aenter__()
    try:
        builder = RevisionBuilder(renderer=renderer)
        for name, mutate in cases:
            document = base_document()
            mutate(document)
            with pytest.raises(ExecutorError) as raised:
                await builder.build(source(document))
            assert raised.value.code is ExecutorErrorCode.INVALID_CONFIG, name
        built = await builder.build(PLUGIN.read_bytes())
        assert built.payload.plugin_id == "generic-rest-tool"
    finally:
        await renderer.__aexit__(None, None, None)


@pytest.mark.asyncio
async def test_validator_unknown_endpoint_is_invalid_config() -> None:
    document = base_document()
    document["operations"][0]["endpoint"] = "missing"
    renderer = L1Renderer()
    await renderer.__aenter__()
    try:
        built = await RevisionBuilder(renderer=renderer).build(source(document))
        policy = EgressPolicy(
            (
                EndpointDefinition(
                    "example-api", "https://api.example.test", frozenset({HttpMethod.GET})
                ),
            ),
            resolver=Resolver(),
        )
        with pytest.raises(ExecutorError) as invalid:
            RevisionValidator().validate(built=built, policy=policy)
        assert invalid.value.code is ExecutorErrorCode.INVALID_CONFIG
    finally:
        await renderer.__aexit__(None, None, None)


@pytest.mark.asyncio
async def test_validator_rejects_plaintext_secret_unless_endpoint_opts_in() -> None:
    renderer = L1Renderer()
    await renderer.__aenter__()
    try:
        built = await RevisionBuilder(renderer=renderer).build(PLUGIN.read_bytes())
    finally:
        await renderer.__aexit__(None, None, None)

    methods = frozenset({HttpMethod.GET})
    plaintext = EndpointDefinition("example-api", "http://api.example.test", methods)
    with pytest.raises(ExecutorError) as rejected:
        RevisionValidator().validate(
            built=built,
            policy=EgressPolicy((plaintext,), resolver=Resolver()),
        )
    assert rejected.value.code is ExecutorErrorCode.INVALID_CONFIG

    opted_in = EndpointDefinition(
        "example-api",
        "http://api.example.test",
        methods,
        allow_plaintext_secrets=True,
    )
    validated = RevisionValidator().validate(
        built=built,
        policy=EgressPolicy((opted_in,), resolver=Resolver()),
    )
    assert validated.payload.operations[0].secrets[0].allowed_origin == "http://api.example.test"

    secure = EndpointDefinition("example-api", "https://api.example.test", methods)
    validated_https = RevisionValidator().validate(
        built=built,
        policy=EgressPolicy((secure,), resolver=Resolver()),
    )
    assert (
        validated_https.payload.operations[0].secrets[0].allowed_origin
        == "https://api.example.test"
    )


@pytest.mark.asyncio
async def test_validator_rejects_method_and_body_secret_mismatches() -> None:
    renderer = L1Renderer()
    await renderer.__aenter__()
    try:
        built = await RevisionBuilder(renderer=renderer).build(PLUGIN.read_bytes())
    finally:
        await renderer.__aexit__(None, None, None)
    endpoint = EndpointDefinition(
        "example-api",
        "https://api.example.test",
        frozenset({HttpMethod.GET}),
    )
    policy = EgressPolicy((endpoint,), resolver=Resolver())
    validated = RevisionValidator().validate(built=built, policy=policy)
    assert validated.payload.operations[0].secrets[0].allowed_origin == "https://api.example.test"
    operation = built.payload.operations[0]
    body_secret = SecretDestination(
        reference="body",
        location=SecretLocation.BODY,
        name="body",
        body_path=("token",),
    )
    candidate = replace(
        built,
        payload=replace(
            built.payload,
            operations=(replace(operation, secrets=(body_secret,)),),
        ),
    )
    with pytest.raises(ExecutorError):
        RevisionValidator().validate(built=candidate, policy=policy)
    disallowed = replace(
        built,
        payload=replace(
            built.payload,
            operations=(replace(operation, method=HttpMethod.POST),),
        ),
    )
    with pytest.raises(ExecutorError):
        RevisionValidator().validate(built=disallowed, policy=policy)


class FailingRenderer:
    def __init__(self, code: ErrorCode) -> None:
        self.code = code

    async def parse_yaml(self, source):
        del source
        raise RendererError(self.code)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (ErrorCode.TIMEOUT, ExecutorErrorCode.UNAVAILABLE),
        (ErrorCode.INVALID_CONFIG, ExecutorErrorCode.INVALID_CONFIG),
    ],
)
async def test_renderer_failures_map_to_stable_public_codes(
    code: ErrorCode,
    expected: ExecutorErrorCode,
) -> None:
    builder = RevisionBuilder(renderer=cast(L1Renderer, FailingRenderer(code)))
    with pytest.raises(ExecutorError) as raised:
        await builder.build("schema: value")
    assert raised.value.code is expected
