from copy import deepcopy
from dataclasses import replace
from typing import cast

import pytest
from identity_security_support import (
    NOW,
    FactSource,
    caller,
    claims,
    key_fact,
    sign_claims,
    signing_key,
)

from ars.kernel.identity import CallerActorVerifier, IdentityVerificationError

pytestmark = pytest.mark.asyncio


def _mutate(path: tuple[str, ...], value: object) -> dict[str, object]:
    result = deepcopy(claims())
    target: dict[str, object] = result
    for name in path[:-1]:
        target = cast(dict[str, object], target[name])
    target[path[-1]] = value
    return result


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("iss",), "https://other.example"),
        (("aud",), "ars://other"),
        (("caller_id",), "caller-b"),
        (("tenant_id",), "tenant-b"),
        (("workspace_scope",), ["workspace-b"]),
        (("end_user", "issuer"), "https://other-idp.example"),
        (("agent", "id"), "agent-b"),
        (("scope",), ["tasks:write"]),
    ],
)
async def test_signed_identity_and_scope_escalation_is_rejected(
    path: tuple[str, ...], value: object
) -> None:
    key = signing_key()
    source = FactSource.valid(key)
    token = sign_claims(key, _mutate(path, value))
    with pytest.raises(IdentityVerificationError):
        await CallerActorVerifier(source).verify(
            token, caller(), "ars://resource", "workspace-a", now=NOW
        )
    assert source.calls == ["key"]


async def test_agent_scope_must_be_subset_of_caller_and_key_intersection() -> None:
    key = signing_key()
    reduced_caller = replace(caller(), scopes=("tasks:write",))
    with pytest.raises(IdentityVerificationError) as caught:
        await CallerActorVerifier(FactSource.valid(key)).verify(
            sign_claims(key), reduced_caller, "ars://resource", "workspace-a", now=NOW
        )
    assert caught.value.reason == "scope_escalation"


async def test_client_endpoint_and_workspace_are_exact_bindings() -> None:
    key = signing_key()
    rotated_key = replace(key_fact(key), allowed_client_ids=("client-b",))
    source = FactSource.valid(key).changed(signing_key=rotated_key)
    with pytest.raises(IdentityVerificationError):
        await CallerActorVerifier(source).verify(
            sign_claims(key), caller(), "ars://resource", "workspace-a", now=NOW
        )
