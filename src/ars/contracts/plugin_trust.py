"""Canonical plugin-envelope digest and policy invariants."""

from collections.abc import Mapping
from hashlib import sha256
from typing import cast

from ars.contracts.canonicalization import canonical_bytes

_ARTIFACT_ENVELOPE_FIELDS = (
    "plugin_id",
    "version",
    "runtime",
    "spi_major",
    "spi_minor",
    "artifact_digest",
    "sbom_digest",
    "provenance_digest",
    "signer_key_ids",
    "signing_time",
)


def plugin_artifact_envelope_digest(envelope: Mapping[str, object]) -> str:
    """Digest the canonical envelope, never the unspecified artifact binary bytes."""
    preimage = {name: envelope[name] for name in _ARTIFACT_ENVELOPE_FIELDS}
    digest_input = b"plugin-artifact-envelope/v1" + canonical_bytes(preimage)
    return f"sha256:{sha256(digest_input).hexdigest()}"


def validate_policy(policy: Mapping[str, object]) -> None:
    """Check linear policy history and a satisfiable signature threshold.

    Callers must validate the object against plugin-trust-policy.schema.json first.
    """
    version = cast(int, policy["policy_version"])
    supersedes = cast(int | None, policy.get("supersedes_revision"))
    if version == 1:
        if supersedes is not None:
            raise ValueError("initial policy must not supersede a revision")
    elif supersedes != version - 1:
        raise ValueError("policy must supersede the immediately preceding revision")
    required = cast(int, policy["required_signatures"])
    anchors = cast(list[object], policy["allowed_anchor_ids"])
    if required > len(anchors):
        raise ValueError("required signatures exceed allowed anchors")
