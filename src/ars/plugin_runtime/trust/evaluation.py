from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, cast

from .contracts import (
    TrustContractError,
    validate_anchor,
    validate_envelope,
    validate_policy,
    validate_revocation,
)
from .models import (
    AnchorState,
    ArtifactSignature,
    DecisionCode,
    EvaluationContext,
    TrustDecision,
    TrustLevel,
    TrustScope,
    TrustScopeType,
)
from .view import visible_anchor_ids_are_unique


@dataclass(frozen=True, slots=True)
class TrustEvaluation:
    artifact: Mapping[str, Any]
    signatures: Sequence[ArtifactSignature]
    policies: Sequence[Mapping[str, Any]]
    anchors: Sequence[Mapping[str, Any]]
    revocations: Sequence[Mapping[str, Any]]
    context: EvaluationContext


@dataclass(frozen=True, slots=True)
class _PolicyCheck:
    policies: Sequence[dict[str, Any]]
    current: Sequence[dict[str, Any]]
    artifact: Mapping[str, Any]
    revocations: Sequence[dict[str, Any]]
    context: EvaluationContext
    digests: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _SignatureMatch:
    artifact: Mapping[str, Any]
    signatures: Sequence[ArtifactSignature]
    policies: Sequence[dict[str, Any]]
    anchors: Mapping[str, dict[str, Any]]
    context: EvaluationContext
    revoked_fingerprints: set[str]


def _timestamp(value: object) -> datetime:
    if not isinstance(value, str):
        raise TrustContractError("timestamp")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _strings(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise TrustContractError("string-array")
    return tuple(value)


def _scope(item: Mapping[str, Any]) -> TrustScope:
    return TrustScope(cast(str, item["scope_type"]), cast(str, item["scope_id"]))


def _applicable(item: Mapping[str, Any], context: EvaluationContext) -> bool:
    scope = _scope(item)
    return scope.key in {candidate.key for candidate in context.scopes}


def _latest_policies(
    policies: Sequence[dict[str, Any]],
) -> dict[tuple[str, str, str], dict[str, Any]]:
    latest: dict[tuple[str, str, str], dict[str, Any]] = {}
    for policy in policies:
        key = (_scope(policy).key[0], _scope(policy).key[1], cast(str, policy["policy_id"]))
        current = latest.get(key)
        if current is None or cast(int, policy["policy_version"]) > cast(
            int, current["policy_version"]
        ):
            latest[key] = policy
    return latest


def _level_satisfies(actual: TrustLevel, minimum: TrustLevel) -> bool:
    if minimum is TrustLevel.UNTRUSTED:
        return actual in {
            TrustLevel.UNTRUSTED,
            TrustLevel.REVIEWED_TRUSTED,
            TrustLevel.BUILTIN,
        }
    if minimum is TrustLevel.REVIEWED_TRUSTED:
        return actual in {TrustLevel.REVIEWED_TRUSTED, TrustLevel.BUILTIN}
    return actual is TrustLevel.BUILTIN


def _strongest_level(policies: Sequence[dict[str, Any]]) -> TrustLevel:
    levels = [TrustLevel(cast(str, policy["minimum_trust_level"])) for policy in policies]
    if TrustLevel.BUILTIN in levels:
        return TrustLevel.BUILTIN
    if TrustLevel.REVIEWED_TRUSTED in levels:
        return TrustLevel.REVIEWED_TRUSTED
    return TrustLevel.UNTRUSTED


def _runtime_allowed(artifact: Mapping[str, Any], policies: Sequence[dict[str, Any]]) -> bool:
    runtime = cast(str, artifact["runtime"])
    return all(runtime in _strings(policy["allowed_runtime"]) for policy in policies)


def _policy_active(policy: Mapping[str, Any], now: datetime) -> bool:
    if policy["status"] != "ACTIVE":
        return False
    start = _timestamp(policy["valid_from"])
    until = policy["valid_until"]
    return start <= now and (until is None or now < _timestamp(until))


def _anchor_usable(anchor: Mapping[str, Any], now: datetime, revoked: set[str]) -> bool:
    fingerprint = cast(str, anchor["public_key_fingerprint"])
    if fingerprint in revoked:
        return False
    state = AnchorState(cast(str, anchor["state"]))
    if state not in {AnchorState.ACTIVE, AnchorState.RETIRING}:
        return False
    start = _timestamp(anchor["not_before"])
    end = _timestamp(anchor["not_after"])
    retire = anchor["retire_at"]
    return start <= now < end and (retire is None or now < _timestamp(retire))


def _chain(
    anchor_id: str,
    anchors: Mapping[str, dict[str, Any]],
    now: datetime,
    revoked: set[str],
) -> tuple[dict[str, Any], ...] | None:
    result: list[dict[str, Any]] = []
    current_id: str | None = anchor_id
    seen: set[str] = set()
    while current_id is not None:
        if current_id in seen:
            return None
        seen.add(current_id)
        anchor = anchors.get(current_id)
        if anchor is None or not _anchor_usable(anchor, now, revoked):
            return None
        result.append(anchor)
        current_id = cast(str | None, anchor["parent_anchor_id"])
        if current_id is None and anchor["kind"] != "ROOT":
            return None
    return tuple(result)


def _scope_applies(anchor: Mapping[str, Any], context: EvaluationContext) -> bool:
    scope = _scope(anchor)
    return scope in context.scopes


def _matched_signatures(request: _SignatureMatch) -> tuple[tuple[str, ...], bool]:
    artifact = request.artifact
    signatures = request.signatures
    policies = request.policies
    anchors = request.anchors
    context = request.context
    revoked_fingerprints = request.revoked_fingerprints
    expected_ids = tuple(cast(list[str], artifact["signer_key_ids"]))
    supplied_ids = tuple(signature.anchor_id for signature in signatures)
    if len(set(supplied_ids)) != len(supplied_ids) or set(supplied_ids) != set(expected_ids):
        return (), False
    algorithms = set.intersection(
        *[set(_strings(policy["signature_algorithm_allowlist"])) for policy in policies]
    )
    allowed_ids = set.intersection(
        *[set(_strings(policy["allowed_anchor_ids"])) for policy in policies]
    )
    matched: list[str] = []
    for policy in policies:
        chain = _chain(
            cast(str, policy["signer_anchor_id"]), anchors, context.now, revoked_fingerprints
        )
        if chain is None or not _scope_applies(chain[0], context):
            return (), False
    for signature in signatures:
        anchor = anchors.get(signature.anchor_id)
        if (
            signature.anchor_id not in allowed_ids
            or signature.algorithm not in algorithms
            or anchor is None
            or not _scope_applies(anchor, context)
        ):
            continue
        if _chain(signature.anchor_id, anchors, context.now, revoked_fingerprints) is not None:
            matched.append(signature.anchor_id)
    required = max(cast(int, policy["required_signatures"]) for policy in policies)
    return tuple(sorted(matched)), len(matched) >= required


def _revoked_fingerprints(
    revocations: Sequence[dict[str, Any]], context: EvaluationContext
) -> set[str]:
    values = {
        cast(str, item["anchor_fingerprint"])
        for item in revocations
        if item["subject_type"] in {"SIGNING_KEY", "TRUST_ROOT"} and _applicable(item, context)
    }
    return values


def _policy_revoked(policy: Mapping[str, Any], revocations: Sequence[dict[str, Any]]) -> bool:
    subject = f"{policy['policy_id']}@{policy['policy_version']}"
    return any(
        item["subject_type"] == "POLICY" and item["subject_id"] == subject for item in revocations
    )


def _artifact_revoked(artifact: Mapping[str, Any], revocations: Sequence[dict[str, Any]]) -> bool:
    return any(
        item["subject_type"] == "ARTIFACT"
        and item["plugin_id"] == artifact["plugin_id"]
        and item["artifact_digest"] == artifact["artifact_digest"]
        for item in revocations
    )


class PluginTrustEvaluator:
    """Evaluate closed F02 mappings against current facts and verified signatures."""

    @staticmethod
    def evaluate(request: TrustEvaluation) -> TrustDecision:
        validated = _validate_evaluation(request)
        if validated is None:
            return _deny(DecisionCode.ENVELOPE_INVALID, "contract rejected")
        envelope, policies, anchors, revocations = validated
        context = request.context
        current = [
            policy for policy in _latest_policies(policies).values() if _applicable(policy, context)
        ]
        applicable = [
            item
            for item in revocations
            if _applicable(item, context) and _timestamp(item["effective_at"]) <= context.now
        ]
        digests = tuple(sorted(cast(str, policy["policy_digest"]) for policy in current))
        denial = _policy_denial(
            _PolicyCheck(
                policies,
                current,
                envelope,
                applicable,
                context,
                digests,
            )
        )
        if denial is not None:
            return denial
        assert current
        anchors_by_id = {cast(str, item["anchor_id"]): item for item in anchors}
        matched, threshold = _matched_signatures(
            _SignatureMatch(
                envelope,
                request.signatures,
                current,
                anchors_by_id,
                context,
                _revoked_fingerprints(applicable, context),
            )
        )
        if not threshold:
            return _deny(DecisionCode.SIGNATURE_DENIED, "signature denied", digests)
        return TrustDecision.trusted(matched, digests)


def _validate_evaluation(
    request: TrustEvaluation,
) -> (
    tuple[
        dict[str, Any],
        list[dict[str, Any]],
        list[dict[str, Any]],
        list[dict[str, Any]],
    ]
    | None
):
    try:
        anchors = [validate_anchor(dict(item)) for item in request.anchors]
        if not visible_anchor_ids_are_unique(anchors):
            raise TrustContractError("anchor-identity")
        return (
            validate_envelope(dict(request.artifact)),
            [validate_policy(dict(item)) for item in request.policies],
            anchors,
            [validate_revocation(dict(item)) for item in request.revocations],
        )
    except TrustContractError:
        return None


def _policy_denial(check: _PolicyCheck) -> TrustDecision | None:
    context = check.context
    current = check.current
    digests = check.digests
    system_available = any(
        policy["scope_type"] == TrustScopeType.SYSTEM.value and policy["scope_id"] == "SYSTEM"
        for policy in current
    )
    configured = {_scope(policy).key for policy in current}
    incomplete_scope = any(
        any(_scope(policy).key == scope.key for policy in check.policies)
        and scope.key not in configured
        for scope in context.scopes
    )
    conditions = (
        (
            not system_available,
            DecisionCode.POLICY_UNAVAILABLE,
            "system policy unavailable",
        ),
        (
            incomplete_scope or any(not _policy_active(policy, context.now) for policy in current),
            DecisionCode.POLICY_INACTIVE,
            "policy inactive",
        ),
        (
            any(_policy_revoked(policy, check.revocations) for policy in current),
            DecisionCode.POLICY_REVOKED,
            "policy revoked",
        ),
        (
            not _runtime_allowed(check.artifact, current),
            DecisionCode.RUNTIME_DENIED,
            "runtime denied",
        ),
        (
            not _level_satisfies(context.trust_level, _strongest_level(current)),
            DecisionCode.TRUST_LEVEL_DENIED,
            "trust level denied",
        ),
        (
            _artifact_revoked(check.artifact, check.revocations),
            DecisionCode.ARTIFACT_REVOKED,
            "artifact revoked",
        ),
    )
    match = next(
        ((code, reason) for denied, code, reason in conditions if denied),
        None,
    )
    return None if match is None else _deny(match[0], match[1], digests)


def _deny(code: DecisionCode, reason: str, digests: tuple[str, ...] = ()) -> TrustDecision:
    return TrustDecision.denied(code, reason, digests)
