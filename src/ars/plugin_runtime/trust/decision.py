from __future__ import annotations

import json
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from datetime import datetime
from threading import RLock
from typing import Any, cast

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ._time import event_time
from ._view_builder import ViewBuilder, ViewSnapshot
from .contracts import TrustContractError, digest_value, validate_envelope
from .evaluation import PluginTrustEvaluator, TrustEvaluation
from .models import (
    AcceptedTrustView,
    ArtifactSignature,
    DecisionCacheKey,
    DecisionCode,
    EvaluationContext,
    TrustDecision,
)
from .view import (
    RevocationIndex,
    SignatureVerifier,
    TrustDecisionCache,
    TrustUnavailable,
    TrustViewGuard,
)

_MAX_VERIFIED_VIEWS = 256


class TrustDecisionService:
    """Read a registry-published view and evaluate without holding a signing key."""

    def __init__(
        self,
        session: AsyncSession,
        verifier: SignatureVerifier,
        *,
        decision_cache: TrustDecisionCache | None = None,
    ) -> None:
        self.session = session
        self.verifier = verifier
        self._decisions = decision_cache or TrustDecisionCache()
        self._verified: OrderedDict[
            tuple[str, str, int, str], tuple[AcceptedTrustView, ViewSnapshot]
        ] = OrderedDict()
        self._max_revisions: dict[tuple[str, str], int] = {}
        self._revision_lock = RLock()

    async def evaluate(
        self,
        *,
        artifact: Mapping[str, Any],
        signatures: Sequence[ArtifactSignature],
        context: EvaluationContext,
    ) -> TrustDecision:
        inputs = self._validated_inputs(artifact, signatures)
        if inputs is None:
            return TrustDecision.denied(DecisionCode.ENVELOPE_INVALID, "contract rejected")
        envelope, evidence = inputs
        now = context.now
        await self._set_context(context)
        accepted, revision, payload_hash = await self._view_metadata(context, now=now)
        self._observe_revision(context, revision)
        view = accepted.payload
        cache_key = self._cache_key(context, envelope, evidence, view)
        watermark = self._watermark(view)
        cached = self._decisions.get(
            cache_key,
            view_fence=(revision, payload_hash),
            revocation_watermark=watermark,
            now=now,
        )
        if cached is not None:
            return cached

        verified_key = (context.tenant_id, context.caller_id, revision, payload_hash)
        cached_view = self._verified.get(verified_key)
        if cached_view is None:
            accepted, snapshot = await self._load_and_verify(
                context, expected_revision=revision, expected_hash=payload_hash, now=now
            )
            cached_view = (accepted, snapshot)
            self._remember_verified(verified_key, cached_view)
        else:
            accepted, snapshot = cached_view
        decision = PluginTrustEvaluator.evaluate(
            TrustEvaluation(
                envelope,
                evidence,
                snapshot.policies,
                snapshot.anchors,
                list(accepted.revocations),
                context,
            )
        )
        if decision.allowed:
            self._decisions.put(
                cache_key,
                decision,
                view_fence=(revision, payload_hash),
                revocation_watermark=watermark,
                valid_until=self._decision_valid_until(snapshot, now),
            )
        return decision

    @staticmethod
    def _validated_inputs(
        artifact: Mapping[str, Any],
        signatures: Sequence[ArtifactSignature],
    ) -> tuple[dict[str, Any], tuple[ArtifactSignature, ...]] | None:
        try:
            envelope = validate_envelope(dict(artifact))
            evidence = tuple(signatures)
        except (TrustContractError, KeyError, TypeError, ValueError):
            return None
        if any(not isinstance(signature, ArtifactSignature) for signature in evidence):
            return None
        return envelope, evidence

    async def _view_metadata(
        self, context: EvaluationContext, *, now: datetime
    ) -> tuple[AcceptedTrustView, int, str]:
        row = (
            await self.session.execute(
                text(
                    """
                    SELECT
                      head.view_revision,
                      view.payload_source,
                      view.payload_hash,
                      index.payload_source,
                      view.revocation_index_ref,
                      view.revocation_index_digest,
                      COALESCE((
                        SELECT jsonb_agg(jsonb_build_object(
                          'scope_type', scope_type,
                          'scope_id', scope_id,
                          'trust_seq', trust_seq
                        ) ORDER BY scope_type, scope_id)::text
                        FROM plugin_trust.scope_heads
                      ), '[]')
                    FROM plugin_trust.registry_heads head
                    LEFT JOIN LATERAL (
                        SELECT
                          payload_source,
                          payload_hash,
                          view_revision,
                          revocation_index_ref,
                          revocation_index_digest
                        FROM plugin_trust.views
                        WHERE context_scope_type = 'CALLER'
                          AND context_scope_id = :caller_id
                          AND owner_tenant_id = :tenant_id
                        ORDER BY view_revision DESC
                        LIMIT 1
                    ) view ON true
                    LEFT JOIN plugin_trust.revocation_indexes index
                      ON index.index_ref = view.revocation_index_ref
                     AND index.index_digest = view.revocation_index_digest
                    WHERE head.singleton
                    """
                ),
                {"caller_id": context.caller_id, "tenant_id": context.tenant_id},
            )
        ).one_or_none()
        if row is None or row[1] is None:
            raise TrustUnavailable("signed view unavailable")
        try:
            view = json.loads(row[1])
        except (TypeError, ValueError):
            raise TrustUnavailable("signed view contract") from None
        if not isinstance(view, dict):
            raise TrustUnavailable("signed view contract")
        revision = view.get("view_revision")
        if isinstance(revision, bool) or not isinstance(revision, int):
            raise TrustUnavailable("signed view contract")
        heads = json.loads(row[6])
        if (
            row[2] != digest_value(view)
            or view.get("scope_revisions") != heads
            or view.get("revocation_watermark") != heads
        ):
            raise TrustUnavailable("signed view revision is stale or corrupt")
        index = self._index_from_payload(row[3], revision)
        if row[4] != index.ref or row[5] != index.digest:
            raise TrustUnavailable("revocation index digest mismatch")
        accepted = TrustViewGuard(self.verifier).accept(
            view, index, local_revision=revision - 1, now=now
        )
        return accepted, revision, cast(str, row[2])

    async def _load_and_verify(
        self,
        context: EvaluationContext,
        *,
        expected_revision: int,
        expected_hash: str,
        now: datetime,
    ) -> tuple[AcceptedTrustView, ViewSnapshot]:
        row = (
            await self.session.execute(
                text(
                    """
                    WITH latest_anchors AS (
                        SELECT DISTINCT ON (
                          owner_tenant_id, scope_type, scope_id, anchor_id
                        )
                          anchor_id, payload_source, record_revision
                        FROM plugin_trust.anchors
                        ORDER BY owner_tenant_id, scope_type, scope_id,
                                 anchor_id, record_revision DESC
                    ), latest_policies AS (
                        SELECT DISTINCT ON (scope_type, scope_id, policy_id)
                          payload_source, scope_type, scope_id, policy_id, policy_version
                        FROM plugin_trust.policies
                        ORDER BY scope_type, scope_id, policy_id, policy_version DESC
                    ), selected_view AS (
                        SELECT * FROM plugin_trust.views
                        WHERE context_scope_type = 'CALLER'
                          AND context_scope_id = :caller_id
                          AND owner_tenant_id = :tenant_id
                        ORDER BY view_revision DESC LIMIT 1
                    )
                    SELECT
                      head.view_revision,
                      view.view_revision,
                      view.payload_source,
                      view.payload_hash,
                      index.payload_source,
                      ARRAY(SELECT payload_source FROM latest_policies
                        ORDER BY scope_type, scope_id, policy_id)::text[],
                      ARRAY(SELECT payload_source FROM latest_anchors
                        ORDER BY anchor_id)::text[],
                      COALESCE((
                        SELECT jsonb_agg(jsonb_build_object(
                          'scope_type', scope_type,
                          'scope_id', scope_id,
                          'trust_seq', trust_seq
                        ) ORDER BY scope_type, scope_id)::text
                        FROM plugin_trust.scope_heads
                      ), '[]')
                    FROM plugin_trust.registry_heads head
                    LEFT JOIN selected_view view ON true
                    LEFT JOIN plugin_trust.revocation_indexes index
                      ON index.index_ref = view.revocation_index_ref
                     AND index.index_digest = view.revocation_index_digest
                    WHERE head.singleton
                    """
                ),
                {"caller_id": context.caller_id, "tenant_id": context.tenant_id},
            )
        ).one_or_none()
        if row is None or row[2] is None:
            raise TrustUnavailable("signed view unavailable")
        if row[1] != expected_revision or row[3] != expected_hash:
            raise TrustUnavailable("signed view revision changed")
        view = json.loads(row[2])
        index = self._index_from_payload(row[4], cast(int, row[1]))
        policies = [json.loads(item) for item in row[5]]
        anchors = [json.loads(item) for item in row[6]]
        heads = json.loads(row[7])
        if (
            view["policy_digests"] != ViewBuilder._policy_digests(policies)
            or view["anchor_states"] != ViewBuilder._anchor_states(anchors)
            or view.get("scope_revisions") != heads
            or view.get("revocation_watermark") != heads
        ):
            raise TrustUnavailable("signed view facts changed")
        accepted = TrustViewGuard(self.verifier).accept(
            view, index, local_revision=cast(int, row[1]) - 1, now=now
        )
        snapshot = ViewSnapshot(view, index, policies, anchors, list(index.revocations), heads)
        return accepted, snapshot

    @staticmethod
    def _index_from_payload(payload_source: str, revision: int) -> RevocationIndex:
        try:
            payload = json.loads(payload_source)
        except (TypeError, ValueError):
            raise TrustUnavailable("revocation index contract") from None
        if not isinstance(payload, dict):
            raise TrustUnavailable("revocation index contract")
        if payload.get("view_revision") != revision or payload.get("schema_version") != 1:
            raise TrustUnavailable("revocation index revision mismatch")
        revocations = payload.get("revocations")
        if not isinstance(revocations, list):
            raise TrustUnavailable("revocation index contract")
        try:
            return RevocationIndex.build(revocations, revision)
        except (TrustContractError, ValueError):
            raise TrustUnavailable("revocation index contract") from None

    @staticmethod
    def _watermark(view: Mapping[str, Any]) -> tuple[tuple[str, str, int], ...]:
        return tuple(
            sorted(
                (
                    cast(str, item["scope_type"]),
                    cast(str, item["scope_id"]),
                    cast(int, item["trust_seq"]),
                )
                for item in cast(list[dict[str, Any]], view["revocation_watermark"])
            )
        )

    @staticmethod
    def _cache_key(
        context: EvaluationContext,
        artifact: Mapping[str, Any],
        signatures: Sequence[ArtifactSignature],
        view: Mapping[str, Any],
    ) -> DecisionCacheKey:
        policy_digests = tuple(
            sorted(cast(str, item["policy_digest"]) for item in view["policy_digests"])
        )
        signers = tuple(sorted(cast(list[str], artifact["signer_key_ids"])))
        evidence = tuple(
            sorted((signature.anchor_id, signature.algorithm) for signature in signatures)
        )
        return DecisionCacheKey(
            context.tenant_id,
            context.caller_id,
            cast(str, artifact["plugin_id"]),
            cast(str, artifact["artifact_digest"]),
            signers,
            evidence,
            context.trust_level.value,
            cast(str, artifact["runtime"]),
            policy_digests,
        )

    def _remember_verified(
        self,
        key: tuple[str, str, int, str],
        value: tuple[AcceptedTrustView, ViewSnapshot],
    ) -> None:
        self._verified[key] = value
        self._verified.move_to_end(key)
        if len(self._verified) > _MAX_VERIFIED_VIEWS:
            self._verified.popitem(last=False)

    def _observe_revision(self, context: EvaluationContext, revision: int) -> None:
        key = (context.tenant_id, context.caller_id)
        with self._revision_lock:
            previous = self._max_revisions.get(key, 0)
            if revision < previous:
                raise TrustUnavailable("view revision cannot roll back")
            self._max_revisions[key] = revision

    @staticmethod
    def _decision_valid_until(snapshot: ViewSnapshot, now: datetime) -> datetime:
        candidates = [event_time(str(snapshot.view["expires_at"]))]
        for policy in snapshot.policies:
            if policy["valid_until"] is not None:
                valid_until = event_time(policy["valid_until"])
                if valid_until > now:
                    candidates.append(valid_until)
        for anchor in snapshot.anchors:
            not_after = event_time(anchor["not_after"])
            if not_after > now:
                candidates.append(not_after)
            if anchor["retire_at"] is not None:
                retire_at = event_time(anchor["retire_at"])
                if retire_at > now:
                    candidates.append(retire_at)
        for revocation in snapshot.revocations:
            effective = event_time(revocation["effective_at"])
            if effective > now:
                candidates.append(effective)
        return min(candidates)

    async def _set_context(self, context: EvaluationContext) -> None:
        await self.session.execute(
            text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
            {"tenant_id": context.tenant_id},
        )
        await self.session.execute(
            text("SELECT set_config('app.caller_id', :caller_id, true)"),
            {"caller_id": context.caller_id},
        )
