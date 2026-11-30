from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any, cast

from sqlalchemy.ext.asyncio import AsyncSession

from ._mutation_store import MutationCommand, TrustMutationStore
from ._time import event_time
from ._view_builder import ViewBuilder, ViewContext, ViewSnapshot
from .contracts import validate_anchor, validate_policy, validate_revocation
from .errors import SignatureVerificationError
from .evaluation import PluginTrustEvaluator, TrustEvaluation
from .models import (
    AcceptedTrustView,
    ArtifactSignature,
    EvaluationContext,
    MutationMetadata,
    MutationResult,
    TrustDecision,
    TrustScope,
)
from .view import RegistrySigner, SignatureVerifier, TrustUnavailable, TrustViewGuard


class TrustRegistry:
    def __init__(
        self,
        session: AsyncSession,
        signer: RegistrySigner,
        verifier: SignatureVerifier,
        *,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self.session = session
        self.signer = signer
        self.verifier = verifier
        self._clock = now or (lambda: datetime.now(UTC))
        self._views = ViewBuilder(session, signer)
        self._mutations = TrustMutationStore(session, verifier, self._views)

    async def next_trust_seq(self, scope: TrustScope, *, tenant_id: str | None = None) -> int:
        return await self._mutations.next_sequence(scope, tenant_id)

    async def register_anchor(
        self, anchor: Mapping[str, Any], metadata: MutationMetadata
    ) -> MutationResult:
        value = validate_anchor(dict(anchor))
        return await self._mutations.execute(
            value,
            MutationCommand(
                "ANCHOR",
                metadata.request_id,
                metadata.actor_id,
                metadata.occurred_at,
                metadata.tenant_id,
                metadata.evidence_ref or f"request:{metadata.request_id}",
            ),
        )

    async def register_policy(
        self, policy: Mapping[str, Any], metadata: MutationMetadata
    ) -> MutationResult:
        value = validate_policy(dict(policy))
        signer = cast(str, value["signer_anchor_id"])
        try:
            valid = self.verifier.verify_policy(
                dict(value), signer, cast(str, value["policy_signature"])
            )
        except Exception:
            valid = False
        if not valid:
            raise SignatureVerificationError()
        return await self._mutations.execute(
            value,
            MutationCommand(
                "POLICY",
                metadata.request_id,
                metadata.actor_id,
                metadata.occurred_at,
                metadata.tenant_id,
                metadata.evidence_ref or f"request:{metadata.request_id}",
            ),
        )

    async def revoke(
        self,
        revocation: Mapping[str, Any],
        *,
        occurred_at: datetime | None = None,
        tenant_id: str | None = None,
    ) -> MutationResult:
        value = validate_revocation(dict(revocation))
        return await self._mutations.execute(
            value,
            MutationCommand(
                "REVOCATION",
                cast(str, value["request_id"]),
                cast(str, value["created_by"]),
                occurred_at or event_time(cast(str, value["recorded_at"])),
                tenant_id,
                cast(str, value["evidence_ref"]),
            ),
        )

    async def _accepted_snapshot(
        self, context: EvaluationContext, *, persist: bool
    ) -> tuple[AcceptedTrustView, ViewSnapshot]:
        now = self._clock()
        snapshot = await self._views.snapshot(
            ViewContext(
                "CALLER",
                context.caller_id,
                context.tenant_id,
                context.tenant_id,
                context.caller_id,
                now,
                persist,
            )
        )
        if snapshot is None:
            raise TrustUnavailable("signed view unavailable")
        guard = TrustViewGuard(self.verifier)
        accepted = guard.accept(snapshot.view, snapshot.index, local_revision=0, now=now)
        return accepted, snapshot

    async def current_view(
        self, context: EvaluationContext, *, persist: bool = False
    ) -> AcceptedTrustView:
        accepted, _ = await self._accepted_snapshot(context, persist=persist)
        return accepted

    async def evaluate(
        self,
        *,
        artifact: Mapping[str, Any],
        signatures: list[ArtifactSignature],
        context: EvaluationContext,
    ) -> TrustDecision:
        accepted, snapshot = await self._accepted_snapshot(context, persist=False)
        return PluginTrustEvaluator.evaluate(
            TrustEvaluation(
                artifact,
                signatures,
                snapshot.policies,
                snapshot.anchors,
                list(accepted.revocations),
                context,
            )
        )
