from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, cast

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from ars.contracts.canonicalization import canonical_bytes

from ._mutation_records import (
    AuditMetadata,
    EventIdentity,
    ReceiptMetadata,
    event_payload,
    existing_receipt,
    insert_audit,
    insert_event,
    remember_receipt,
    subject_id,
    subject_type,
)
from ._mutation_sql import (
    anchor_insert,
    insert_anchor_identity,
    policy_insert,
    revocation_insert,
    set_context,
)
from ._time import event_time
from ._validation import RegistryValidator
from ._view_builder import ViewBuilder, ViewContext, payload_text
from .contracts import (
    TrustContractError,
    digest_value,
)
from .errors import (
    IdempotencyConflict,
    RegistryIntegrityError,
    SequenceConflict,
    SignatureVerificationError,
)
from .models import MutationResult, TrustScope
from .view import SignatureVerifier


@dataclass(frozen=True, slots=True)
class MutationCommand:
    operation: str
    request_id: str
    actor_id: str
    occurred_at: datetime
    tenant_id: str | None
    evidence_ref: str


@dataclass(frozen=True, slots=True)
class FactWrite:
    revision: int
    sequence: int
    owner_tenant_id: str
    occurred_at: datetime


@dataclass(frozen=True, slots=True)
class ScopeContext:
    tenant_id: str
    caller_id: str
    owner_tenant_id: str


def context_for(scope_type: str, scope_id: str, tenant_id: str | None) -> ScopeContext:
    if scope_type == "SYSTEM" and scope_id == "SYSTEM":
        return ScopeContext("SYSTEM", "SYSTEM", "SYSTEM")
    if scope_type == "TENANT" and tenant_id in (None, scope_id):
        return ScopeContext(scope_id, "*", scope_id)
    if scope_type == "CALLER" and tenant_id:
        return ScopeContext(tenant_id, scope_id, tenant_id)
    raise TrustContractError("trust-scope")


class TrustMutationStore:
    def __init__(
        self,
        session: AsyncSession,
        verifier: SignatureVerifier,
        views: ViewBuilder,
    ) -> None:
        self.session = session
        self.verifier = verifier
        self.views = views
        self.validator = RegistryValidator(session)

    async def next_sequence(self, scope: TrustScope, tenant_id: str | None) -> int:
        context = context_for(scope.scope_type.value, scope.scope_id, tenant_id)
        await set_context(self.session, context.tenant_id, context.caller_id)
        value = await self.session.execute(
            text(
                """
                SELECT COALESCE((
                    SELECT trust_seq FROM plugin_trust.scope_heads
                    WHERE scope_type = :scope_type AND scope_id = :scope_id
                      AND owner_tenant_id = :owner_tenant_id
                ), 0) + 1
                """
            ),
            {
                "scope_type": scope.scope_type.value,
                "scope_id": scope.scope_id,
                "owner_tenant_id": context.owner_tenant_id,
            },
        )
        return value.scalar_one()

    async def execute(self, value: dict[str, Any], command: MutationCommand) -> MutationResult:
        occurred_at = command.occurred_at
        scope = TrustScope(cast(str, value["scope_type"]), cast(str, value["scope_id"]))
        context = context_for(scope.scope_type.value, scope.scope_id, command.tenant_id)
        request_digest = digest_value(
            {
                "operation": command.operation,
                "owner_tenant_id": context.owner_tenant_id,
                "scope_type": scope.scope_type.value,
                "scope_id": scope.scope_id,
                "value": value,
            }
        )
        try:
            async with self.session.begin_nested():
                await set_context(self.session, context.tenant_id, context.caller_id)
                await self.session.execute(
                    text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                    {
                        "key": (
                            f"plugin-trust-request:{context.owner_tenant_id}:{command.request_id}"
                        )
                    },
                )
                replay = await existing_receipt(
                    self.session,
                    command.request_id,
                    request_digest,
                    command.operation,
                    context.owner_tenant_id,
                )
                if replay is not None:
                    return replay
                await self.validator.validate_subject(
                    command.operation, value, context.owner_tenant_id
                )
                revision, sequence = await self._reserve_sequence(scope, context.owner_tenant_id)
                requested = value.get("trust_seq")
                if requested is not None and requested != sequence:
                    raise SequenceConflict()
                event_id = "ptevt_" + digest_value(
                    {
                        "request_id": command.request_id,
                        "view_revision": revision,
                        "subject_type": subject_type(command.operation, value),
                        "subject_id": subject_id(command.operation, value),
                    }
                ).removeprefix("sha256:")
                await self._insert_fact(
                    command.operation,
                    value,
                    FactWrite(
                        revision,
                        sequence,
                        context.owner_tenant_id,
                        occurred_at,
                    ),
                )
                event = event_payload(
                    command.operation,
                    value,
                    EventIdentity(
                        event_id,
                        revision,
                        sequence,
                        occurred_at,
                        command.evidence_ref,
                    ),
                )
                await insert_event(self.session, event, context.owner_tenant_id)
                await insert_audit(
                    self.session,
                    event,
                    AuditMetadata(
                        context.owner_tenant_id,
                        command.request_id,
                        command.actor_id,
                        request_digest,
                        occurred_at,
                    ),
                )
                result = MutationResult(command.request_id, event_id, revision, sequence)
                await remember_receipt(
                    self.session,
                    result,
                    ReceiptMetadata(
                        request_digest,
                        command.operation,
                        context.owner_tenant_id,
                        occurred_at,
                    ),
                )
                await self.views.snapshot(
                    ViewContext(
                        scope.scope_type.value,
                        scope.scope_id,
                        context.owner_tenant_id,
                        context.tenant_id,
                        context.caller_id,
                        occurred_at,
                    )
                )
                return result
        except (
            IdempotencyConflict,
            SequenceConflict,
            SignatureVerificationError,
            TrustContractError,
        ):
            raise
        except SQLAlchemyError as error:
            code = getattr(getattr(error, "orig", None), "sqlstate", None)
            raise RegistryIntegrityError(code) from None

    async def _reserve_sequence(self, scope: TrustScope, owner_tenant_id: str) -> tuple[int, int]:
        revision = (
            await self.session.execute(
                text(
                    "UPDATE plugin_trust.registry_heads "
                    "SET view_revision = view_revision + 1 "
                    "WHERE singleton RETURNING view_revision"
                )
            )
        ).scalar_one()
        await self.session.execute(
            text(
                """
                INSERT INTO plugin_trust.scope_heads
                  (scope_type, scope_id, owner_tenant_id, trust_seq)
                VALUES (:scope_type, :scope_id, :owner_tenant_id, 0)
                ON CONFLICT DO NOTHING
                """
            ),
            {
                "scope_type": scope.scope_type.value,
                "scope_id": scope.scope_id,
                "owner_tenant_id": owner_tenant_id,
            },
        )
        sequence = (
            await self.session.execute(
                text(
                    """
                    UPDATE plugin_trust.scope_heads SET trust_seq = trust_seq + 1
                    WHERE scope_type = :scope_type AND scope_id = :scope_id
                      AND owner_tenant_id = :owner_tenant_id
                    RETURNING trust_seq
                    """
                ),
                {
                    "scope_type": scope.scope_type.value,
                    "scope_id": scope.scope_id,
                    "owner_tenant_id": owner_tenant_id,
                },
            )
        ).scalar_one()
        return revision, sequence

    async def _insert_fact(self, operation: str, value: dict[str, Any], write: FactWrite) -> None:
        parameters = {
            **value,
            "owner_tenant_id": write.owner_tenant_id,
            "view_revision": write.revision,
            "trust_seq": write.sequence,
            "payload_source": payload_text(value),
            "payload_jcs": canonical_bytes(value),
            "payload_hash": digest_value(value),
            "created_at": write.occurred_at,
        }
        if operation == "POLICY":
            await self.session.execute(policy_insert(), parameters)
        elif operation == "ANCHOR":
            await insert_anchor_identity(
                self.session, value, write.owner_tenant_id, parse_time=event_time
            )
            parameters.update(
                not_before=event_time(value["not_before"]),
                not_after=event_time(value["not_after"]),
                retire_at=(
                    event_time(value["retire_at"]) if value["retire_at"] is not None else None
                ),
            )
            await self.session.execute(anchor_insert(), parameters)
        else:
            parameters.update(
                recorded_at=event_time(value["recorded_at"]),
                effective_at=event_time(value["effective_at"]),
            )
            await self.session.execute(revocation_insert(), parameters)
