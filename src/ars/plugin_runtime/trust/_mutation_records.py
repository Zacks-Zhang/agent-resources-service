from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any, cast

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.contracts.canonicalization import canonical_bytes

from ._time import event_time, zulu
from ._view_builder import payload_text
from .contracts import digest_value, validate_event
from .errors import IdempotencyConflict
from .models import MutationResult


@dataclass(frozen=True, slots=True)
class EventIdentity:
    event_id: str
    view_revision: int
    trust_seq: int
    occurred_at: datetime
    evidence_ref: str


@dataclass(frozen=True, slots=True)
class AuditMetadata:
    owner_tenant_id: str
    request_id: str
    actor_id: str
    request_digest: str
    occurred_at: datetime


@dataclass(frozen=True, slots=True)
class ReceiptMetadata:
    request_digest: str
    operation: str
    owner_tenant_id: str
    occurred_at: datetime


def subject_type(operation: str, value: dict[str, Any]) -> str:
    if operation == "POLICY":
        return "POLICY"
    if operation == "REVOCATION":
        return cast(str, value["subject_type"])
    return "TRUST_ROOT" if value["kind"] == "ROOT" else "SIGNING_KEY"


def subject_id(operation: str, value: dict[str, Any]) -> str:
    if operation == "POLICY":
        return f"{value['policy_id']}@{value['policy_version']}"
    return cast(str, value.get("anchor_id") or value["subject_id"])


def event_payload(operation: str, value: dict[str, Any], identity: EventIdentity) -> dict[str, Any]:
    if operation == "REVOCATION":
        reason = cast(str, value["reason"])
        effective = event_time(value["effective_at"])
    elif operation == "POLICY":
        reason = "POLICY_PUBLISHED"
        effective = event_time(value["valid_from"])
    else:
        reason = "ANCHOR_REGISTERED"
        effective = identity.occurred_at
    return validate_event(
        {
            "schema_version": 1,
            "event_id": identity.event_id,
            "scope_type": value["scope_type"],
            "scope_id": value["scope_id"],
            "trust_seq": identity.trust_seq,
            "trust_view_revision": identity.view_revision,
            "subject_type": subject_type(operation, value),
            "subject_id": subject_id(operation, value),
            "reason": reason,
            "effective_at": zulu(effective),
            "evidence_ref": identity.evidence_ref,
        }
    )


async def insert_event(session: AsyncSession, event: dict[str, Any], owner_tenant_id: str) -> None:
    await session.execute(
        text(
            """
            INSERT INTO plugin_trust.events (
              scope_type, scope_id, owner_tenant_id, trust_seq, event_id,
              trust_view_revision, subject_type, subject_id, reason,
              effective_at, evidence_ref, payload_source, payload_jcs, payload_hash
            ) VALUES (
              :scope_type, :scope_id, :owner_tenant_id, :trust_seq, :event_id,
              :trust_view_revision, :subject_type, :subject_id, :reason,
              :effective_at, :evidence_ref, :payload_source, :payload_jcs, :payload_hash
            )
            """
        ),
        {
            **event,
            "owner_tenant_id": owner_tenant_id,
            "effective_at": event_time(event["effective_at"]),
            "payload_source": payload_text(event),
            "payload_jcs": canonical_bytes(event),
            "payload_hash": digest_value(event),
        },
    )


async def insert_audit(
    session: AsyncSession, event: dict[str, Any], metadata: AuditMetadata
) -> None:
    parameters = {
        "audit_id": "audit_" + event["event_id"].removeprefix("ptevt_"),
        "request_id": metadata.request_id,
        "scope_type": event["scope_type"],
        "scope_id": event["scope_id"],
        "owner_tenant_id": metadata.owner_tenant_id,
        "trust_seq": event["trust_seq"],
        "trust_view_revision": event["trust_view_revision"],
        "event_id": event["event_id"],
        "actor_id": metadata.actor_id,
        "action": event["reason"],
        "request_digest": metadata.request_digest,
        "occurred_at": metadata.occurred_at,
    }
    await session.execute(
        text(
            """
            INSERT INTO plugin_trust.audit_records (
              audit_id, request_id, scope_type, scope_id, owner_tenant_id,
              trust_seq, trust_view_revision, event_id, actor_id, action,
              request_digest, occurred_at
            ) VALUES (
              :audit_id, :request_id, :scope_type, :scope_id, :owner_tenant_id,
              :trust_seq, :trust_view_revision, :event_id, :actor_id, :action,
              :request_digest, :occurred_at
            )
            """
        ),
        parameters,
    )
    await session.execute(
        text(
            """
            INSERT INTO plugin_trust.outbox (
              event_id, scope_type, scope_id, owner_tenant_id, trust_seq
            ) VALUES (:event_id, :scope_type, :scope_id, :owner_tenant_id, :trust_seq)
            """
        ),
        parameters,
    )


async def existing_receipt(
    session: AsyncSession,
    request_id: str,
    request_digest: str,
    operation: str,
    owner_tenant_id: str,
) -> MutationResult | None:
    row = (
        (
            await session.execute(
                text(
                    """
                SELECT payload_digest, operation, result_source
                FROM plugin_trust.request_receipts
                WHERE owner_tenant_id = :owner_tenant_id AND request_id = :request_id
                """
                ),
                {"owner_tenant_id": owner_tenant_id, "request_id": request_id},
            )
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        return None
    if row["payload_digest"] != request_digest or row["operation"] != operation:
        raise IdempotencyConflict()
    value = json.loads(row["result_source"])
    return MutationResult(
        value["request_id"],
        value["event_id"],
        value["view_revision"],
        value["trust_seq"],
        True,
    )


async def remember_receipt(
    session: AsyncSession, result: MutationResult, metadata: ReceiptMetadata
) -> None:
    event = (
        await session.execute(
            text(
                "SELECT scope_type, scope_id FROM plugin_trust.events "
                "WHERE owner_tenant_id = :owner_tenant_id AND event_id = :event_id"
            ),
            {"owner_tenant_id": metadata.owner_tenant_id, "event_id": result.event_id},
        )
    ).one()
    source = json.dumps(
        {
            "request_id": result.request_id,
            "event_id": result.event_id,
            "view_revision": result.view_revision,
            "trust_seq": result.trust_seq,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    await session.execute(
        text(
            """
            INSERT INTO plugin_trust.request_receipts (
              request_id, scope_type, scope_id, owner_tenant_id, operation,
              payload_digest, event_id, trust_seq, view_revision,
              result_source, created_at
            ) VALUES (
              :request_id, :scope_type, :scope_id, :owner_tenant_id, :operation,
              :payload_digest, :event_id, :trust_seq, :view_revision,
              :result_source, :created_at
            )
            """
        ),
        {
            "request_id": result.request_id,
            "scope_type": event[0],
            "scope_id": event[1],
            "owner_tenant_id": metadata.owner_tenant_id,
            "operation": metadata.operation,
            "payload_digest": metadata.request_digest,
            "event_id": result.event_id,
            "trust_seq": result.trust_seq,
            "view_revision": result.view_revision,
            "result_source": source,
            "created_at": metadata.occurred_at,
        },
    )
