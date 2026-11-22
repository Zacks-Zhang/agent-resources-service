from __future__ import annotations

import asyncio
import hashlib
import json
import math
import random
import struct
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

import pytest
from integration.kernel.kernel_steps import aggregate_for
from integration.kernel.runtime import CallerScope, caller_transaction
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.contracts.canonicalization import canonical_bytes
from ars.kernel.audit import AuditRepository
from ars.kernel.events import Aggregate, EventLogRepository

DIGEST = "a" * 64
TRACE = "b" * 32
RFC_BITS = (
    "0000000000000000",
    "8000000000000000",
    "0000000000000001",
    "8000000000000001",
    "7fefffffffffffff",
    "ffefffffffffffff",
    "4340000000000000",
    "c340000000000000",
    "4430000000000000",
    "44b52d02c7e14af5",
    "44b52d02c7e14af6",
    "44b52d02c7e14af7",
    "444b1ae4d6e2ef4e",
    "444b1ae4d6e2ef4f",
    "444b1ae4d6e2ef50",
    "3eb0c6f7a0b5ed8c",
    "3eb0c6f7a0b5ed8d",
    "41b3de4355555553",
    "41b3de4355555554",
    "41b3de4355555555",
    "41b3de4355555556",
    "41b3de4355555557",
    "becbf647612f3696",
    "43143ff3c1cb0959",
)


def _from_bits(bits: str) -> float:
    return struct.unpack(">d", bytes.fromhex(bits))[0]


def _golden_values(total: int = 10000) -> list[float]:
    values = [_from_bits(bits) for bits in RFC_BITS]
    values.extend(
        [
            0.0,
            -0.0,
            5e-324,
            -5e-324,
            1.7976931348623157e308,
            9007199254740992.0,
            -9007199254740992.0,
            295147905179352825856.0,
            1e23,
            1e21,
            1e20,
            1e-6,
            1e-7,
            333333333.33333329,
            333333333.33333325,
            333333333.3333333,
            333333333.3333334,
            333333333.33333343,
            1424953923781206.2,
        ]
    )
    rng = random.Random(0xF05)
    while len(values) < total:
        value = _from_bits(rng.getrandbits(64).to_bytes(8, "big").hex())
        if math.isfinite(value):
            values.append(value)
    return values


def _hash(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


def _source(payload: object) -> str:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


@dataclass(frozen=True)
class EventOverrides:
    event_type: str = "resource.changed"
    schema_version: str = "1.0.0"
    trace_id: str = TRACE
    source: str | None = None
    payload_jcs: bytes | None = None
    payload_hash: str | None = None
    aggregate_seq: int = 1
    advance_head: bool = True


async def _insert_event(
    session: AsyncSession,
    aggregate: Aggregate,
    event_id: str,
    payload: object,
    overrides: EventOverrides = EventOverrides(),
) -> None:
    source = overrides.source if overrides.source is not None else _source(payload)
    payload_jcs = (
        overrides.payload_jcs if overrides.payload_jcs is not None else canonical_bytes(payload)
    )
    payload_hash = (
        overrides.payload_hash if overrides.payload_hash is not None else _hash(payload_jcs)
    )
    if overrides.advance_head:
        await session.execute(
            text(
                """
                INSERT INTO kernel_events.aggregate_heads (
                    domain, tenant_id, caller_id, aggregate_id
                ) VALUES (
                    :domain, :tenant_id, :caller_id, :aggregate_id
                ) ON CONFLICT DO NOTHING
                """
            ),
            {
                "domain": aggregate.domain,
                "tenant_id": aggregate.tenant_id,
                "caller_id": aggregate.caller_id,
                "aggregate_id": aggregate.aggregate_id,
            },
        )
        await session.execute(
            text(
                """
                UPDATE kernel_events.aggregate_heads
                SET last_event_seq = last_event_seq + 1
                WHERE domain = :domain AND tenant_id = :tenant_id
                  AND caller_id = :caller_id AND aggregate_id = :aggregate_id
                """
            ),
            {
                "domain": aggregate.domain,
                "tenant_id": aggregate.tenant_id,
                "caller_id": aggregate.caller_id,
                "aggregate_id": aggregate.aggregate_id,
            },
        )
    await session.execute(
        text(
            """
            INSERT INTO kernel_events.domain_events (
                domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id,
                event_type, occurred_at, schema_version, trace_id, payload,
                payload_source, payload_jcs, payload_hash
            ) VALUES (
                :domain, :tenant_id, :caller_id, :aggregate_id, :aggregate_seq, :event_id,
                :event_type, :occurred_at, :schema_version, :trace_id,
                CAST(:payload AS jsonb), :payload_source, :payload_jcs, :payload_hash
            )
            """
        ),
        {
            "domain": aggregate.domain,
            "tenant_id": aggregate.tenant_id,
            "caller_id": aggregate.caller_id,
            "aggregate_id": aggregate.aggregate_id,
            "aggregate_seq": overrides.aggregate_seq,
            "event_id": event_id,
            "event_type": overrides.event_type,
            "occurred_at": datetime.now(UTC),
            "schema_version": overrides.schema_version,
            "trace_id": overrides.trace_id,
            "payload": source,
            "payload_source": source,
            "payload_jcs": payload_jcs,
            "payload_hash": payload_hash,
        },
    )


async def _insert_audit(
    session: AsyncSession, aggregate: Aggregate, event_id: str, audit_id: str
) -> None:
    await session.execute(
        text(
            """
            INSERT INTO kernel_audit.audit_records (
                audit_id, occurred_at, tenant_id, caller_id, principal_id,
                domain, action, outcome, request_id, trace_id, request_hash,
                resource_digest, reason_code, evidence_hash, event_id,
                event_domain, event_aggregate_id, event_aggregate_seq, source_revision
            ) VALUES (
                :audit_id, :occurred_at, :tenant_id, :caller_id, 'principal-test',
                'model', 'task.create', 'succeeded', 'request-test', :trace_id,
                :request_hash, :resource_digest, 'completed', :evidence_hash,
                :event_id, 'model', :aggregate_id, 1, 1
            )
            """
        ),
        {
            "audit_id": audit_id,
            "occurred_at": datetime.now(UTC),
            "tenant_id": aggregate.tenant_id,
            "caller_id": aggregate.caller_id,
            "trace_id": TRACE,
            "request_hash": "sha256:" + DIGEST,
            "resource_digest": _hash(b"resource"),
            "evidence_hash": _hash(b"evidence"),
            "event_id": event_id,
            "aggregate_id": aggregate.aggregate_id,
        },
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "overrides",
    (
        EventOverrides(event_type="Bad Type"),
        EventOverrides(schema_version="v1"),
        EventOverrides(trace_id="0" * 32),
        EventOverrides(payload_hash="sha256:" + "0" * 64),
    ),
    ids=("event-type", "schema-version", "zero-trace", "payload-hash"),
)
async def test_invalid_direct_event_and_audit_never_commit(
    session_factory: async_sessionmaker[AsyncSession],
    caller_scope: CallerScope,
    overrides: EventOverrides,
) -> None:
    aggregate = aggregate_for(caller_scope, "invalid-event")
    event_id = f"invalid-{uuid.uuid4().hex}"
    with pytest.raises(DBAPIError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await _insert_event(session, aggregate, event_id, {"value": 1}, overrides)

    async with caller_transaction(session_factory, caller_scope) as session:
        events = await session.execute(
            text("SELECT count(*) FROM kernel_events.domain_events WHERE event_id = :event_id"),
            {"event_id": event_id},
        )
        assert events.scalar_one() == 0
    with pytest.raises(DBAPIError) as audit_error:
        async with caller_transaction(session_factory, caller_scope) as session:
            await _insert_audit(session, aggregate, event_id, "audit-invalid")
    assert getattr(audit_error.value.orig, "sqlstate", None) == "A0002"
    async with caller_transaction(session_factory, caller_scope) as session:
        audits = await session.execute(text("SELECT count(*) FROM kernel_audit.audit_records"))
        assert audits.scalar_one() == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload_jcs",
    (
        b'{"b":1,"a":2}',
        b'{ "a": 1 }',
        b"1.0",
        "e\u0301".encode(),
    ),
    ids=("key-order", "whitespace", "number-lexeme", "nfc-nfd"),
)
async def test_noncanonical_payload_jcs_is_rejected(
    session_factory: async_sessionmaker[AsyncSession],
    caller_scope: CallerScope,
    payload_jcs: bytes,
) -> None:
    aggregate = aggregate_for(caller_scope, "noncanonical")
    if payload_jcs == b'{"b":1,"a":2}':
        payload: object = {"a": 2, "b": 1}
    elif payload_jcs == b'{ "a": 1 }':
        payload = {"a": 1}
    elif payload_jcs == b"1.0":
        payload = 1.0
    else:
        payload = "é"
    with pytest.raises(DBAPIError) as error_info:
        async with caller_transaction(session_factory, caller_scope) as session:
            await _insert_event(
                session,
                aggregate,
                f"noncanonical-{uuid.uuid4().hex}",
                payload,
                EventOverrides(payload_jcs=payload_jcs, payload_hash=_hash(payload_jcs)),
            )
    assert getattr(error_info.value.orig, "sqlstate", None) == "22023"


@pytest.mark.asyncio
async def test_source_json_must_match_jsonb(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    aggregate = aggregate_for(caller_scope, "source-mismatch")
    with pytest.raises(DBAPIError) as error_info:
        async with caller_transaction(session_factory, caller_scope) as session:
            await _insert_event(
                session,
                aggregate,
                "source-mismatch-event",
                {"value": 2},
                EventOverrides(source='{"value":1}'),
            )
    assert getattr(error_info.value.orig, "sqlstate", None) == "22023"


@pytest.mark.asyncio
async def test_missing_aggregate_head_is_rejected(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    aggregate = aggregate_for(caller_scope, "missing-head")
    with pytest.raises(DBAPIError) as error_info:
        async with caller_transaction(session_factory, caller_scope) as session:
            await _insert_event(
                session,
                aggregate,
                "missing-head-event",
                {"value": 1},
                EventOverrides(advance_head=False),
            )
    assert getattr(error_info.value.orig, "sqlstate", None) == "22023"


@pytest.mark.asyncio
async def test_aggregate_sequence_must_match_advanced_head(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    aggregate = aggregate_for(caller_scope, "wrong-head-sequence")
    with pytest.raises(DBAPIError) as error_info:
        async with caller_transaction(session_factory, caller_scope) as session:
            await _insert_event(
                session,
                aggregate,
                "wrong-head-sequence-event",
                {"value": 1},
                EventOverrides(aggregate_seq=2),
            )
    assert getattr(error_info.value.orig, "sqlstate", None) == "22023"


@pytest.mark.asyncio
async def test_direct_sql_valid_event_replay_and_audit_use_same_jcs(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    aggregate = aggregate_for(caller_scope, "valid-jcs")
    payload = {
        "z": [1e23, -0.0, 2**68, 5e-324],
        "é": "NFC",
        "e\u0301": "NFD",
        "😀": {"nested": [True, False, None, "  internal  space "]},
    }
    event_id = "valid-jcs-event"
    async with caller_transaction(session_factory, caller_scope) as session:
        await _insert_event(session, aggregate, event_id, payload)
        await _insert_audit(session, aggregate, event_id, "audit-valid-jcs")

    async with caller_transaction(session_factory, caller_scope) as session:
        replayed = await EventLogRepository(session).replay(aggregate)
        assert len(replayed) == 1
        stored = replayed[0]
        assert stored.payload_hash == _hash(canonical_bytes(payload))
        assert stored.payload == payload
        audits = await AuditRepository(session).for_event(
            caller_scope.tenant_id, caller_scope.caller_id, event_id
        )
        assert len(audits) == 1
        assert audits[0].event_aggregate_seq == stored.aggregate_seq
        assert audits[0].source_revision == stored.aggregate_seq


@pytest.mark.asyncio
async def test_large_source_fails_before_unbounded_processing(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    aggregate = aggregate_for(caller_scope, "too-large")
    large = "x" * 1_100_000
    with pytest.raises(DBAPIError) as error_info:
        async with caller_transaction(session_factory, caller_scope) as session:
            await _insert_event(session, aggregate, "too-large-event", large)
    assert getattr(error_info.value.orig, "sqlstate", None) == "54000"


@pytest.mark.asyncio
async def test_database_canonical_and_hash_match_independent_golden(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    async with caller_transaction(session_factory, caller_scope) as session:
        for value in _golden_values():
            result = await session.execute(
                text(
                    "SELECT kernel_events.canonical(CAST(:payload AS jsonb)) AS jcs, "
                    "'sha256:' || lower(encode(sha256(convert_to("
                    "kernel_events.canonical(CAST(:payload AS jsonb)), 'UTF8')), 'hex')) AS digest"
                ),
                {"payload": json.dumps(value)},
            )
            actual, actual_hash = result.one()
            expected = canonical_bytes(value).decode("utf-8")
            assert actual == expected, (value, actual, expected)
            assert actual_hash == _hash(canonical_bytes(value))


@pytest.mark.asyncio
async def test_integer_and_failure_boundaries(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    async with caller_transaction(session_factory, caller_scope) as session:
        await session.scalar(
            text("SELECT kernel_events.validate_integer_tokens(:source)"),
            {"source": str(2**68)},
        )
        valid_source = json.dumps(
            {
                "integer_text": "9007199254740993",
                "escaped_quote": '\\" 9007199254740995',
                "integer": 2**68,
            }
        )
        await session.scalar(
            text("SELECT kernel_events.validate_integer_tokens(:source)"),
            {"source": valid_source},
        )
    for value in (
        2**53 + 1,
        9007199254740993,
        -(2**53) - 1,
        10**400,
        json.dumps({"string": "9007199254740993", "number": 9007199254740993}),
    ):
        with pytest.raises(DBAPIError):
            async with caller_transaction(session_factory, caller_scope) as session:
                await session.scalar(
                    text("SELECT kernel_events.validate_integer_tokens(:source)"),
                    {"source": str(value)},
                )
    for source in ("Infinity", "-Infinity", "NaN"):
        with pytest.raises(DBAPIError):
            async with caller_transaction(session_factory, caller_scope) as session:
                await session.scalar(
                    text(f"SELECT kernel_events.number_from_float(CAST('{source}' AS float8))")
                )
    deep = 0
    for _ in range(66):
        deep = [deep]
    with pytest.raises(DBAPIError) as depth_error:
        async with caller_transaction(session_factory, caller_scope) as session:
            await session.scalar(
                text("SELECT kernel_events.canonical(CAST(:payload AS jsonb))"),
                {"payload": json.dumps(deep)},
            )
    assert getattr(depth_error.value.orig, "sqlstate", None) == "54000"
    with pytest.raises(DBAPIError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await session.scalar(text("SELECT kernel_events.quote(pg_catalog.chr(0))"))


@pytest.mark.parametrize("size", (100_000, 1_000_000), ids=("100k", "1m"))
@pytest.mark.asyncio()
async def test_large_event_string_is_canonicalized_within_deadline(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope, size: int
) -> None:
    aggregate = aggregate_for(caller_scope, f"large-string-{size}")
    event_id = f"large-string-event-{size}"
    payload = {"message": "x" * size}
    expected_jcs = b'{"message":"' + b"x" * size + b'"}'

    async with caller_transaction(session_factory, caller_scope) as session:
        await asyncio.wait_for(_insert_event(session, aggregate, event_id, payload), timeout=10)
        stored = await session.execute(
            text(
                "SELECT payload_jcs, payload_hash FROM kernel_events.domain_events "
                "WHERE event_id = :event_id"
            ),
            {"event_id": event_id},
        )
        actual_jcs, actual_hash = stored.one()
        assert actual_jcs == expected_jcs
        assert actual_hash == _hash(expected_jcs)


@pytest.mark.asyncio()
async def test_large_utf16_keys_and_strings_are_canonicalized_within_deadline(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    aggregate = aggregate_for(caller_scope, "large-utf16")
    event_id = "large-utf16-event"
    emoji_key = "\U0001f600" * 20_000
    private_use_key = "\ue000" * 20_000
    payload = {
        private_use_key: "e\u0301" * 20_000,
        emoji_key: "\U0001f600" * 20_000,
    }
    expected_jcs = (
        b'{"'
        + emoji_key.encode()
        + b'":"'
        + payload[emoji_key].encode()
        + b'","'
        + private_use_key.encode()
        + b'":"'
        + payload[private_use_key].encode()
        + b'"}'
    )

    async with caller_transaction(session_factory, caller_scope) as session:
        await asyncio.wait_for(_insert_event(session, aggregate, event_id, payload), timeout=10)
        actual_jcs = await session.scalar(
            text("SELECT payload_jcs FROM kernel_events.domain_events WHERE event_id = :event_id"),
            {"event_id": event_id},
        )
        assert actual_jcs == expected_jcs
