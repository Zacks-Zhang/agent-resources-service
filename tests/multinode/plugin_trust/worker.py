from __future__ import annotations

import asyncio
import json
import sys
import time
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.plugin_runtime.trust import SequenceConflict, TrustRegistry


class Signer:
    def sign_view(self, payload: dict[str, Any]) -> str:
        return "header.payload.signature"


class Verifier:
    def verify_registry_view(self, payload: dict[str, Any], signature: str) -> bool:
        return signature == "header.payload.signature"

    def verify_policy(self, policy: dict[str, Any], signer_anchor_id: str, signature: str) -> bool:
        return signature == policy["policy_signature"]


def _revocation(sequence: int, suffix: str) -> dict[str, Any]:
    return {
        "revocation_id": f"multiprocess-{suffix}",
        "scope_type": "SYSTEM",
        "scope_id": "SYSTEM",
        "subject_type": "ARTIFACT",
        "subject_id": "plugin-a",
        "plugin_id": "plugin-a",
        "artifact_digest": "sha256:" + "1" * 64,
        "anchor_fingerprint": None,
        "reason": "ARTIFACT_COMPROMISE",
        "evidence_ref": f"audit:multiprocess-{suffix}",
        "recorded_at": "2026-11-30T00:00:00Z",
        "effective_at": "2026-11-30T00:00:00Z",
        "trust_seq": sequence,
        "request_id": f"multiprocess-request-{suffix}",
        "created_by": "admin-1",
    }


async def main() -> int:
    database_url, suffix, sequence, start_at = sys.argv[1:]
    delay = float(start_at) - time.time()
    if delay > 0:
        await asyncio.sleep(delay)
    engine = create_async_engine(database_url, poolclass=NullPool)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    outcome: dict[str, Any]
    try:
        async with factory() as session, session.begin():
            await session.execute(text("SELECT set_config('app.tenant_id', 'SYSTEM', true)"))
            await session.execute(text("SELECT set_config('app.caller_id', 'SYSTEM', true)"))
            registry = TrustRegistry(
                session,
                Signer(),
                Verifier(),
                now=lambda: datetime(2026, 11, 30, tzinfo=UTC),
            )
            try:
                result = await registry.revoke(_revocation(int(sequence), suffix))
                outcome = {"status": "committed", "trust_seq": result.trust_seq}
            except SequenceConflict:
                outcome = {"status": "SequenceConflict"}
    finally:
        await engine.dispose()
    print(json.dumps(outcome, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
