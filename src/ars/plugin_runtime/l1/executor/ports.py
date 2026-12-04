from __future__ import annotations

from typing import Protocol

from ars.plugin_runtime.egress_policy import SecretMaterial

from .models import ExecutorAuditEvent, ToolInvocationContext


class SecretProvider(Protocol):
    async def resolve(
        self,
        *,
        reference: str,
        context: ToolInvocationContext,
    ) -> SecretMaterial: ...


class AuditSink(Protocol):
    async def emit(self, event: ExecutorAuditEvent) -> None: ...


class NullAuditSink:
    async def emit(self, event: ExecutorAuditEvent) -> None:
        del event
