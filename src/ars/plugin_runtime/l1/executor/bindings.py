from __future__ import annotations

from dataclasses import dataclass

from ars.plugin_runtime.egress_policy import EgressLimits, EgressPolicy, IsolatedHttpPool
from ars.plugin_runtime.l1.revisions import TrustGateway

from .ports import AuditSink, SecretProvider


@dataclass(frozen=True, slots=True)
class EgressRuntime:
    pool_domain: str
    policy: EgressPolicy
    pool: IsolatedHttpPool
    limits: EgressLimits


@dataclass(frozen=True, slots=True)
class ExecutorServices:
    trust_gateway: TrustGateway
    secret_provider: SecretProvider
    audit: AuditSink
