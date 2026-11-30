"""Fail-closed plugin trust registry, views, revocations, and consumers."""

from .contracts import TrustContractError
from .decision import TrustDecisionService
from .errors import (
    IdempotencyConflict,
    RegistryIntegrityError,
    SequenceConflict,
    SignatureVerificationError,
    TrustRegistryError,
)
from .evaluation import PluginTrustEvaluator, TrustEvaluation
from .events import TrustConsumerRepository, TrustEventStore
from .models import (
    AcceptedTrustView,
    ArtifactSignature,
    DecisionCacheKey,
    DecisionCode,
    EvaluationContext,
    EventResult,
    EventStatus,
    MutationMetadata,
    MutationResult,
    TrustDecision,
    TrustLevel,
    TrustRuntime,
    TrustScope,
    TrustScopeType,
)
from .registry import TrustRegistry
from .view import (
    RegistrySigner,
    RevocationIndex,
    SignatureVerifier,
    TrustDecisionCache,
    TrustEventConsumer,
    TrustUnavailable,
    TrustViewGuard,
)

__all__ = [
    "AcceptedTrustView",
    "ArtifactSignature",
    "DecisionCacheKey",
    "DecisionCode",
    "IdempotencyConflict",
    "EvaluationContext",
    "EventResult",
    "EventStatus",
    "MutationMetadata",
    "MutationResult",
    "RegistryIntegrityError",
    "PluginTrustEvaluator",
    "TrustEvaluation",
    "RegistrySigner",
    "RevocationIndex",
    "SequenceConflict",
    "SignatureVerificationError",
    "SignatureVerifier",
    "TrustContractError",
    "TrustDecision",
    "TrustDecisionService",
    "TrustConsumerRepository",
    "TrustDecisionCache",
    "TrustEventStore",
    "TrustEventConsumer",
    "TrustLevel",
    "TrustRegistry",
    "TrustRegistryError",
    "TrustRuntime",
    "TrustScope",
    "TrustScopeType",
    "TrustUnavailable",
    "TrustViewGuard",
]
