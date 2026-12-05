"""领域对象到原生 JSON 视图：永不输出 base_url、secret_ref 或请求/响应正文。"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import UTC, datetime

from ars.domains.model.domain.models import Model, ModelCapabilities, ModelEndpoint, RouteRevision

from .commands import capabilities_mapping

__all__ = [
    "capabilities_view",
    "endpoint_view",
    "model_list",
    "model_view",
    "openai_models_view",
    "route_revision_view",
]


def timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def model_view(model: Model) -> dict[str, object]:
    return {
        "model_id": model.model_id,
        "display_name": model.display_name,
        "capabilities": capabilities_mapping(model.capabilities),
        "max_context_tokens": model.max_context_tokens,
        "max_output_tokens": model.max_output_tokens,
    }


def endpoint_view(endpoint: ModelEndpoint) -> dict[str, object]:
    return {
        "endpoint_id": endpoint.endpoint_id,
        "model_id": endpoint.model_id,
        "provider_id": endpoint.provider_id,
        "provider_model_id": endpoint.provider_model_id,
        "data_region": endpoint.data_region,
    }


def route_revision_view(revision: RouteRevision) -> dict[str, object]:
    return {
        "alias": revision.alias,
        "revision": revision.revision,
        "model_id": revision.model_id,
        "candidates": [
            {"endpoint_id": candidate.endpoint_id, "weight": candidate.weight}
            for candidate in revision.candidates
        ],
        "policy": {
            "allow_failover": revision.policy.allow_failover,
            "data_region": revision.policy.data_region,
        },
        "published_at": timestamp(revision.published_at),
    }


def model_list(
    entries: Iterable[tuple[str, RouteRevision, ModelCapabilities]],
) -> dict[str, object]:
    return {
        "object": "list",
        "data": [
            {
                "alias": alias,
                "model_id": revision.model_id,
                "route_revision": revision.revision,
                "capabilities": capabilities_mapping(capabilities),
            }
            for alias, revision, capabilities in entries
        ],
    }


def capabilities_view(*, alias: str, revision: int, model: Model) -> dict[str, object]:
    capabilities = model.capabilities
    profiles = [
        name
        for name, satisfied in (
            ("chat_completions", capabilities.chat),
            ("embeddings", capabilities.embedding),
        )
        if satisfied
    ]
    return {
        "alias": alias,
        "model_id": model.model_id,
        "route_revision": revision,
        "capabilities": capabilities_mapping(capabilities),
        "limits": {
            "max_context_tokens": model.max_context_tokens,
            "max_output_tokens": model.max_output_tokens,
        },
        "profiles": profiles,
        "execution_modes": ["sync"],
        "stream": False,
        "responses": False,
        "batches": False,
    }


def openai_models_view(items: Sequence[tuple[str, datetime]]) -> dict[str, object]:
    return {
        "object": "list",
        "data": [
            {
                "id": alias,
                "object": "model",
                "created": int(published_at.timestamp()),
                "owned_by": "ars",
            }
            for alias, published_at in items
        ],
    }
