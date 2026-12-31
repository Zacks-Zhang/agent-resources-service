"""记忆 provider 冻结能力契约：SPI 与北向 REST 共用的单一真值。"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ProviderCapabilities:
    provider_id: str
    protocol_version: str
    supports_vector_search: bool
    supports_extraction: bool
    supports_external_forget: bool
    max_top_k: int


BUILTIN_CAPABILITIES = ProviderCapabilities(
    provider_id="builtin-memory",
    protocol_version="1.0.0",
    supports_vector_search=False,
    supports_extraction=False,
    supports_external_forget=False,
    max_top_k=100,
)
