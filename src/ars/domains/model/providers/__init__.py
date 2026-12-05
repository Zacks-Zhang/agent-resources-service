"""模型 provider：ModelProviderSPI v1 类型化端口与默认 direct-model 实现。"""

from ars.domains.model.providers.direct_model import (
    PROTOCOL_VERSION,
    PROVIDER_ID,
    DirectModelProvider,
    EgressPolicyCache,
    EnvironmentSecretProvider,
)
from ars.domains.model.providers.spi import (
    ChatMessage,
    ChatRequest,
    ChatResult,
    EmbeddingRequest,
    EmbeddingResult,
    EncodingFormat,
    EndpointBinding,
    ModelProviderSPI,
    ProviderContext,
    ProviderError,
    ProviderErrorCode,
    RerankRequest,
    RerankResult,
    SecretResolver,
)

__all__ = [
    "ChatMessage",
    "ChatRequest",
    "ChatResult",
    "DirectModelProvider",
    "EgressPolicyCache",
    "EmbeddingRequest",
    "EmbeddingResult",
    "EncodingFormat",
    "EndpointBinding",
    "EnvironmentSecretProvider",
    "ModelProviderSPI",
    "PROTOCOL_VERSION",
    "PROVIDER_ID",
    "ProviderContext",
    "ProviderError",
    "ProviderErrorCode",
    "RerankRequest",
    "RerankResult",
    "SecretResolver",
]
