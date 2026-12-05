"""知识 provider：KnowledgeProviderSPI v1 协议、内建实现与确定性解析/切分。

子模块按需导入（PEP 562）：builtin 依赖 application.services，而 composition root 又依赖
infrastructure，急切导入会形成循环初始化。
"""

from importlib import import_module
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ars.domains.knowledge.providers.builtin import BuiltinKnowledgeProvider
    from ars.domains.knowledge.providers.capabilities import (
        CAPABILITIES,
        ProviderCapabilities,
    )
    from ars.domains.knowledge.providers.parsing import ChunkDraft, ParseError, parse_and_chunk
    from ars.domains.knowledge.providers.spi import KnowledgeProviderSPI

__all__ = [
    "CAPABILITIES",
    "BuiltinKnowledgeProvider",
    "ChunkDraft",
    "KnowledgeProviderSPI",
    "ParseError",
    "ProviderCapabilities",
    "parse_and_chunk",
]

_EXPORTS = {
    "CAPABILITIES": "ars.domains.knowledge.providers.capabilities",
    "ProviderCapabilities": "ars.domains.knowledge.providers.capabilities",
    "BuiltinKnowledgeProvider": "ars.domains.knowledge.providers.builtin",
    "ChunkDraft": "ars.domains.knowledge.providers.parsing",
    "ParseError": "ars.domains.knowledge.providers.parsing",
    "parse_and_chunk": "ars.domains.knowledge.providers.parsing",
    "KnowledgeProviderSPI": "ars.domains.knowledge.providers.spi",
}


def __getattr__(name: str) -> object:
    module = _EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return getattr(import_module(module), name)
