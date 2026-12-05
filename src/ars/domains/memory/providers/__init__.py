"""记忆 provider：MemoryProviderSPI v1 协议、内置实现与“无外部 provider”实现。

子模块按需导入（PEP 562）：builtin 依赖 application.services，而 composition root 又依赖
external，急切导入会形成循环初始化。
"""

from importlib import import_module
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ars.domains.memory.providers.builtin import BuiltinMemoryProvider
    from ars.domains.memory.providers.external import NoExternalMemoryProvider
    from ars.domains.memory.providers.spi import MemoryProviderSPI, ProviderCapabilities

__all__ = [
    "BuiltinMemoryProvider",
    "MemoryProviderSPI",
    "NoExternalMemoryProvider",
    "ProviderCapabilities",
]

_EXPORTS = {
    "BuiltinMemoryProvider": "ars.domains.memory.providers.builtin",
    "NoExternalMemoryProvider": "ars.domains.memory.providers.external",
    "MemoryProviderSPI": "ars.domains.memory.providers.spi",
    "ProviderCapabilities": "ars.domains.memory.providers.spi",
}


def __getattr__(name: str) -> object:
    module = _EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return getattr(import_module(module), name)
