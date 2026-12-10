"""应用层结果类型：注册表命令返回线上视图，调用返回协议适配器渲染的原字节。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from ars.domains.model.ports import UnitOfWork

__all__ = ["InvocationResult", "RegistryResult", "UnitOfWork"]


@dataclass(frozen=True, slots=True, kw_only=True)
class RegistryResult:
    """注册表命令结果：状态码、线上 JSON 视图与是否为幂等重放。"""

    status_code: int
    body: Mapping[str, object]
    replayed: bool


@dataclass(frozen=True, slots=True, kw_only=True)
class InvocationResult:
    """调用结果：渲染后的原状态码、字节与白名单头；重放时原样返回首次持久化的内容。"""

    status_code: int
    body: bytes
    headers: Mapping[str, str]
    replayed: bool
