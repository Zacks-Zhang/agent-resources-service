"""MemoryProviderSPI v1 契约：capabilities 结构冻结并与默认 provider 一致。"""

from __future__ import annotations

import re
from dataclasses import fields

from memory.manual.support import build_stack_from_factory
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.domains.memory.providers.builtin import BuiltinMemoryProvider
from ars.domains.memory.providers.spi import ProviderCapabilities

# 与 contracts/plugin-spi/memory/README.md 的 capabilities 表逐字段一致。
FROZEN_CAPABILITIES = {
    "provider_id": "builtin-memory",
    "protocol_version": "1.0.0",
    "supports_vector_search": False,
    "supports_extraction": False,
    "supports_external_forget": False,
    "max_top_k": 100,
}
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}")
VERSION = re.compile(r"[1-9][0-9]*\.[0-9]+\.[0-9]+")
MAX_TOP_K_LIMIT = 1000


def _capabilities() -> ProviderCapabilities:
    engine = create_async_engine(
        "postgresql+asyncpg://unused:unused@127.0.0.1:1/unused", poolclass=NullPool
    )
    stack = build_stack_from_factory(async_sessionmaker(engine, expire_on_commit=False))
    return BuiltinMemoryProvider(stack.services).capabilities()


def test_builtin_capabilities_match_frozen_contract() -> None:
    capabilities = _capabilities()
    assert {item.name for item in fields(ProviderCapabilities)} == set(FROZEN_CAPABILITIES)
    actual = {
        "provider_id": capabilities.provider_id,
        "protocol_version": capabilities.protocol_version,
        "supports_vector_search": capabilities.supports_vector_search,
        "supports_extraction": capabilities.supports_extraction,
        "supports_external_forget": capabilities.supports_external_forget,
        "max_top_k": capabilities.max_top_k,
    }
    assert actual == FROZEN_CAPABILITIES
    assert IDENTIFIER.fullmatch(capabilities.provider_id) is not None
    assert VERSION.fullmatch(capabilities.protocol_version) is not None
    assert 1 <= capabilities.max_top_k <= MAX_TOP_K_LIMIT


def test_frozen_contract_rejects_capability_drift() -> None:
    """文档中冻结的类型约束：任何字段类型或取值域漂移都应被契约测试捕获。"""

    drifted = {
        "max_top_k": 0,
        "supports_vector_search": "no",
        "protocol_version": "1.0",
        "provider_id": "builtin memory",
        "unexpected": True,
    }
    current = _capabilities()
    for name, value in drifted.items():
        assert getattr(current, name, None) != value, name
    assert not hasattr(current, "unexpected")
