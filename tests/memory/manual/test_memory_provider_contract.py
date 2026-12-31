"""MemoryProviderSPI v1 契约：capabilities 结构冻结并与默认 provider 一致。"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import asdict, fields

import pytest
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


def _require_capability_contract(candidate: Mapping[str, object]) -> None:
    assert set(candidate) == set(FROZEN_CAPABILITIES), "exact six fields required"
    provider_id = candidate["provider_id"]
    assert isinstance(provider_id, str) and IDENTIFIER.fullmatch(provider_id) is not None
    protocol_version = candidate["protocol_version"]
    assert isinstance(protocol_version, str) and VERSION.fullmatch(protocol_version) is not None
    for name in ("supports_vector_search", "supports_extraction", "supports_external_forget"):
        assert type(candidate[name]) is bool, name
    max_top_k = candidate["max_top_k"]
    assert isinstance(max_top_k, int) and not isinstance(max_top_k, bool), "max_top_k must be int"
    assert 1 <= max_top_k <= MAX_TOP_K_LIMIT, "max_top_k out of range"


def test_builtin_capabilities_match_frozen_contract() -> None:
    capabilities = _capabilities()
    assert {item.name for item in fields(ProviderCapabilities)} == set(FROZEN_CAPABILITIES)
    actual = asdict(capabilities)
    _require_capability_contract(actual)
    assert actual == FROZEN_CAPABILITIES


def test_frozen_contract_oracle_accepts_builtin_and_rejects_each_capability_drift() -> None:
    """共享 oracle 接受 builtin/SPI 冻结值，并逐项拒绝字段结构与类型/范围漂移。"""

    builtin = asdict(_capabilities())
    _require_capability_contract(builtin)
    assert builtin == FROZEN_CAPABILITIES

    drifts = [
        {key: value for key, value in builtin.items() if key != "max_top_k"},
        {**builtin, "unexpected": True},
    ]
    for field, values in {
        "provider_id": ("", "builtin memory", "x" * 257, 7),
        "protocol_version": ("1.0", "v1.0.0", "0.1.0", 100),
        "supports_vector_search": ("no", 1),
        "supports_extraction": (0, None),
        "supports_external_forget": ("false", 1),
        "max_top_k": (0, 1001, True, 100.0, "100"),
    }.items():
        drifts.extend({**builtin, field: value} for value in values)
    for candidate in drifts:
        with pytest.raises(AssertionError):
            _require_capability_contract(candidate)
