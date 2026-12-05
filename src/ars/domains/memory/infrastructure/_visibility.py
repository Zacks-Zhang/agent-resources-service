"""item scope 可见性 SQL 片段：单条读取与检索共用同一规则。

每个维度：已验证 actor 的维度为空 → item 对应列必须为 NULL；否则 item 对应列要么为 NULL，
要么逐列等于 actor 的值。非空过滤要求 item 必须带该维度。
"""

from __future__ import annotations

from collections.abc import Mapping

from ars.domains.memory.domain.scope import MemoryScopeRef

Filters = Mapping[str, Mapping[str, str] | None]

_DIMENSIONS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("user", ("user_issuer", "user_subject")),
    ("agent", ("agent_issuer", "agent_id")),
    ("session", ("session_issuer", "session_id", "session_epoch")),
)


def visibility_clauses(
    prefix: str, ref: MemoryScopeRef, params: dict[str, object], filters: Filters | None = None
) -> list[str]:
    """返回可直接用 AND 连接的 SQL 片段；参数以列名写入 params。"""

    values: dict[str, tuple[str | None, ...]] = {
        "user": (ref.user_issuer, ref.user_subject),
        "agent": (ref.agent_issuer, ref.agent_id),
        "session": (ref.session_issuer, ref.session_id, ref.session_epoch),
    }
    clauses: list[str] = []
    for name, dimension_columns in _DIMENSIONS:
        dimension = values[name]
        if dimension[0] is None:
            clauses.extend(f"{prefix}{column} IS NULL" for column in dimension_columns)
            continue
        equal: list[str] = []
        for column, value in zip(dimension_columns, dimension, strict=True):
            params[column] = value
            equal.append(f"{prefix}{column} = :{column}")
        if filters is None or filters.get(name) is None:
            absent = " OR ".join(f"{prefix}{column} IS NULL" for column in dimension_columns)
            clauses.append(f"({absent} OR {' AND '.join(equal)})")
        else:
            clauses.append(f"({' AND '.join(equal)})")
    return clauses
