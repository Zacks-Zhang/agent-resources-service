"""文档版本 ACL 的 SQL 谓词：检索下推与返回前二次校验共用同一规则。

每个维度：已验证 actor 的维度为空 → 版本对应列必须为 NULL；否则版本对应列要么全为 NULL，
要么逐列等于 actor 的值。带非空过滤时版本必须精确匹配该维度（过滤只能收窄）。
"""

from __future__ import annotations

from ars.domains.knowledge.domain.scope import AclVisibility

_DIMENSIONS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("user", ("acl_user_issuer", "acl_user_subject")),
    ("agent", ("acl_agent_issuer", "acl_agent_id")),
    ("session", ("acl_session_issuer", "acl_session_id", "acl_session_epoch")),
)


def acl_values(visibility: AclVisibility) -> dict[str, tuple[str | None, ...]]:
    acl = visibility.acl
    return {
        "user": (acl.user_issuer, acl.user_subject),
        "agent": (acl.agent_issuer, acl.agent_id),
        "session": (acl.session_issuer, acl.session_id, acl.session_epoch),
    }


def acl_filters(visibility: AclVisibility) -> dict[str, object | None]:
    return {"user": visibility.user, "agent": visibility.agent, "session": visibility.session}


def acl_clauses(prefix: str, visibility: AclVisibility, params: dict[str, object]) -> list[str]:
    """返回可直接用 AND 连接的 SQL 片段；参数以列名写入 params，值全部参数化。"""

    values = acl_values(visibility)
    filters = acl_filters(visibility)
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
        if filters[name] is None:
            absent = " OR ".join(f"{prefix}{column} IS NULL" for column in dimension_columns)
            clauses.append(f"({absent} OR {' AND '.join(equal)})")
        else:
            clauses.append(f"({' AND '.join(equal)})")
    return clauses
