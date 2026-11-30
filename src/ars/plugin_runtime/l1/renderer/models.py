from __future__ import annotations

import hashlib
from typing import NoReturn, SupportsIndex


def template_digest(source: str) -> str:
    return "sha256:" + hashlib.sha256(source.encode("utf-8")).hexdigest()


class CompiledTemplate:
    """Opaque reviewed source with a public content digest and AST size."""

    __slots__ = ("_ast_nodes", "_digest", "_source")

    def __init__(self, *, source: str, digest: str, ast_nodes: int) -> None:
        self._source = source
        self._digest = digest
        self._ast_nodes = ast_nodes

    @property
    def digest(self) -> str:
        return self._digest

    @property
    def ast_nodes(self) -> int:
        return self._ast_nodes

    def __repr__(self) -> str:
        return f"CompiledTemplate(digest={self._digest!r}, ast_nodes={self._ast_nodes})"

    def __reduce_ex__(self, protocol: SupportsIndex) -> NoReturn:
        del protocol
        raise TypeError("CompiledTemplate source is not serializable")

    def __getstate__(self) -> NoReturn:
        raise TypeError("CompiledTemplate source is not serializable")
