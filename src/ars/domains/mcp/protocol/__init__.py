"""Frozen MCP types with lazy exports that keep raw helpers lightweight."""

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .generated import core, tasks
    from .typed import classify_result, parse_content_block

__all__ = ["classify_result", "core", "parse_content_block", "tasks"]


def __getattr__(name: str) -> Any:
    if name not in __all__:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name = ".generated" if name in {"core", "tasks"} else ".typed"
    value = getattr(import_module(module_name, __name__), name)
    globals()[name] = value
    return value
