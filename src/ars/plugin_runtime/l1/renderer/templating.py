from __future__ import annotations

from typing import Any

from jinja2 import StrictUndefined, Template, TemplateSyntaxError, UndefinedError, nodes
from jinja2.runtime import LoopContext
from jinja2.sandbox import SandboxedEnvironment

from .errors import ErrorCode, RendererError
from .json_stream import validate_json_bytes
from .limits import RendererLimits
from .models import template_digest

_FILTERS = ("default", "length", "string", "trim")
_TESTS = ("boolean", "defined", "mapping", "none", "number", "sequence", "string", "undefined")
_BANNED_NODES = (
    nodes.Assign,
    nodes.AssignBlock,
    nodes.Add,
    nodes.Call,
    nodes.CallBlock,
    nodes.Concat,
    nodes.Dict,
    nodes.Div,
    nodes.Extends,
    nodes.FloorDiv,
    nodes.FilterBlock,
    nodes.FromImport,
    nodes.Import,
    nodes.Include,
    nodes.List,
    nodes.Macro,
    nodes.Mod,
    nodes.Mul,
    nodes.Pow,
    nodes.Sub,
    nodes.Tuple,
    nodes.With,
)
_LOOP_ATTRIBUTES = {
    "index",
    "index0",
    "revindex",
    "revindex0",
    "first",
    "last",
    "length",
}


class JsonSandboxedEnvironment(SandboxedEnvironment):
    def getattr(self, obj: Any, attribute: str) -> Any:
        if type(obj) is dict and not attribute.startswith("_") and attribute in obj:
            return obj[attribute]
        if isinstance(obj, LoopContext) and attribute in _LOOP_ATTRIBUTES:
            return super().getattr(obj, attribute)
        return self.undefined(obj=obj, name=attribute)

    def getitem(self, obj: Any, argument: Any) -> Any:
        if type(obj) is dict and type(argument) is str:
            if not argument.startswith("_") and argument in obj:
                return obj[argument]
        elif type(obj) is list and type(argument) is int and -len(obj) <= argument < len(obj):
            return obj[argument]
        return self.undefined(obj=obj, name=argument)


def _environment() -> JsonSandboxedEnvironment:
    environment = JsonSandboxedEnvironment(
        autoescape=False,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=False,
        undefined=StrictUndefined,
    )
    filters = {name: environment.filters[name] for name in _FILTERS}
    tests = {name: environment.tests[name] for name in _TESTS}
    environment.globals.clear()
    environment.filters.clear()
    environment.filters.update(filters)
    environment.tests.clear()
    environment.tests.update(tests)
    return environment


def _inspect_ast(tree: nodes.Template, limits: RendererLimits) -> int:
    all_nodes = list(tree.find_all(nodes.Node))
    count = len(all_nodes)
    if count > limits.ast_nodes:
        raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
    for node in all_nodes:
        if isinstance(node, _BANNED_NODES):
            raise RendererError(ErrorCode.INVALID_CONFIG)
        if isinstance(node, nodes.Name) and node.name.startswith("_"):
            raise RendererError(ErrorCode.INVALID_CONFIG)
        if isinstance(node, nodes.Getattr) and node.attr.startswith("_"):
            raise RendererError(ErrorCode.INVALID_CONFIG)
        if isinstance(node, nodes.Getitem):
            argument = node.arg
            if not isinstance(argument, nodes.Const):
                raise RendererError(ErrorCode.INVALID_CONFIG)
            if isinstance(argument.value, str) and argument.value.startswith("_"):
                raise RendererError(ErrorCode.INVALID_CONFIG)
    return count


def compile_template(source: str, limits: RendererLimits) -> tuple[Template, str, int]:
    if len(source.encode("utf-8")) > limits.template_bytes:
        raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
    environment = _environment()
    try:
        tree = environment.parse(source)
        ast_nodes = _inspect_ast(tree, limits)
        template = environment.from_string(source)
    except (TemplateSyntaxError, RecursionError) as error:
        raise RendererError(ErrorCode.INVALID_CONFIG) from error
    return template, template_digest(source), ast_nodes


def _context(root: Any) -> dict[str, Any]:
    context = dict(root) if isinstance(root, dict) else {}
    context["input"] = root
    return context


def render_template(
    source: str,
    root: object,
    digest: str,
    limits: RendererLimits,
):
    validate_json_bytes(root, limit=limits.input_bytes, depth=limits.input_depth)
    if template_digest(source) != digest:
        raise RendererError(ErrorCode.INVALID_CONFIG)
    template, compiled_digest, _ = compile_template(source, limits)
    if compiled_digest != digest:
        raise RendererError(ErrorCode.INVALID_CONFIG)
    context = _context(root)
    try:
        for chunk in template.generate(**context):
            if not isinstance(chunk, str):
                raise RendererError(ErrorCode.INVALID_CONFIG)
            yield chunk
    except (TypeError, ValueError, LookupError, UndefinedError, RecursionError) as error:
        raise RendererError(ErrorCode.INVALID_CONFIG) from error
