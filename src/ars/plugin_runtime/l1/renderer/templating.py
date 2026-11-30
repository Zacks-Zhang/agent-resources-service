from __future__ import annotations

from typing import Any

from jinja2 import StrictUndefined, Template, TemplateSyntaxError, UndefinedError, nodes
from jinja2.sandbox import SandboxedEnvironment

from .errors import ErrorCode, RendererError
from .limits import RendererLimits
from .models import template_digest
from .protocol import require_json_value

_FILTERS = ("default", "join", "length", "lower", "replace", "trim", "upper")
_TESTS = ("boolean", "defined", "mapping", "none", "number", "sequence", "string", "undefined")
_BANNED_NODES = (
    nodes.Assign,
    nodes.AssignBlock,
    nodes.Call,
    nodes.CallBlock,
    nodes.Dict,
    nodes.Extends,
    nodes.FromImport,
    nodes.Import,
    nodes.Include,
    nodes.List,
    nodes.Macro,
    nodes.Tuple,
    nodes.With,
)


def _environment() -> SandboxedEnvironment:
    environment = SandboxedEnvironment(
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
    except TemplateSyntaxError as error:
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
    require_json_value(root, limit=limits.input_bytes)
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
    except (TypeError, ValueError, LookupError, UndefinedError) as error:
        raise RendererError(ErrorCode.INVALID_CONFIG) from error
