from __future__ import annotations

import pytest

from ars.plugin_runtime.l1.renderer import ErrorCode, RendererError, RendererLimits
from ars.plugin_runtime.l1.renderer.models import template_digest
from ars.plugin_runtime.l1.renderer.templating import (
    _environment,
    compile_template,
    render_template,
)


def _render(source: str, value: object = None, limits: RendererLimits | None = None) -> str:
    selected = limits or RendererLimits()
    _, digest, _ = compile_template(source, selected)
    return "".join(render_template(source, value, digest, selected))


def test_allowlisted_filters_tests_and_root_binding_render() -> None:
    source = (
        "{% if value is defined and value is string %}{{ value | upper | trim }}"
        "{% endif %}|{{ missing is undefined }}|{{ empty is none }}|"
        "{{ items | join('-') | lower }}|{{ payload | replace('a', 'b') }}"
    )
    result = _render(
        source,
        {
            "value": " ada ",
            "empty": None,
            "items": ["A", "B"],
            "payload": "data",
        },
    )
    assert result == "ADA|True|True|a-b|dbtb"
    assert _render("{{ input }}|{{ input | length }}", ["x"]) == "['x']|1"
    assert _render("{{ items[0] }}", {"items": ["first"]}) == "first"
    environment = _environment()
    assert not environment.globals
    assert set(environment.filters) == {
        "default",
        "join",
        "length",
        "lower",
        "replace",
        "trim",
        "upper",
    }
    assert "range" not in environment.globals


@pytest.mark.parametrize(
    "source",
    [
        "{% include 'x' %}",
        "{% extends 'x' %}",
        "{% import 'x' as x %}",
        "{% from 'x' import y %}",
        "{% macro x() %}{% endmacro %}",
        "{% call x() %}{% endcall %}",
        "{% set x = 1 %}",
        "{% set x %}v{% endset %}",
        "{% with x = 1 %}{{ x }}{% endwith %}",
        "{{ [1, 2] }}",
        "{{ (1, 2) }}",
        "{{ {'x': 1} }}",
        "{{ range(2) }}",
        "{{ value.__class__ }}",
        "{{ value['__class__'] }}",
        "{{ value[key] }}",
        "{{ _private }}",
    ],
)
def test_forbidden_jinja_constructs_are_rejected(source: str) -> None:
    with pytest.raises(RendererError) as error:
        compile_template(source, RendererLimits())
    assert error.value.code is ErrorCode.INVALID_CONFIG


def test_template_syntax_size_ast_and_undefined_fail_closed() -> None:
    with pytest.raises(RendererError) as syntax:
        compile_template("{% if %}", RendererLimits())
    with pytest.raises(RendererError) as size:
        compile_template("x" * 20, RendererLimits(template_bytes=10))
    with pytest.raises(RendererError) as ast:
        compile_template("{{ a }}{{ b }}", RendererLimits(ast_nodes=2))
    with pytest.raises(RendererError) as undefined:
        _render("{{ absent }}", {})
    assert syntax.value.code is ErrorCode.INVALID_CONFIG
    assert size.value.code is ErrorCode.RESOURCE_EXHAUSTED
    assert ast.value.code is ErrorCode.RESOURCE_EXHAUSTED
    assert undefined.value.code is ErrorCode.INVALID_CONFIG


def test_render_revalidates_digest_and_json_input(monkeypatch: pytest.MonkeyPatch) -> None:
    source = "{{ value }}"
    digest = template_digest(source)
    with pytest.raises(RendererError) as digest_error:
        list(render_template(source, {"value": 1}, template_digest("other"), RendererLimits()))
    with pytest.raises(RendererError) as nan:
        list(render_template(source, {"value": float("nan")}, digest, RendererLimits()))
    assert digest_error.value.code is ErrorCode.INVALID_CONFIG
    assert nan.value.code is ErrorCode.INVALID_CONFIG

    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.templating.compile_template",
        lambda source, limits: (_ for _ in ()).throw(RendererError(ErrorCode.INVALID_CONFIG)),
    )
    with pytest.raises(RendererError):
        list(render_template(source, {}, digest, RendererLimits()))


def test_render_rejects_compiled_digest_drift_and_non_text_chunks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = "{{ value }}"
    digest = template_digest(source)

    class FakeTemplate:
        def generate(self, **context):
            del context
            yield 1

    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.templating.compile_template",
        lambda source, limits: (FakeTemplate(), template_digest("different"), 1),
    )
    with pytest.raises(RendererError) as drift:
        list(render_template(source, {}, digest, RendererLimits()))
    assert drift.value.code is ErrorCode.INVALID_CONFIG

    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.templating.compile_template",
        lambda source, limits: (FakeTemplate(), digest, 1),
    )
    with pytest.raises(RendererError) as chunk:
        list(render_template(source, {}, digest, RendererLimits()))
    assert chunk.value.code is ErrorCode.INVALID_CONFIG
