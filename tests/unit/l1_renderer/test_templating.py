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
        "{% if value is defined and value is string %}{{ value | trim }}"
        "{% endif %}|{{ missing is undefined }}|{{ empty is none }}|"
        "{% for item in items %}{{ loop.index }}:{{ item }};{% endfor %}|"
        "{{ absent | default('fallback') }}"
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
    assert result == "ada|True|True|1:A;2:B;|fallback"
    assert _render("{{ input }}|{{ input | length }}", ["x"]) == "['x']|1"
    assert _render("{{ items[0] }}", {"items": ["first"]}) == "first"
    environment = _environment()
    assert not environment.globals
    assert set(environment.filters) == {
        "default",
        "length",
        "string",
        "trim",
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
        "{{ value * count }}",
        "{{ items | join(',') }}",
        "{{ value | replace('a', 'b') }}",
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


def test_json_attribute_and_index_access_is_strictly_read_only() -> None:
    assert _render("{{ value.key }}", {"value": {"key": "field"}}) == "field"
    assert _render("{{ value['key'] }}", {"value": {"key": "field"}}) == "field"
    assert _render("{{ items[0] }}", {"items": ["first"]}) == "first"
    assert (
        _render(
            "{% for item in items %}{{ loop.index0 }}:{{ loop.first }}:"
            "{{ loop.last }};{% endfor %}",
            {"items": ["a", "b"]},
        )
        == "0:True:False;1:False:True;"
    )
    for source, value in (
        ("{{ value.items }}", {"value": {}}),
        ("{{ value.upper }}", {"value": "text"}),
        ("{{ value[0] }}", {"value": "text"}),
        ("{{ missing['key'] }}", {}),
        ("{{ items[99] }}", {"items": ["one"]}),
        ("{% for item in items %}{{ loop.cycle }}{% endfor %}", {"items": [1]}),
    ):
        with pytest.raises(RendererError) as error:
            _render(source, value)
        assert error.value.code is ErrorCode.INVALID_CONFIG

    environment = _environment()
    assert environment.getitem({"visible": "value"}, "visible") == "value"
    assert environment.getitem({"visible": "value"}, "_private") is not None
    assert environment.getitem({"visible": "value"}, "missing") is not None
