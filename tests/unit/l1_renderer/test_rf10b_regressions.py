from __future__ import annotations

import pytest

from ars.plugin_runtime.l1.renderer import ErrorCode, RendererError, RendererLimits
from ars.plugin_runtime.l1.renderer.models import template_digest
from ars.plugin_runtime.l1.renderer.templating import compile_template, render_template

SHALLOW_DEPTH = 50
DEEP_DEPTH = 75
EXPECTED_DEEP_BYTES = 157


def test_filter_block_is_invalid_before_render() -> None:
    source = (
        "{% filter string %}{% for item in items %}" + "x" * 400 + "{% endfor %}{% endfilter %}"
    )
    with pytest.raises(RendererError) as error:
        compile_template(source, RendererLimits(output_bytes=1024))
    assert error.value.code is ErrorCode.INVALID_CONFIG


def test_jinja_parser_recursion_is_invalid_config() -> None:
    shallow = "{{ " + "(" * SHALLOW_DEPTH + "x" + ")" * SHALLOW_DEPTH + " }}"
    deep = "{{ " + "(" * DEEP_DEPTH + "x" + ")" * DEEP_DEPTH + " }}"
    template, digest, node_count = compile_template(shallow, RendererLimits())
    assert template
    assert digest
    assert node_count > 0
    assert len(deep) == EXPECTED_DEEP_BYTES
    with pytest.raises(RendererError) as error:
        compile_template(deep, RendererLimits())
    assert error.value.code is ErrorCode.INVALID_CONFIG


def test_render_generate_recursion_is_invalid_config(monkeypatch: pytest.MonkeyPatch) -> None:
    source = "{{ value }}"
    digest = template_digest(source)

    class RecursiveTemplate:
        def generate(self, context):
            del context
            raise RecursionError("too deep")
            yield ""

    monkeypatch.setattr(
        "ars.plugin_runtime.l1.renderer.templating.compile_template",
        lambda source, limits: (RecursiveTemplate(), digest, 1),
    )
    with pytest.raises(RendererError) as error:
        list(render_template(source, {"value": "x"}, digest, RendererLimits()))
    assert error.value.code is ErrorCode.INVALID_CONFIG


def test_top_level_self_key_is_a_normal_context_value() -> None:
    source = "{{ value }}"
    digest = template_digest(source)

    rendered = list(
        render_template(
            source,
            {"self": "reserved-looking but legal", "value": "ok"},
            digest,
            RendererLimits(),
        )
    )

    assert rendered == ["ok"]
