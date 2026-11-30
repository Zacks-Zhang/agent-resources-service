from __future__ import annotations

import pytest

from ars.plugin_runtime.l1.renderer import ErrorCode, RendererError, RendererLimits
from ars.plugin_runtime.l1.renderer.yaml_codec import parse_yaml_document


def test_yaml_safe_json_subset_and_aliases() -> None:
    source = """
defaults: &defaults
  enabled: true
copied: *defaults
items:
  - null
  - 1
  - 2.5
  - text
"""
    assert parse_yaml_document(source, RendererLimits()) == {
        "defaults": {"enabled": True},
        "copied": {"enabled": True},
        "items": [None, 1, 2.5, "text"],
    }
    assert parse_yaml_document("", RendererLimits()) is None
    assert parse_yaml_document("# comment only\n", RendererLimits()) is None


@pytest.mark.parametrize(
    "source",
    [
        "base: &base {x: 1}\nmerged:\n  <<: *base\n",
        "value: &value [*value]\n",
        "a: 1\na: 2\n",
        "? [a, b]\n: value\n",
        "1: value\n",
        "timestamp: 2026-11-30\n",
        "number: .nan\n",
        "- [\n",
    ],
)
def test_yaml_rejects_merge_recursion_ambiguity_and_non_json_types(source: str) -> None:
    with pytest.raises(RendererError) as error:
        parse_yaml_document(source, RendererLimits())
    assert error.value.code is ErrorCode.INVALID_CONFIG


def test_yaml_budgets_cover_bytes_depth_nodes_aliases_and_expansion() -> None:
    cases = [
        ("a: [[1]]\n", RendererLimits(yaml_depth=1)),
        ("a: 1\nb: 2\n", RendererLimits(yaml_nodes=2)),
        ("a: &a 1\nb: *a\nc: *a\n", RendererLimits(yaml_aliases=1)),
        ("a: &a {x: [1, 2]}\nb: *a\nc: *a\n", RendererLimits(yaml_expanded_nodes=5)),
        ("x" * 20, RendererLimits(yaml_bytes=10)),
    ]
    for source, limits in cases:
        with pytest.raises(RendererError) as error:
            parse_yaml_document(source, limits)
        assert error.value.code is ErrorCode.RESOURCE_EXHAUSTED


def test_high_reuse_alias_descendants_are_charged_on_every_expansion() -> None:
    source = """
base: &base
  nested:
    - one
    - two
reused: [*base, *base, *base, *base]
"""
    with pytest.raises(RendererError) as error:
        parse_yaml_document(source, RendererLimits(yaml_expanded_nodes=20))
    assert error.value.code is ErrorCode.RESOURCE_EXHAUSTED
