from __future__ import annotations

import math
from collections.abc import Iterator
from dataclasses import dataclass

import yaml
from yaml.nodes import MappingNode

from .errors import ErrorCode, RendererError
from .limits import RendererLimits


@dataclass(slots=True)
class _EventBudget:
    limits: RendererLimits
    depth: int = 0
    nodes: int = 0
    aliases: int = 0

    def charge(self, event: yaml.Event) -> None:
        if isinstance(event, yaml.AliasEvent):
            self.aliases += 1
            self.nodes += 1
        elif isinstance(event, yaml.ScalarEvent):
            self._scalar(event)
        elif isinstance(event, (yaml.SequenceStartEvent, yaml.MappingStartEvent)):
            self._container_start()
        elif isinstance(event, (yaml.SequenceEndEvent, yaml.MappingEndEvent)):
            self.depth -= 1
        self._check_limits()

    def _scalar(self, event: yaml.ScalarEvent) -> None:
        self.nodes += 1

    def _container_start(self) -> None:
        self.depth += 1
        self.nodes += 1
        if self.depth > self.limits.yaml_depth:
            raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)

    def _check_limits(self) -> None:
        if self.nodes > self.limits.yaml_nodes or self.aliases > self.limits.yaml_aliases:
            raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)


def _charge_events(source: str, limits: RendererLimits) -> None:
    budget = _EventBudget(limits)
    try:
        for event in yaml.parse(source, Loader=yaml.SafeLoader):
            budget.charge(event)
    except (yaml.YAMLError, ValueError, OverflowError) as error:
        raise RendererError(ErrorCode.INVALID_CONFIG) from error


def _inspect_node(node: yaml.Node, limits: RendererLimits) -> None:
    expanded = 0
    active: set[int] = set()
    stack: list[tuple[bool, yaml.Node]] = [(False, node)]
    while stack:
        exiting, current = stack.pop()
        identity = id(current)
        if exiting:
            active.remove(identity)
            continue
        expanded += 1
        if expanded > limits.yaml_expanded_nodes:
            raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
        if identity in active:
            raise RendererError(ErrorCode.INVALID_CONFIG)
        active.add(identity)
        stack.append((True, current))
        if isinstance(current, MappingNode):
            children = tuple(reversed(tuple(_mapping_children(current))))
        elif isinstance(current, yaml.SequenceNode):
            children = tuple(reversed(current.value))
        else:
            continue
        stack.extend((False, child) for child in children)


def _mapping_children(
    node: MappingNode,
) -> Iterator[yaml.Node]:
    scalar_keys: set[tuple[str, str]] = set()
    for key, value in node.value:
        if isinstance(key, yaml.ScalarNode):
            if key.tag == "tag:yaml.org,2002:merge":
                raise RendererError(ErrorCode.INVALID_CONFIG)
            token = (key.tag, key.value)
            if token in scalar_keys:
                raise RendererError(ErrorCode.INVALID_CONFIG)
            scalar_keys.add(token)
        yield key
        yield value


def _to_json_value(value: object) -> object:
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise RendererError(ErrorCode.INVALID_CONFIG)
        return value
    if isinstance(value, list):
        return [_to_json_value(item) for item in value]
    if isinstance(value, dict):
        result: dict[str, object] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise RendererError(ErrorCode.INVALID_CONFIG)
            result[key] = _to_json_value(item)
        return result
    raise RendererError(ErrorCode.INVALID_CONFIG)


def parse_yaml_document(source: str, limits: RendererLimits) -> object:
    if len(source.encode("utf-8")) > limits.yaml_bytes:
        raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)
    _charge_events(source, limits)
    loader = yaml.SafeLoader(source)
    try:
        node = loader.get_single_node()
        loader.check_node()
        if node is None:
            return None
        try:
            _inspect_node(node, limits)
            value = loader.construct_document(node)
            return _to_json_value(value)
        except RecursionError as error:
            # A valid event tree can expand through aliases beyond Python's call stack.
            raise RendererError(ErrorCode.RESOURCE_EXHAUSTED) from error
    except (yaml.YAMLError, ValueError, OverflowError) as error:
        raise RendererError(ErrorCode.INVALID_CONFIG) from error
    finally:
        loader.dispose()
