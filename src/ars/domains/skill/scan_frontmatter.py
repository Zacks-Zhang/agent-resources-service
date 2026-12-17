"""SKILL.md frontmatter 的有界、安全 YAML 语义扫描。"""

from __future__ import annotations

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from .scan_codes import (
    CODE_FRONTMATTER_MISSING,
    CODE_INVALID_UTF8,
    CODE_MALICIOUS_FRONTMATTER,
)
from .scan_models import ScanFinding

_UNSAFE_KEYS = frozenset(
    {"allowed-tools", "allowed_tools", "hooks", "install", "post_install", "pre_install"}
)
_YAML_TAG_PREFIX = "tag:yaml.org,2002:"


class _FrontmatterError(ValueError):
    """Frontmatter 超限、语法不合法或包含歧义结构。"""


def _frontmatter_section(content: bytes, max_bytes: int) -> tuple[bytes, str | None]:
    if content.startswith(b"---\r\n"):
        position = 5
    elif content.startswith(b"---\n"):
        position = 4
    else:
        return b"", CODE_FRONTMATTER_MISSING
    start = position
    while position < len(content):
        newline = content.find(b"\n", position)
        end = len(content) if newline == -1 else newline
        line = content[position:end]
        if line.endswith(b"\r"):
            line = line[:-1]
        if line in (b"---", b"..."):
            section = content[start:position]
            if len(section) > max_bytes:
                raise _FrontmatterError("frontmatter exceeds the size limit")
            return section, None
        if position - start > max_bytes:
            raise _FrontmatterError("frontmatter exceeds the size limit")
        if newline == -1:
            break
        position = newline + 1
    raise _FrontmatterError("frontmatter is not terminated within the size limit")


def _check_node_tag(node: Node) -> None:
    if not node.tag.startswith(_YAML_TAG_PREFIX) or node.tag.startswith(
        _YAML_TAG_PREFIX + "python"
    ):
        raise _FrontmatterError("frontmatter uses a disallowed YAML tag")


def _mapping_key(key_node: Node, seen: set[tuple[str, str]]) -> None:
    if not isinstance(key_node, ScalarNode):
        raise _FrontmatterError("frontmatter mapping keys must be scalars")
    semantic_key = key_node.value
    if semantic_key == "<<":
        raise _FrontmatterError("frontmatter must not use YAML merge keys")
    identity = (key_node.tag, semantic_key)
    if identity in seen:
        raise _FrontmatterError("frontmatter contains a duplicate key")
    seen.add(identity)
    if semantic_key.strip().lower() in _UNSAFE_KEYS:
        raise _FrontmatterError(
            f"frontmatter declares forbidden key: {semantic_key.strip().lower()}"
        )


def _mapping_children(node: MappingNode) -> list[Node]:
    seen: set[tuple[str, str]] = set()
    children: list[Node] = []
    for key_node, value_node in node.value:
        _mapping_key(key_node, seen)
        children.extend((key_node, value_node))
    return children


def _register_child(
    child: Node,
    depth: int,
    stack: list[tuple[Node, int]],
    occurrences: dict[int, int],
) -> bool:
    occurrence = occurrences.get(id(child), 0) + 1
    occurrences[id(child)] = occurrence
    if occurrence > 1:
        return True
    stack.append((child, depth))
    return False


def _inspect_yaml(root: Node, *, max_depth: int, max_aliases: int) -> None:
    stack: list[tuple[Node, int]] = [(root, 1)]
    occurrences: dict[int, int] = {id(root): 1}
    aliases = 0

    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise _FrontmatterError("frontmatter exceeds the depth limit")
        _check_node_tag(node)
        if isinstance(node, MappingNode):
            children = _mapping_children(node)
        elif isinstance(node, SequenceNode):
            children = list(node.value)
        else:
            children = []
        for child in children:
            if _register_child(child, depth + 1, stack, occurrences):
                aliases += 1
                if aliases > max_aliases:
                    raise _FrontmatterError("frontmatter exceeds the alias budget")


def frontmatter_findings(
    content: bytes,
    *,
    entrypoint: str,
    max_bytes: int,
    max_depth: int,
    max_aliases: int,
) -> list[ScanFinding]:
    """只解析 frontmatter 区段；拒绝越权键、重复键与超预算 YAML 结构。"""

    try:
        section, missing_code = _frontmatter_section(content, max_bytes)
        if missing_code is not None:
            return [ScanFinding(missing_code, entrypoint, "frontmatter is missing")]
        text = section.decode("utf-8")
        root = yaml.compose(text, Loader=yaml.SafeLoader)
        if not isinstance(root, MappingNode):
            raise _FrontmatterError("frontmatter root must be a mapping")
        _inspect_yaml(root, max_depth=max_depth, max_aliases=max_aliases)
    except UnicodeDecodeError:
        return [ScanFinding(CODE_INVALID_UTF8, entrypoint, "frontmatter is not valid UTF-8")]
    except (_FrontmatterError, yaml.YAMLError, RecursionError) as error:
        detail = str(error) if isinstance(error, _FrontmatterError) else "frontmatter is invalid"
        return [ScanFinding(CODE_MALICIOUS_FRONTMATTER, entrypoint, detail)]
    return []
