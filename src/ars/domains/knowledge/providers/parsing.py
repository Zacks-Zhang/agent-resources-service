"""builtin-text-markdown@1.0.0：纯文本与 Markdown 的确定性解析与切分。

同一文本与同一 IndexConfig 必然产生同一组 ChunkDraft：切分只依赖字符偏移、空行段落
边界、ATX 标题与 max_chars/overlap_chars，不引入任何随机性或第三方依赖。offset 是解码后
字符串的字符偏移，chunk 内容始终是原文的连续子串。
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from ars.domains.knowledge.domain.enums import MimeKind
from ars.domains.knowledge.domain.models import IndexConfig

__all__ = ["ChunkDraft", "ParseError", "parse_and_chunk"]

_ATX_HEADING = re.compile(r"^(#{1,6})[ \t]+(.*?)(?:[ \t]+#+[ \t]*)?$")
_FENCE = re.compile(r"^\s*(```|~~~)")
_BLANK_LINE = re.compile(r"\n[^\S\n]*\n")


class ParseError(ValueError):
    """内容无法产生任何 chunk；消息不包含正文。"""


@dataclass(frozen=True, slots=True)
class ChunkDraft:
    """切分草稿：应用层补齐 version/index_revision/digest 后才成为领域 Chunk。"""

    ordinal: int
    content: str
    structure_path: str
    start_offset: int
    end_offset: int
    token_count: int


def parse_and_chunk(text: str, mime_type: MimeKind, config: IndexConfig) -> tuple[ChunkDraft, ...]:
    """把解码后的文本切成确定性 chunk 草稿；无 chunkable 内容时抛 ParseError。"""

    if not isinstance(text, str) or "\x00" in text:
        raise ParseError("content must be text without NUL")
    sections = (
        _markdown_sections(text) if mime_type is MimeKind.TEXT_MARKDOWN else (("", 0, len(text)),)
    )
    drafts: list[ChunkDraft] = []
    for structure_path, start, end in sections:
        for content, chunk_start, chunk_end in _windows(
            text,
            start,
            end,
            max_chars=config.chunking.max_chars,
            overlap=config.chunking.overlap_chars,
        ):
            drafts.append(
                ChunkDraft(
                    ordinal=len(drafts),
                    content=content,
                    structure_path=structure_path,
                    start_offset=chunk_start,
                    end_offset=chunk_end,
                    token_count=len(content.split()),
                )
            )
    if not drafts:
        raise ParseError("content has no chunkable text")
    return tuple(drafts)


def _windows(
    text: str, start: int, end: int, *, max_chars: int, overlap: int
) -> Iterator[tuple[str, int, int]]:
    """按 max_chars 开窗，优先在窗口内最后一个空行段落边界收尾；相邻窗口共享 overlap 字符。"""

    position = start
    while position < end:
        raw_end = min(position + max_chars, end)
        cut = raw_end if raw_end == end else _snap_to_paragraph(text, position, raw_end)
        content = text[position:cut]
        stripped = content.strip()
        lead = len(content) - len(content.lstrip())
        trail = len(content) - len(content.rstrip())
        if stripped:
            yield stripped, position + lead, cut - trail
        if raw_end >= end:
            break
        position = max(position + lead + 1, cut - trail - overlap)


def _snap_to_paragraph(text: str, start: int, raw_end: int) -> int:
    """返回 (start, raw_end] 内最后一个空行分隔符的起点；没有则原样硬切。"""

    boundary = raw_end
    for match in _BLANK_LINE.finditer(text, start + 1):
        if match.start() > raw_end:
            break
        boundary = match.start()
    return boundary


def _markdown_sections(text: str) -> tuple[tuple[str, int, int], ...]:
    """按 ATX 标题把 Markdown 切成带 structure_path 的连续区段；标题行保留在区首。"""

    sections: list[tuple[str, int, int]] = []
    stack: list[tuple[int, str]] = []
    path = ""
    offset = 0
    section_start = 0
    fenced = False
    for line in text.splitlines(keepends=True):
        if _FENCE.match(line):
            fenced = not fenced
        heading = None if fenced else _ATX_HEADING.match(line)
        if heading is not None:
            if offset > section_start:
                sections.append((path, section_start, offset))
            level = len(heading.group(1))
            while stack and stack[-1][0] >= level:
                stack.pop()
            stack.append((level, heading.group(2).strip()))
            path = "/".join(f"H{item_level}:{title}" for item_level, title in stack)
            section_start = offset
        offset += len(line)
    if offset > section_start:
        sections.append((path, section_start, offset))
    return tuple(sections)
