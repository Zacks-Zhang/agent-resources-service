"""内建解析/切分单元：确定性、offset 单调、Markdown 结构路径、max_chars 上界与 overlap。"""

from __future__ import annotations

import pytest

from ars.domains.knowledge.domain import ChunkingConfig, IndexConfig, MimeKind
from ars.domains.knowledge.providers.parsing import ChunkDraft, ParseError, parse_and_chunk

MAX_CHARS = 300
OVERLAP = 40
LONG_CJK_TEXT = "知识检索需要在数据库中完成" * 400
MARKDOWN = (
    "# 发布计划\n\n"
    "第一段介绍本季度的发布计划，目标是让引用可以定位到文档版本。\n\n"
    "## 风险\n\n"
    "风险正文：切分必须确定，并且保留标题结构路径。\n\n"
    "### 缓解措施\n\n"
    "缓解措施正文。"
)


def _config(max_chars: int = MAX_CHARS, overlap: int = 0) -> IndexConfig:
    return IndexConfig(chunking=ChunkingConfig(max_chars=max_chars, overlap_chars=overlap))


def test_chunking_is_deterministic_and_offsets_are_monotonic() -> None:
    first = parse_and_chunk(LONG_CJK_TEXT, MimeKind.TEXT_PLAIN, _config())
    second = parse_and_chunk(LONG_CJK_TEXT, MimeKind.TEXT_PLAIN, _config())
    assert first == second
    assert len(first) > 1
    assert [draft.ordinal for draft in first] == list(range(len(first)))
    for draft in first:
        assert LONG_CJK_TEXT[draft.start_offset : draft.end_offset] == draft.content
        assert 0 <= draft.start_offset < draft.end_offset <= len(LONG_CJK_TEXT)
        assert draft.token_count == len(draft.content.split())
        assert len(draft.content) <= MAX_CHARS
    for previous, current in zip(first, first[1:], strict=False):
        assert current.start_offset >= previous.start_offset
        assert current.end_offset > previous.end_offset
    reordered = parse_and_chunk(LONG_CJK_TEXT, MimeKind.TEXT_PLAIN, _config(overlap=OVERLAP))
    assert reordered != first


def test_adjacent_chunks_share_the_configured_overlap() -> None:
    drafts = parse_and_chunk(LONG_CJK_TEXT, MimeKind.TEXT_PLAIN, _config(overlap=OVERLAP))
    for previous, current in zip(drafts, drafts[1:], strict=False):
        assert previous.content[-OVERLAP:] == current.content[:OVERLAP]
        assert current.start_offset < previous.end_offset


def test_markdown_sections_keep_heading_structure_paths() -> None:
    drafts = parse_and_chunk(MARKDOWN, MimeKind.TEXT_MARKDOWN, _config())
    paths = {draft.structure_path for draft in drafts}
    assert paths == {"H1:发布计划", "H1:发布计划/H2:风险", "H1:发布计划/H2:风险/H3:缓解措施"}
    assert drafts[0].structure_path == "H1:发布计划"
    assert drafts[0].content.startswith("# 发布计划")
    risk = next(draft for draft in drafts if "风险正文" in draft.content)
    assert risk.structure_path == "H1:发布计划/H2:风险"
    mitigation = next(draft for draft in drafts if "缓解措施正文" in draft.content)
    assert mitigation.structure_path == "H1:发布计划/H2:风险/H3:缓解措施"
    for draft in drafts:
        assert MARKDOWN[draft.start_offset : draft.end_offset] == draft.content


def test_plain_text_has_no_structure_path_even_for_markdown_syntax() -> None:
    drafts = parse_and_chunk(MARKDOWN, MimeKind.TEXT_PLAIN, _config())
    assert {draft.structure_path for draft in drafts} == {""}
    assert len(drafts) == 1
    assert drafts[0].content == MARKDOWN
    assert (drafts[0].start_offset, drafts[0].end_offset) == (0, len(MARKDOWN))


def test_paragraph_boundaries_are_preferred_over_hard_cuts() -> None:
    paragraph = ("段落内容。" * 40) + "\n\n"
    text = paragraph * 3
    drafts = parse_and_chunk(text, MimeKind.TEXT_PLAIN, _config())
    assert all(not draft.content.startswith("\n") for draft in drafts)
    assert all(not draft.content.endswith("\n") for draft in drafts)
    assert any(draft.content.endswith("。") for draft in drafts)


@pytest.mark.parametrize(
    ("text", "mime"),
    [
        ("", MimeKind.TEXT_PLAIN),
        ("   \n\n  ", MimeKind.TEXT_PLAIN),
        ("正文\x00片段", MimeKind.TEXT_PLAIN),
        ("", MimeKind.TEXT_MARKDOWN),
        ("\n\n", MimeKind.TEXT_MARKDOWN),
    ],
)
def test_unchunkable_content_raises_parse_error(text: str, mime: MimeKind) -> None:
    with pytest.raises(ParseError):
        parse_and_chunk(text, mime, _config())


def test_chunk_draft_is_a_plain_frozen_value() -> None:
    draft = ChunkDraft(
        ordinal=0,
        content="a",
        structure_path="",
        start_offset=0,
        end_offset=1,
        token_count=1,
    )
    assert draft == ChunkDraft(0, "a", "", 0, 1, 1)
    readonly_attribute = "content"
    with pytest.raises(AttributeError):
        setattr(draft, readonly_attribute, "b")
