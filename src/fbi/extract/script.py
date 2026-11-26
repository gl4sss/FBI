"""스크립트 정형화와 단위 분할 (EXT-15, COV-01).

한 줄로 압축된 스크립트는 줄바꿈을 복원해 줄 범위로 위치를 지정할 수 있게 한다.
정형화가 의미를 바꾸지 않았는지는 토큰 열이 같은지로 확인한다.
"""

from __future__ import annotations

import bisect
from collections.abc import Callable
from dataclasses import dataclass

import jsbeautifier
import tree_sitter_javascript
from tree_sitter import Language, Node, Parser

from fbi.extract.base import (
    EXTRACTED_DIR,
    Artifact,
    ExtractContext,
    ExtractionResult,
    FileEntry,
    UnitDraft,
    count_lines,
    write_artifact,
)
from fbi.extract.filetypes import CONFIG_TYPES, SCRIPT_TYPES, FileType
from fbi.models.records import CodeKind, ExclusionReason, Scope, UnitKind

SCRIPT_DIR = f"{EXTRACTED_DIR}/script"

# 평균 줄 길이나 가장 긴 줄이 이 값을 넘으면 압축된 스크립트로 본다.
MINIFIED_AVG_LINE = 200
MINIFIED_MAX_LINE = 1000

_FUNCTION_TYPES = {
    "function_declaration",
    "function_expression",
    "generator_function_declaration",
    "generator_function",
    "arrow_function",
    "method_definition",
    "class_declaration",
    "class",
}

_LANGUAGE = Language(tree_sitter_javascript.language())


def _parse(source: bytes) -> Node:
    return Parser(_LANGUAGE).parse(source).root_node


def tokens(source: bytes) -> list[tuple[str, bytes, int]]:
    """잎 노드의 (종류, 글자, 시작 바이트) 열. 주석은 뺀다."""
    out: list[tuple[str, bytes, int]] = []
    stack = [_parse(source)]
    while stack:
        node = stack.pop()
        if node.type == "comment":
            continue
        if node.child_count == 0:
            if node.end_byte > node.start_byte:
                out.append((node.type, source[node.start_byte : node.end_byte], node.start_byte))
        else:
            stack.extend(reversed(node.children))
    return out


def same_tokens(a: list[tuple[str, bytes, int]], b: list[tuple[str, bytes, int]]) -> bool:
    return len(a) == len(b) and all(x[:2] == y[:2] for x, y in zip(a, b, strict=True))


def is_minified(text: str) -> bool:
    lines = text.splitlines() or [""]
    longest = max(len(line) for line in lines)
    return longest > MINIFIED_MAX_LINE or len(text) / len(lines) > MINIFIED_AVG_LINE


def beautify(text: str) -> str:
    options = jsbeautifier.default_options()
    options.indent_size = 2
    options.preserve_newlines = False
    options.end_with_newline = True
    return jsbeautifier.beautify(text, options)


@dataclass(frozen=True)
class ScriptUnit:
    line_start: int
    line_end: int
    name: str
    start_byte: int


def _name_of(node: Node, source: bytes) -> str:
    name = node.child_by_field_name("name")
    if name is not None:
        return source[name.start_byte : name.end_byte].decode("utf-8", errors="replace")
    parent = node.parent
    holders = ("variable_declarator", "pair", "assignment_expression")
    if parent is not None and parent.type in holders:
        key = parent.child_by_field_name("name") or parent.child_by_field_name("key")
        key = key or parent.child_by_field_name("left")
        if key is not None:
            return source[key.start_byte : key.end_byte].decode("utf-8", errors="replace")[:80]
    return "(익명)"


def _outer_functions(node: Node) -> list[Node]:
    """`node` 안에서 가장 바깥에 있는 여러 줄짜리 함수들."""
    found: list[Node] = []
    stack = list(reversed(node.children))
    while stack:
        current = stack.pop()
        if current.type in _FUNCTION_TYPES and current.end_point[0] > current.start_point[0]:
            found.append(current)
        else:
            stack.extend(reversed(current.children))
    return found


def split_units(source: bytes, max_lines: int) -> list[ScriptUnit]:
    """파일의 모든 줄을 겹치지 않는 단위로 나눈다.

    최상위 문장을 단위로 하되, `max_lines`를 넘는 문장은 안의 함수 단위로 내려가 나눈다.
    함수 사이에 남는 줄은 블록 단위가 된다.
    """
    root = _parse(source)
    total = source.count(b"\n") + (0 if source.endswith(b"\n") or not source else 1)
    pieces: list[tuple[int, int, str, int]] = []

    def visit(node: Node, label: str) -> None:
        start, end = node.start_point[0] + 1, node.end_point[0] + 1
        inner = _outer_functions(node) if end - start + 1 > max_lines else []
        if not inner:
            pieces.append((start, end, label, node.start_byte))
            return
        cursor = start
        cursor_byte = node.start_byte
        for function in inner:
            f_start = function.start_point[0] + 1
            if f_start > cursor:
                pieces.append((cursor, f_start - 1, f"{label} 블록", cursor_byte))
            visit(function, _name_of(function, source))
            cursor = function.end_point[0] + 2
            cursor_byte = function.end_byte
        if cursor <= end:
            pieces.append((cursor, end, f"{label} 블록", cursor_byte))

    for child in root.children:
        if child.type == "comment":
            continue
        label = _name_of(child, source) if child.type in _FUNCTION_TYPES else "최상위"
        if label == "(익명)" or child.type not in _FUNCTION_TYPES:
            declared = _outer_functions(child)
            if len(declared) == 1 and declared[0].start_point[0] == child.start_point[0]:
                label = _name_of(declared[0], source)
        visit(child, label)

    # 같은 줄을 나눠 가진 조각을 정리해, 줄이 겹치지 않고 빠지지도 않게 한다.
    pieces.sort(key=lambda p: (p[0], p[1]))
    units: list[ScriptUnit] = []
    covered = 0
    for start, end, label, start_byte in pieces:
        start = max(start, covered + 1)
        if end < start:
            continue
        if units and start > covered + 1:
            # 문장 사이의 빈 줄과 주석은 앞 단위에 붙인다.
            last = units[-1]
            units[-1] = ScriptUnit(last.line_start, start - 1, last.name, last.start_byte)
        elif not units and start > 1:
            start = 1
        units.append(ScriptUnit(start, end, label, start_byte))
        covered = end
    if units and covered < total:
        last = units[-1]
        units[-1] = ScriptUnit(last.line_start, total, last.name, last.start_byte)
    if not units and total:
        units.append(ScriptUnit(1, total, "최상위", 0))
    return units


def offset_lookup(
    pretty: bytes, original_tokens: list[tuple[str, bytes, int]] | None
) -> Callable[[int], int | None]:
    """정형화한 파일의 바이트 위치를 원본 파일의 바이트 위치로 바꾸는 함수를 만든다."""
    if original_tokens is None:
        return lambda _start: None
    pairs = sorted((p[2], o[2]) for p, o in zip(tokens(pretty), original_tokens, strict=True))
    starts = [pretty_start for pretty_start, _ in pairs]

    def lookup(start_byte: int) -> int | None:
        # 단위가 시작하는 지점 이후의 첫 토큰으로 맞춘다.
        index = bisect.bisect_left(starts, start_byte)
        return pairs[index][1] if index < len(pairs) else None

    return lookup


class ScriptExtractor:
    """선정된 스크립트를 단위로 나눈다.

    자바스크립트는 함수와 최상위 블록으로 나눈다. 그 밖의 스크립트(셸, Lua, PHP, 서버 쪽
    템플릿 등)는 파일 하나를 단위 하나로 둔다. 큰 파일은 검토 단계의 청크 분할이 나눈다.
    """

    name = "script"

    def select(self, files: list[FileEntry]) -> list[FileEntry]:
        return [f for f in files if f.selected and f.file_type in SCRIPT_TYPES]

    def run(self, ctx: ExtractContext, files: list[FileEntry]) -> ExtractionResult:
        result = ExtractionResult()
        max_lines = ctx.config.review.chunk_max_lines
        reformatted = 0
        whole = 0
        for entry in sorted(files, key=lambda f: f.container_path):
            original = ctx.local(entry.bundle_path).read_bytes()
            text = original.decode("utf-8", errors="replace")
            if not text.strip():
                result.file_scopes[entry.container_path] = (
                    Scope.EXCLUDED,
                    f"{ExclusionReason.NOT_SELECTED}: 내용이 없는 파일",
                )
                continue
            if entry.file_type is not FileType.JAVASCRIPT:
                lines = count_lines(text)
                result.units.append(
                    UnitDraft(
                        kind=UnitKind.SCRIPT_FILE,
                        code_kind=CodeKind.SCRIPT,
                        bundle_path=entry.bundle_path,
                        line_start=1,
                        line_end=lines,
                        symbol=entry.inner_path,
                        container_path=entry.container_path,
                        line_count=lines,
                    )
                )
                result.file_scopes[entry.container_path] = (
                    Scope.IN_SCOPE,
                    f"스크립트 파일 하나를 단위 하나로 둠 ({entry.file_type})",
                )
                whole += 1
                continue
            bundle_path = entry.bundle_path
            source = original
            original_tokens = None
            if is_minified(text):
                pretty = beautify(text).encode("utf-8")
                original_tokens = tokens(original)
                if same_tokens(original_tokens, tokens(pretty)):
                    bundle_path = f"{SCRIPT_DIR}/{entry.bundle_path.split('/', 1)[1]}"
                    write_artifact(ctx.local(bundle_path), pretty)
                    result.artifacts.append(
                        Artifact(bundle_path, "jsbeautifier", jsbeautifier.__version__)
                    )
                    source = pretty
                    reformatted += 1
                else:
                    result.notes.append(
                        f"{entry.container_path}: 정형화하면 토큰이 달라져 원본 그대로 둔다"
                    )
                    original_tokens = None

            # EXT-15: 정형화한 경우 단위의 시작 위치를 원본 파일의 바이트 오프셋으로도 남긴다.
            original_offset = offset_lookup(source, original_tokens)

            used: dict[str, int] = {}
            for unit in split_units(source, max_lines):
                base = f"{entry.inner_path}::{unit.name}"
                used[base] = used.get(base, 0) + 1
                symbol = base if used[base] == 1 else f"{base}#{used[base]}"
                result.units.append(
                    UnitDraft(
                        kind=UnitKind.SCRIPT_BLOCK,
                        code_kind=CodeKind.SCRIPT,
                        bundle_path=bundle_path,
                        line_start=unit.line_start,
                        line_end=unit.line_end,
                        symbol=symbol,
                        container_path=entry.container_path,
                        line_count=unit.line_end - unit.line_start + 1,
                        byte_offset=original_offset(unit.start_byte),
                    )
                )
            result.file_scopes[entry.container_path] = (Scope.IN_SCOPE, "스크립트를 단위로 나눔")
        if files:
            result.notes.append(
                f"스크립트 {len(files)}개: 자바스크립트 {len(files) - whole}개 "
                f"(정형화 {reformatted}개), 파일 단위 {whole}개"
            )
        return result


class ConfigExtractor:
    """선정된 설정·계정·키 파일을 파일 하나에 단위 하나로 만든다 (EXT-07, COV-01)."""

    name = "config"

    def select(self, files: list[FileEntry]) -> list[FileEntry]:
        return [f for f in files if f.selected and f.file_type in CONFIG_TYPES]

    def run(self, ctx: ExtractContext, files: list[FileEntry]) -> ExtractionResult:
        result = ExtractionResult()
        for entry in sorted(files, key=lambda f: f.container_path):
            text = ctx.local(entry.bundle_path).read_text("utf-8", errors="replace")
            if not text.strip():
                result.file_scopes[entry.container_path] = (
                    Scope.EXCLUDED,
                    f"{ExclusionReason.NOT_SELECTED}: 내용이 없는 파일",
                )
                continue
            lines = count_lines(text)
            result.units.append(
                UnitDraft(
                    kind=UnitKind.CONFIG_FILE,
                    code_kind=CodeKind.CONFIG,
                    bundle_path=entry.bundle_path,
                    line_start=1,
                    line_end=lines,
                    symbol=entry.inner_path,
                    container_path=entry.container_path,
                    line_count=lines,
                )
            )
            result.file_scopes[entry.container_path] = (
                Scope.IN_SCOPE,
                f"설정 파일 하나를 단위 하나로 둠 ({entry.file_type})",
            )
        if files:
            result.notes.append(f"설정 파일 {len(files)}개를 단위로 만듦")
        return result
