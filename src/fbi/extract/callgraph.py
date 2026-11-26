"""호출 목록과 호출 그래프 (EXT-16).

두 가지를 만든다.

- 호출 목록: 검토 단위의 원문에서 뽑은, 그 단위가 호출하는 함수의 이름들.
  워커가 적어 낸 호출 목록과 대조하는 데 쓴다 (REV-22). 워커가 보는 것과 같은 원문에서
  뽑으므로 표기도 원문 그대로이다.
- 호출 그래프: 단위 사이의 호출 관계. 같은 바이너리·파일 안에서 이름으로 짝짓고, 바이너리
  밖의 이름은 검토 대상인 다른 바이너리에 그 이름의 함수가 하나뿐일 때 그쪽으로 잇는다.
  검토 순서(REV-23)와 묶음 구성(ESC-14)에 쓴다.

호출을 뽑을 수 있는 것은 네이티브 의사코드와 자바스크립트이다. 역어셈블리, 그 밖의
스크립트, 설정 파일은 뽑지 않고 그 사실을 기록한다.

LLM을 쓰지 않으며, 같은 입력에서는 항상 같은 결과를 낸다.
"""

from __future__ import annotations

import bisect
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field

import tree_sitter_javascript
from tree_sitter import Language, Parser, Query, QueryCursor

from fbi.models.records import CodeKind, Scope, UnitKind
from fbi.project import EVIDENCE_DIR, Project

_JS = Language(tree_sitter_javascript.language())
_JS_QUERY = Query(
    _JS,
    "(call_expression function: (_) @call) (new_expression constructor: (_) @new)",
)

_C_CALL = re.compile(r"(?<![\w.>$])([A-Za-z_$?@][\w$?@.:~]*)\s*\(")
_C_KEYWORDS = frozenset(
    "if while for switch return sizeof do else case goto break continue "
    "__int8 __int16 __int32 __int64 unsigned signed int char void float double bool "
    "LOBYTE HIBYTE LOWORD HIWORD LODWORD HIDWORD BYTE1 BYTE2 BYTE3 COERCE_FLOAT".split()
)
_NON_ALNUM = re.compile(r"[^0-9A-Za-z]")
# 디컴파일 도구가 이름 없는 함수에 붙이는 이름. 바이너리마다 겹치므로 밖으로 잇지 않는다.
_AUTO_NAME = re.compile(r"^(sub|FUN|j|nullsub|loc|thunk)_")


def _simple_type(text: str) -> str:
    """`java.util.List<String>` → `List`."""
    return text.split("<", 1)[0].strip().rsplit(".", 1)[-1]


def _last_identifier(text: str) -> str:
    """`a.b.c` → `c`. 호출 대상 식의 마지막 이름만 남긴다."""
    match = re.search(r"([A-Za-z_$][\w$]*)\s*$", text)
    return match.group(1) if match else text.strip()[:40]


def _tree_calls(language_parser: Parser, query: Query, source: bytes, new_name) -> list[tuple]:
    tree = language_parser.parse(source)
    captures = QueryCursor(query).captures(tree.root_node)
    found = []
    for node in captures.get("call", []):
        name = _last_identifier(source[node.start_byte : node.end_byte].decode("utf-8", "replace"))
        found.append((node.start_point[0] + 1, name))
    for node in captures.get("new", []):
        text = source[node.start_byte : node.end_byte].decode("utf-8", "replace")
        found.append((node.start_point[0] + 1, f"new {new_name(text)}"))
    return found


def script_calls(source: bytes) -> list[tuple[int, str]]:
    return _tree_calls(Parser(_JS), _JS_QUERY, source, _last_identifier)


def native_calls(lines: list[str], start: int, end: int) -> list[str]:
    """의사코드에서 호출 이름을 뽑는다. 머리 주석과 함수 자신의 선언 줄은 건너뛴다."""
    names = set()
    body_started = False
    for line in lines[start - 1 : end]:
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        if not body_started:
            body_started = stripped == "{"
            continue
        for match in _C_CALL.finditer(line):
            name = match.group(1)
            if name not in _C_KEYWORDS:
                names.add(name)
    return sorted(names)


def normalize(name: str) -> str:
    """이름을 견줄 때 쓰는 꼴. IDA와 Hex-Rays가 기호를 밑줄로 바꿔 쓰기 때문이다."""
    return _NON_ALNUM.sub("_", name)


# ---------------------------------------------------------------- 층 계산


def compute_layers(nodes: list[str], edges: dict[str, set[str]]) -> dict[str, int]:
    """호출 그래프의 아래쪽부터 층을 매긴다 (REV-23).

    아무것도 호출하지 않는 단위가 0층이고, 호출하는 쪽은 호출 대상보다 한 층 위이다.
    서로 호출하는 단위들은 같은 층으로 묶는다. `edges`는 호출하는 쪽 → 호출 대상이다.
    """
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    component: dict[str, int] = {}
    components: list[list[str]] = []
    counter = 0
    known = set(nodes)

    for root in nodes:
        if root in index:
            continue
        work = [(root, iter(sorted(edges.get(root, ()))))]
        index[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)
        while work:
            node, successors = work[-1]
            advanced = False
            for nxt in successors:
                if nxt not in known:
                    continue
                if nxt not in index:
                    index[nxt] = low[nxt] = counter
                    counter += 1
                    stack.append(nxt)
                    on_stack.add(nxt)
                    work.append((nxt, iter(sorted(edges.get(nxt, ())))))
                    advanced = True
                    break
                if nxt in on_stack:
                    low[node] = min(low[node], index[nxt])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index[node]:
                members = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    component[member] = len(components)
                    members.append(member)
                    if member == node:
                        break
                components.append(members)

    # 타잔 알고리즘은 호출 대상 쪽 묶음을 먼저 닫으므로, 닫힌 순서대로 층을 정하면 된다.
    layer_of: list[int] = []
    for number, members in enumerate(components):
        deepest = -1
        for member in members:
            for nxt in edges.get(member, ()):
                if nxt in known and component[nxt] != number:
                    deepest = max(deepest, layer_of[component[nxt]])
        layer_of.append(deepest + 1)
    return {node: layer_of[component[node]] for node in nodes}


# ---------------------------------------------------------------- 실행


@dataclass
class CallGraphSummary:
    units_with_calls: int = 0
    units_without_extraction: int = 0
    edges: int = 0
    layers: int = 0
    by_kind: dict[str, int] = field(default_factory=dict)


def _units_by_file(project: Project) -> dict[str, list[dict]]:
    rows = project.store.query(
        "SELECT unit_id, code_kind, scope, json_extract(data, '$.kind') AS kind, "
        "json_extract(data, '$.symbol') AS symbol, "
        "json_extract(data, '$.container_path') AS container_path, "
        "json_extract(data, '$.bundle_path') AS bundle_path, "
        "json_extract(data, '$.line_start') AS line_start, "
        "json_extract(data, '$.line_end') AS line_end FROM units ORDER BY unit_id"
    )
    by_file: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        by_file[row["bundle_path"]].append(dict(row))
    return by_file


def _assign_by_line(units: list[dict], found: list[tuple[int, str]]) -> dict[str, set[str]]:
    """파일 안의 호출을 그 줄을 품은 단위에 나눈다."""
    ordered = sorted(units, key=lambda u: u["line_start"])
    calls: dict[str, set[str]] = {u["unit_id"]: set() for u in units}
    starts = [u["line_start"] for u in ordered]
    for line, name in found:
        position = bisect.bisect_right(starts, line) - 1
        if position >= 0 and ordered[position]["line_end"] >= line:
            calls[ordered[position]["unit_id"]].add(name)
    return calls


def unit_name(symbol: str) -> str:
    """단위의 식별자에서 함수 이름만 꺼낸다. `name@0x1234`, `path::name#2` 꼴이다."""
    return symbol.rsplit("@", 1)[0].rsplit("::", 1)[-1].split("#", 1)[0]


def build_call_graph(project: Project) -> CallGraphSummary:
    """모든 단위의 호출 목록과 단위 사이의 호출 관계를 만들어 저장한다."""
    store = project.store
    evidence = project.directory / EVIDENCE_DIR
    by_file = _units_by_file(project)
    summary = CallGraphSummary()
    calls: dict[str, list[str] | None] = {}
    # 바이너리 또는 스크립트 파일 → 그 안의 단위들. 의사코드는 여러 파일로 나뉘어 있다.
    by_container: dict[str, list[dict]] = defaultdict(list)
    assigned_all: dict[str, set[str]] = {}

    for bundle_path, units in sorted(by_file.items()):
        kind = units[0]["code_kind"]
        summary.by_kind[kind] = summary.by_kind.get(kind, 0) + len(units)
        extractable = kind == CodeKind.NATIVE or (
            kind == CodeKind.SCRIPT and units[0]["kind"] == UnitKind.SCRIPT_BLOCK
        )
        if not extractable:
            for unit in units:
                calls[unit["unit_id"]] = None  # 호출을 뽑을 수 없는 종류이다
            continue
        source = (evidence / bundle_path).read_bytes()
        if kind == CodeKind.SCRIPT:
            assigned = _assign_by_line(units, script_calls(source))
        else:
            lines = source.decode("utf-8", "replace").split("\n")
            assigned = {
                u["unit_id"]: set(native_calls(lines, u["line_start"], u["line_end"]))
                for u in units
            }
        for unit_id, names in assigned.items():
            calls[unit_id] = sorted(names)
        assigned_all.update(assigned)
        by_container[units[0]["container_path"]] += units

    edges = _name_edges(by_container, assigned_all)

    with store.transaction():
        store.execute("DELETE FROM call_edges")
        store.conn.executemany(
            "INSERT INTO call_edges (caller, callee) VALUES (?, ?)", sorted(edges)
        )
        store.conn.executemany(
            "UPDATE units SET data = json_set(data, '$.calls', json(?)) WHERE unit_id = ?",
            [(json.dumps(names, ensure_ascii=False), unit_id) for unit_id, names in calls.items()],
        )
        store.log_event("call_graph_built", {"edges": len(edges), "units": len(calls)})
    summary.units_with_calls = sum(1 for names in calls.values() if names)
    summary.units_without_extraction = sum(1 for names in calls.values() if names is None)
    summary.edges = len(edges)
    return summary


def assign_layers(project: Project) -> int:
    """검토 대상 단위에 층을 매긴다. 분류와 경계 코드 선정이 끝난 뒤에 부른다."""
    store = project.store
    in_scope = [
        row["unit_id"]
        for row in store.query(
            "SELECT unit_id FROM units WHERE scope = ? ORDER BY unit_id", [Scope.IN_SCOPE]
        )
    ]
    scope_set = set(in_scope)
    outgoing: dict[str, set[str]] = defaultdict(set)
    for row in store.query("SELECT caller, callee FROM call_edges"):
        if row["caller"] in scope_set and row["callee"] in scope_set:
            outgoing[row["caller"]].add(row["callee"])
    layers = compute_layers(in_scope, outgoing)
    with store.transaction():
        store.execute("UPDATE units SET data = json_set(data, '$.layer', NULL)")
        store.conn.executemany(
            "UPDATE units SET data = json_set(data, '$.layer', ?) WHERE unit_id = ?",
            [(layer, unit_id) for unit_id, layer in layers.items()],
        )
    return max(layers.values(), default=-1) + 1


def _name_edges(
    by_container: dict[str, list[dict]], assigned: dict[str, set[str]]
) -> set[tuple[str, str]]:
    """이름으로 호출 관계를 짝짓는다.

    먼저 같은 바이너리·파일 안에서 찾는다. 거기에 없으면 검토 대상인 다른 바이너리에서
    찾되, 그 이름의 함수가 하나뿐일 때만 잇는다 (공유 라이브러리의 내보낸 함수 등).
    """
    local: dict[str, dict[str, str]] = {}
    shared: dict[str, set[str]] = defaultdict(set)
    for container, units in by_container.items():
        names = local.setdefault(container, {})
        for unit in units:
            name = normalize(unit_name(unit["symbol"]))
            names.setdefault(name, unit["unit_id"])
            if unit["code_kind"] == CodeKind.NATIVE and not _AUTO_NAME.match(name):
                shared[name].add(unit["unit_id"])
    edges = set()
    for container, units in by_container.items():
        names = local[container]
        for unit in units:
            for called in assigned.get(unit["unit_id"], ()):
                key = normalize(called)
                callee = names.get(key)
                if callee is None and unit["code_kind"] == CodeKind.NATIVE:
                    # 가져오기 항목은 앞에 점이나 밑줄이 붙어 나오기도 한다.
                    others = shared.get(key) or shared.get(key.lstrip("_")) or ()
                    if len(others) == 1:
                        callee = next(iter(others))
                if callee is not None and callee != unit["unit_id"]:
                    edges.add((unit["unit_id"], callee))
    return edges


def load_edges(project: Project) -> dict[str, set[str]]:
    """호출하는 쪽 → 호출 대상."""
    outgoing: dict[str, set[str]] = defaultdict(set)
    for row in project.store.query("SELECT caller, callee FROM call_edges"):
        outgoing[row["caller"]].add(row["callee"])
    return outgoing
