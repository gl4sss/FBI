"""묶음 구성기 (ESC-01, ESC-14, ESC-15, ESC-18).

펌웨어에는 매니페스트의 컴포넌트 같은 선언이 없으므로, 검토 대상 파일을 기준으로 묶는다.
실행 파일, 커널 모듈, 스크립트 하나하나가 기준이 되고, 그 파일의 단위에서 호출 그래프로
도달할 수 있는 발견(공유 라이브러리의 것 포함)을 한 묶음으로 만든다. 설정 파일의 발견은
따로 한데 묶는다. LLM을 쓰지 않으며, 같은 상태에서는 항상 같은 묶음이 나온다 (ORC-01).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from fbi.extract.callgraph import load_edges
from fbi.models.records import CodeKind, Finding, FindingKind, FindingStatus
from fbi.project import Project

UNASSIGNED = "미배정"
CONFIG_KEY = "config"
CONFIG_LABEL = "설정·계정·키 파일"
# 다른 프로세스나 파일로 넘어가는 능력의 표준 태그 (ESC-15, 검토 지침의 표준 태그).
# 이 능력을 가진 프리미티브는 다른 파일의 묶음에도 넣는다.
CROSS_COMPONENT_TAGS = frozenset({"다른 프로세스에 메시지를 보낸다", "설정 저장소의 값을 통제한다"})
BUNDLED_KINDS = (FindingKind.SLOPPY, FindingKind.ENTRY, FindingKind.IMPACT)


@dataclass(frozen=True)
class Bundle:
    key: str
    label: str
    finding_ids: tuple[str, ...]
    bridge_ids: tuple[str, ...] = ()
    component: dict | None = None


@dataclass
class BundleInput:
    """묶음을 만드는 데 쓰는 상태. 연결 후보 생성기와 프롬프트도 함께 쓴다."""

    findings: dict[str, Finding]
    unit_of: dict[str, str | None]
    edges: dict[str, set[str]]
    order: dict[str, tuple] = field(default_factory=dict)
    _reach: dict[str, frozenset[str]] = field(default_factory=dict)

    def reach(self, unit_id: str) -> frozenset[str]:
        """단위 하나에서 호출 그래프로 도달하는 단위들. 자신을 포함한다."""
        cached = self._reach.get(unit_id)
        if cached is None:
            cached = self._reach[unit_id] = frozenset(self.reach_all([unit_id]))
        return cached

    def reach_all(self, roots: list[str]) -> set[str]:
        return reachable(roots, self.edges)


def reachable(roots: list[str], edges: dict[str, set[str]]) -> set[str]:
    """호출 관계를 따라 도달하는 단위들."""
    seen = set(roots)
    stack = list(roots)
    while stack:
        unit = stack.pop()
        for callee in edges.get(unit, ()):
            if callee not in seen:
                seen.add(callee)
                stack.append(callee)
    return seen


def load_components(project: Project) -> list[dict]:
    """묶음의 기준이 되는 파일. 검토 대상 단위가 있는 실행 파일, 커널 모듈, 스크립트이다.

    공유 라이브러리는 기준으로 삼지 않는다. 그것을 부르는 실행 파일의 묶음에 들어간다.
    """
    store = project.store
    infos = store.file_infos()
    kinds: dict[str, set[str]] = defaultdict(set)
    for row in store.query(
        "SELECT DISTINCT code_kind, json_extract(data, '$.container_path') AS container_path "
        "FROM units WHERE scope = '검토 대상'"
    ):
        kinds[row["container_path"]].add(row["code_kind"])
    components = []
    for container_path in sorted(kinds):
        if kinds[container_path] == {CodeKind.CONFIG}:
            continue
        info = infos.get(container_path, {})
        elf = info.get("elf") or {}
        if elf.get("type") == "shared":
            continue
        component = {
            "type": "스크립트" if CodeKind.SCRIPT in kinds[container_path] else "실행 파일",
            "name": container_path.split("!/", 1)[-1],
            "container_path": container_path,
        }
        if elf:
            component["arch"] = elf.get("arch")
            component["needed"] = elf.get("needed", [])
            component["notable_imports"] = elf.get("notable_imports", [])
        if info.get("setuid"):
            component["setuid"] = True
        if info.get("referenced_by"):
            component["referenced_by"] = info["referenced_by"]
        components.append(component)
    return components


def load_input(project: Project) -> BundleInput:
    """등록된 발견과, 발견이 속한 검토 단위, 호출 관계를 읽는다."""
    store = project.store
    findings = {
        f.id: f
        for f in store.list_findings()
        if f.status is FindingStatus.REGISTERED and f.kind in BUNDLED_KINDS
    }
    by_symbol: dict[tuple[str, str], str] = {}
    by_file: dict[str, list[tuple[int, int, str]]] = defaultdict(list)
    rows = store.query(
        "SELECT unit_id, json_extract(data, '$.symbol') AS symbol, "
        "json_extract(data, '$.bundle_path') AS bundle_path, "
        "json_extract(data, '$.line_start') AS line_start, "
        "json_extract(data, '$.line_end') AS line_end FROM units ORDER BY unit_id"
    )
    for row in rows:
        by_symbol.setdefault((row["bundle_path"], row["symbol"]), row["unit_id"])
        by_file[row["bundle_path"]].append((row["line_start"], row["line_end"], row["unit_id"]))

    unit_of: dict[str, str | None] = {}
    order: dict[str, tuple] = {}
    for finding in findings.values():
        location = finding.location[0]
        unit_id = by_symbol.get((location.bundle_path, location.symbol))
        if unit_id is None:
            # 식별자가 맞지 않으면 그 줄을 담은 가장 좁은 단위를 고른다.
            holders = [
                (end - start, unit)
                for start, end, unit in by_file.get(location.bundle_path, [])
                if start <= location.line_start and location.line_end <= end
            ]
            unit_id = min(holders)[1] if holders else None
        unit_of[finding.id] = unit_id
        order[finding.id] = (location.bundle_path, location.line_start, finding.id)
    return BundleInput(findings, unit_of, load_edges(project), order)


def _component_roots(project: Project) -> dict[str, list[tuple[str, str]]]:
    """기준 파일의 경로 → 그 파일에서 나온 검토 대상 단위의 (식별자, 단위 ID)."""
    roots: dict[str, list[tuple[str, str]]] = defaultdict(list)
    rows = project.store.query(
        "SELECT unit_id, json_extract(data, '$.symbol') AS symbol, "
        "json_extract(data, '$.container_path') AS container_path FROM units "
        "WHERE scope = '검토 대상' ORDER BY unit_id"
    )
    for row in rows:
        roots[row["container_path"]].append((row["symbol"], row["unit_id"]))
    return roots


def _config_units(project: Project) -> set[str]:
    rows = project.store.query("SELECT unit_id FROM units WHERE code_kind = ?", [CodeKind.CONFIG])
    return {row["unit_id"] for row in rows}


def _pieces(key: str, label: str, members: list[str], limit: int, **extra) -> list[Bundle]:
    """상한을 넘는 묶음을 차례대로 잘라 나눈다."""
    if len(members) <= limit:
        return [Bundle(key, label, tuple(members), **extra)]
    count = (len(members) + limit - 1) // limit
    return [
        Bundle(
            f"{key}/{index + 1}",
            f"{label} ({index + 1}/{count})",
            tuple(members[index * limit : (index + 1) * limit]),
            **extra,
        )
        for index in range(count)
    ]


def drop_covered(bundles: list[Bundle]) -> list[Bundle]:
    """구성원이 다른 묶음에 통째로 든 묶음을 뺀다.

    그 묶음에서 나올 수 있는 연결은 더 큰 묶음에서도 나온다. 같은 발견을 여러 번 살피는 일을
    줄인다. 구성원이 똑같은 묶음은 키가 앞선 것 하나만 남긴다. 모든 발견은 남은 묶음 어딘가에
    그대로 들어 있다.
    """
    ordered = sorted(bundles, key=lambda b: (-len(b.finding_ids), b.key))
    kept: list[Bundle] = []
    for bundle in ordered:
        members = set(bundle.finding_ids)
        if not any(members <= set(other.finding_ids) for other in kept):
            kept.append(bundle)
    return kept


def build_bundles(project: Project, data: BundleInput | None = None) -> list[Bundle]:
    """모든 발견을 하나 이상의 묶음에 넣는다."""
    data = data or load_input(project)
    limit = project.config.escalate.bundle_max_findings
    findings = data.findings

    def members_in(units: set[str] | frozenset[str]) -> list[str]:
        ids = [fid for fid, unit in data.unit_of.items() if unit is not None and unit in units]
        return sorted(ids, key=data.order.__getitem__)

    bundles: list[Bundle] = []
    in_component: set[str] = set()
    roots_by_file = _component_roots(project)
    for component in load_components(project):
        roots = roots_by_file.get(component["container_path"], [])
        if not roots:
            continue
        label = f"{component['type']} {component['name']}"
        members = members_in(data.reach_all([unit for _, unit in roots]))
        if not members:
            continue
        in_component |= set(members)
        key = f"file:{component['name']}"
        if len(members) <= limit:
            bundles.append(Bundle(key, label, tuple(members), component=component))
            continue
        # ESC-18: 상한을 넘으면 진입점별로 나눈다. 진입점이 없는 나머지는 차례대로 자른다.
        parts: list[Bundle] = []
        covered: set[str] = set()
        for fid in members:
            if findings[fid].kind is not FindingKind.ENTRY or data.unit_of[fid] is None:
                continue
            sub = [m for m in members_in(data.reach(data.unit_of[fid])) if m in set(members)]
            covered |= set(sub)
            symbol = findings[fid].location[0].symbol
            parts += _pieces(
                f"{key}#{fid}", f"{label} · 진입점 {fid} {symbol}", sub, limit, component=component
            )
        remaining = [m for m in members if m not in covered]
        if remaining:
            parts += _pieces(
                f"{key}#rest", f"{label} · 그 밖", remaining, limit, component=component
            )
        bundles += drop_covered(parts)

    # 설정 파일의 발견은 호출 관계가 없다. 한데 묶어 서로, 그리고 넘어오는 프리미티브와 엮어 본다.
    config_members = [m for m in members_in(_config_units(project)) if m not in in_component]
    if config_members:
        in_component |= set(config_members)
        bundles += _pieces(
            CONFIG_KEY,
            CONFIG_LABEL,
            config_members,
            limit,
            component={"type": "설정 파일", "name": CONFIG_LABEL},
        )

    # ESC-14: 어느 기준 파일에서도 도달하지 못한 발견은 진입점을 기준으로 묶는다.
    rest = set(findings) - in_component
    by_entry: set[str] = set()
    entry_bundles: list[Bundle] = []
    for fid in sorted(rest):
        finding = findings[fid]
        unit = data.unit_of[fid]
        if finding.kind is not FindingKind.ENTRY or unit is None:
            continue
        reach = data.reach(unit)
        members = [m for m in members_in(reach) if m in rest]
        by_entry |= set(members)
        location = finding.location[0]
        entry_bundles += _pieces(
            f"entry:{fid}", f"진입점 {fid} · {location.symbol}", members, limit
        )
    bundles += drop_covered(entry_bundles)

    left = sorted(rest - by_entry, key=data.order.__getitem__)
    if left:
        bundles += _pieces(UNASSIGNED, UNASSIGNED, left, limit)

    # ESC-15: 다른 프로세스나 파일로 넘어가는 능력을 가진 프리미티브는 다른 묶음에도 넣는다.
    crossing = sorted(
        fid
        for fid in in_component
        if findings[fid].capability is not None
        and findings[fid].capability.tag in CROSS_COMPONENT_TAGS
    )
    result = []
    for bundle in bundles:
        bridges = ()
        if bundle.component is not None:
            bridges = tuple(fid for fid in crossing if fid not in bundle.finding_ids)
        result.append(
            Bundle(bundle.key, bundle.label, bundle.finding_ids, bridges, bundle.component)
        )
    return sorted(result, key=lambda b: b.key)
