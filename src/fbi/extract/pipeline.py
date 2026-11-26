"""펌웨어 추출 단계(S1)의 흐름.

1. 인벤토리: 펌웨어를 풀고 모든 파일을 적는다. APK는 `apks/` 폴더로 꺼내 두고 더 다루지 않는다.
2. 식별과 해시 대조: 공개 구성요소를 그대로 넣은 파일을 참조 해시로 가려 제외한다.
3. 범위 선정: 나머지 파일을 워커가 파일 단위로 `검토`와 `제외`로 나눈다.
4. 사용자 확인: 선정 결과를 사용자가 확인하거나 고친다. 확인 전에는 더 나아가지 않는다.
5. 추출기: 선정된 파일을 디컴파일하고 검토 단위로 나눈다. 검토 단위의 ID는 여기서만 정한다.
6. 분석: 분류, 호출 그래프, 층, 펌웨어 지도, 알려진 취약점 대조.

3번만 LLM을 쓰며, 그것도 작업 큐의 워커를 통해서이다. 나머지는 모두 결정적이다.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from fbi.extract.base import (
    ExtractContext,
    ExtractionResult,
    Extractor,
    UnitDraft,
    sha256_file,
)
from fbi.extract.inventory import InventorySummary, load_entries, run_inventory
from fbi.models.records import ReviewUnit
from fbi.orchestrator import stages
from fbi.project import EVIDENCE_DIR, Project
from fbi.store import unit_key
from fbi.userreq.requests import OPTION_PROCEED


@dataclass
class ExtractionSummary:
    inventory: InventorySummary
    skipped: list[str]
    units_added: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    requests_created: list[str] = field(default_factory=list)
    unclassified_files: int = 0
    stage: str = "S1"
    # 범위 선정이 끝나지 않았거나 사용자 확인을 기다려 추출기를 돌리지 않았다.
    waiting: str | None = None


# 추출 단계가 만드는 요청의 중복 방지 키 접두사. 추출을 다시 돌릴 때 대기 중인 요청과 맞춘다.
EXTRACTOR_REQUEST_PREFIXES = (
    "tool:native:",
    "restore:",
    "opaque:",
    "data-files:",
    "scope-selection:",
)


def default_extractors() -> list[Extractor]:
    # 순서가 결과에 영향을 주지 않도록, 추출기는 서로 다른 파일을 맡는다.
    from fbi.extract.detect import LeftoverExtractor
    from fbi.extract.native import NativeExtractor
    from fbi.extract.script import ConfigExtractor, ScriptExtractor

    return [ScriptExtractor(), ConfigExtractor(), NativeExtractor(), LeftoverExtractor()]


def _decisions(project: Project) -> dict[str, str]:
    """중복 방지 키마다 가장 최근에 받은 응답."""
    rows = project.store.query(
        "SELECT dedupe_key, data FROM requests WHERE dedupe_key IS NOT NULL "
        "AND state = 'responded' ORDER BY request_id"
    )
    return {row["dedupe_key"]: json.loads(row["data"])["response"] for row in rows}


def _sort_key(draft: UnitDraft) -> tuple:
    return (draft.bundle_path, draft.line_start, draft.line_end, draft.kind, draft.symbol)


def _register_units(project: Project, drafts: list[UnitDraft]) -> int:
    """초안을 정해진 순서로 정렬해 ID를 붙인다. 이미 등록된 단위는 건너뛴다 (NFR-01)."""
    store = project.store
    with store.transaction():
        fresh = []
        seen = set()
        for draft in sorted(drafts, key=_sort_key):
            key = unit_key(draft.container_path, draft.kind, draft.symbol)
            if key in seen or store.has_unit_key(key):
                continue
            seen.add(key)
            fresh.append(draft)
        ids = store.next_ids("U", len(fresh))
        units = [
            ReviewUnit(id=unit_id, **draft.model_dump())
            for unit_id, draft in zip(ids, fresh, strict=True)
        ]
        return store.add_units(units)


def _apply(project: Project, ctx: ExtractContext, name: str, result: ExtractionResult) -> int:
    store = project.store
    with store.transaction():
        for artifact in result.artifacts:
            store.record_artifact(
                artifact.bundle_path,
                sha256_file(ctx.local(artifact.bundle_path)),
                artifact.tool,
                artifact.tool_version,
            )
        for container_path, (scope, reason) in sorted(result.file_scopes.items()):
            store.set_file_scope(container_path, scope, reason)
        added = _register_units(project, result.units)
        for draft in result.requests:
            project.requests.create(
                type=draft.type,
                reason=draft.reason,
                todo=draft.todo,
                options=draft.options,
                error_text=draft.error_text,
                dedupe_key=draft.dedupe_key,
            )
        store.log_event(
            "extractor_finished",
            {"extractor": name, "units_added": added, "artifacts": len(result.artifacts)},
        )
    return added


def _identify(project: Project, summary: ExtractionSummary) -> None:
    """구성요소 식별과 참조 해시 대조. 결정적이며 LLM을 쓰지 않는다."""
    from fbi.extract.components import collect
    from fbi.extract.hashref import run_hash_check

    infos = collect(project)
    components = sum(1 for info in infos.values() if info.get("component"))
    packaged = sum(1 for info in infos.values() if info.get("package"))
    summary.notes.append(
        f"[식별] 이름으로 알아본 공개 구성요소 파일 {components}개, "
        f"패키지 관리자의 기록에 있는 파일 {packaged}개"
    )
    check = run_hash_check(project)
    sources = ", ".join(check.sources) if check.sources else "참조 없음"
    summary.notes.append(
        f"[해시 대조] {check.checked}개를 견주어 {check.matched}개가 공개 배포판과 일치해 "
        f"제외함, 불일치 {check.mismatched}개 (참조: {sources})"
    )
    for error in check.errors[:5]:
        summary.notes.append(f"[해시 대조] 참조를 얻지 못함: {error}")
    if len(check.errors) > 5:
        summary.notes.append(f"[해시 대조] 그 밖의 실패 {len(check.errors) - 5}건")


def _select(project: Project, worker, summary: ExtractionSummary, should_stop) -> bool:
    """범위 선정과 사용자 확인. 추출기로 넘어가도 되면 참을 돌려준다."""
    from fbi.extract import triage

    result = triage.run_triage(project, worker, should_stop=should_stop)
    if result.by_config or result.duplicates:
        summary.notes.append(
            f"[범위 선정] 사용자 설정으로 정한 파일 {result.by_config}개, "
            f"중복으로 제외한 파일 {result.duplicates}개"
        )
    if result.completed or result.failed:
        summary.notes.append(
            f"[범위 선정] 선정 작업 {result.completed}건 완료, 거듭 실패 {len(result.failed)}건"
        )
    waiting = triage.undecided(project)
    if result.pending and worker is None:
        summary.waiting = (
            f"범위 선정 작업 {result.pending}건이 남았다. 워커(Codex CLI)가 있어야 진행한다."
        )
        return False
    if waiting:
        summary.waiting = (
            f"범위가 정해지지 않은 파일이 {len(waiting)}개 있다. 추출을 다시 실행하면 선정을 "
            f"이어서 하고, 직접 정하려면 `fbi scope {project.name} --review <패턴>` 또는 "
            "`--exclude <패턴>`을 쓴다."
        )
        return False
    rows = triage.selection(project)
    if not rows:
        return True
    key, draft = triage.confirmation_request(project, result)
    if _decisions(project).get(key) == OPTION_PROCEED:
        return True
    # 선정이 달라졌으면 앞서 만든 확인 요청은 거둔다.
    for old_key, request_id in sorted(project.requests.pending_keys().items()):
        if old_key.startswith(triage.SELECTION_PREFIX) and old_key != key:
            project.requests.withdraw(request_id)
    project.requests.create(
        type=draft.type,
        reason=draft.reason,
        todo=draft.todo,
        options=draft.options,
        dedupe_key=draft.dedupe_key,
    )
    summary.waiting = (
        f"검토할 파일 {result.selected}개를 골랐다 (제외 {result.excluded}개). "
        "선정 결과의 확인을 기다린다."
    )
    return False


def _analyze(project: Project, summary: ExtractionSummary, *, units_changed: bool) -> None:
    """추출 뒤의 분석: 분류, 호출 그래프, 층, 펌웨어 지도, 알려진 취약점 대조.

    모두 결정적이며 LLM을 쓰지 않는다. 다시 실행하면 선정의 변경이 반영된다 (SCP-08).
    """
    from fbi.extract.callgraph import assign_layers, build_call_graph
    from fbi.extract.classify import classify_units
    from fbi.extract.fwmap import build_firmware_map
    from fbi.extract.vulns import match_known_vulnerabilities

    store = project.store
    has_edges = store.scalar("SELECT COUNT(*) FROM call_edges") > 0
    if units_changed or not has_edges:
        graph = build_call_graph(project)
        summary.notes.append(
            f"[호출 그래프] 호출이 있는 단위 {graph.units_with_calls}개, "
            f"호출 관계 {graph.edges}개, "
            f"호출을 뽑을 수 없는 단위 {graph.units_without_extraction}개"
        )
    classified = classify_units(project)
    layers = assign_layers(project)
    summary.notes.append(
        f"[분류] 검토 대상 단위 {classified.in_scope}개, 서드파티 {classified.third_party}개, "
        f"선정 제외 {classified.not_selected}개, 층 {layers}개"
    )
    build_firmware_map(project)
    vulns = match_known_vulnerabilities(project)
    if vulns.error:
        summary.notes.append(
            f"[알려진 취약점] 버전이 식별된 구성요소 {vulns.libraries}개. "
            f"조회에 실패함 ({vulns.error})"
        )
    elif vulns.request is not None:
        summary.notes.append(
            f"[알려진 취약점] 버전이 식별된 구성요소 {vulns.libraries}개. "
            "취약점 데이터가 없어 요청을 만듦"
        )
    elif vulns.source:
        summary.notes.append(
            f"[알려진 취약점] 구성요소 {vulns.libraries}개 가운데 "
            f"{vulns.libraries - vulns.unchecked}개를 대조해 ({vulns.source}, "
            f"기록 {vulns.records}건) {vulns.registered}건을 새로 등록함"
        )
    if vulns.withdrawn:
        summary.notes.append(f"요청 {vulns.withdrawn}을 거두었다 (사정이 없어짐)")


def run_extraction(
    project: Project,
    extractors: list[Extractor] | None = None,
    *,
    analyze: bool | None = None,
    worker=None,
    should_stop=lambda: False,
) -> ExtractionSummary:
    """S1을 실행한다. 다시 실행해도 단위와 분류가 중복되지 않는다.

    `extractors`를 주면 식별·선정·분석 없이 그 추출기만 돌린다 (시험용).
    `worker`는 범위 선정에 쓴다. 없으면 선정이 필요한 곳에서 멈춘다.
    """
    full = extractors is None
    if analyze is None:
        analyze = full
    inventory, skipped = run_inventory(project)
    summary = ExtractionSummary(inventory=inventory, skipped=skipped)
    before_requests = {r.id for r in project.requests.history()}
    proceed = True
    if full:
        _identify(project, summary)
        proceed = _select(project, worker, summary, should_stop)
    total_added = 0
    if proceed:
        ctx = ExtractContext(
            project_dir=project.directory,
            evidence_dir=project.directory / EVIDENCE_DIR,
            config=project.config,
            decisions=_decisions(project),
        )
        emitted: set[str] = set()
        for extractor in extractors if extractors is not None else default_extractors():
            files = extractor.select(load_entries(project))
            if not files:
                continue
            result = extractor.run(ctx, files)
            emitted |= {draft.dedupe_key for draft in result.requests}
            added = _apply(project, ctx, extractor.name, result)
            summary.units_added[extractor.name] = added
            summary.notes += [f"[{extractor.name}] {note}" for note in result.notes]
            total_added += added
        if full:
            # 추출기가 이번에 다시 내지 않은 요청은 사정이 없어진 것이므로 거둔다.
            for key, request_id in sorted(project.requests.pending_keys().items()):
                if key.startswith(EXTRACTOR_REQUEST_PREFIXES) and key not in emitted:
                    project.requests.withdraw(request_id)
                    summary.notes.append(f"요청 {request_id}을 거두었다 (사정이 없어짐)")
        if analyze:
            _analyze(project, summary, units_changed=bool(total_added))
    if total_added:
        # 단위가 늘면 재진입 규칙을 적용한다 (COV-08, OPS-03).
        stages.on_denominator_grew(project.store, total_added)
    summary.requests_created = sorted(
        r.id for r in project.requests.history() if r.id not in before_requests
    )
    summary.unclassified_files = project.store.count_unclassified_files()
    summary.stage = stages.read_snapshot(project.store).stage
    return summary
