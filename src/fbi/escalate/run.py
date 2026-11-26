"""취약점 키우기 단계(S3)의 실행 (요구 명세서 5.5절, ORC-03).

1라운드에서 묶음마다 단독 평가와 체인 구성을 하고, 그 뒤의 라운드에서 빠진 고리 탐색과 영향
확대를 한다. 각 라운드의 계획은 직전 라운드의 기록에서 결정적으로 나온다. LLM은 주입받은
워커 함수만 부른다.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

from fbi.escalate import overlap
from fbi.escalate.apply import STAGE, apply_escalation
from fbi.escalate.bundles import build_bundles, load_input
from fbi.escalate.candidates import link_candidates
from fbi.escalate.prompt import (
    KIND_BUNDLE,
    KIND_ESCALATE,
    KIND_MISSING,
    KIND_REEVAL,
    OTHER_CHAINS_MAX,
    build_escalate_prompt,
    prompt_version,
)
from fbi.escalate.validate import unit_at, validate_escalation
from fbi.models import worker_schema
from fbi.models.records import (
    Chain,
    ChainStatus,
    EscalationRecord,
    FindingKind,
    FindingStatus,
    Likelihood,
    RequestType,
)
from fbi.orchestrator import stages
from fbi.orchestrator.queue import (
    BLOCKED,
    FAILED,
    PENDING,
    RETIRED,
    RUNNING,
    Validation,
    WorkUnit,
    run_stage,
)
from fbi.project import EVIDENCE_DIR, Project
from fbi.review.chunker import SourceCache
from fbi.review.run import (
    BUDGET_KEY,
    _decision,
    _preflight_request,
    add_usage,
    over_budget,
    preflight,
    stage_worker,
    start_run,
)
from fbi.userreq.requests import OPTION_EXEMPT, OPTION_PROCEED, OPTION_RETRY, OPTION_STOP

META_STATE = "escalate_state"
META_EXEMPT = "escalate_exempt"
META_HANDLED = "escalate_failed_handled"
# 오탐 표시를 되돌린 발견. 체인 ID → 다시 평가할 때 함께 줄 발견 ID.
META_RESTORED = "escalate_restored"
FAILED_KEY = "escalate-failed:"
ACTIVE = (PENDING, RUNNING, BLOCKED, FAILED)
MAX_PASSES = 8

REASON_NOTHING_NEW = "새 프리미티브나 새 체인이 더 나오지 않았다"
REASON_ROUND_LIMIT = "설정한 반복 횟수에 도달했다"
REASON_NOTHING_LEFT = "더 찾아볼 빠진 고리와 확대할 체인이 없다"
REASON_BUDGET = "사용량 한도에 도달했다"
REASON_ALL_LINKS_GONE = "모든 고리가 조합에서 빠졌다"
REASON_EXEMPTED = "다시 평가하는 데 실패했고 사용자가 면제했다"
REASON_ROUND_CAP = "라운드의 작업 상한을 넘었다"


class EscalateError(RuntimeError):
    pass


class Worker(Protocol):
    """워커가 갖춰야 할 호출 형태. 실제 구현은 fbi.worker.codex.CodexRunner이다."""

    def call(self, prompt: str, schema: dict, *, web_search: str, cwd): ...


@dataclass
class EscalateSummary:
    status: str = "완료"
    message: str = ""
    planned: int = 0
    completed: int = 0
    failed_attempts: int = 0
    split: int = 0
    given_up: list[str] = field(default_factory=list)
    round: int = 1
    finish_reason: str | None = None
    stage: str = "S3"


def escalate_schema() -> dict:
    return worker_schema("worker_escalate_output")


# ---------------------------------------------------------------- 상태


def _fresh_state() -> dict:
    return {"round": 1, "current": [], "finished": False, "reason": None, "history": []}


def load_state(project: Project) -> dict:
    return project.store.get_meta(META_STATE, _fresh_state())


def _held_units(project: Project) -> list[WorkUnit]:
    """실패해서 닫았고, 사용자의 응답을 기다리고 있는 작업 단위."""
    pending = project.requests.pending_keys()
    return [wu for wu in project.queue.list(STAGE, RETIRED) if f"{FAILED_KEY}{wu.id}" in pending]


def refresh_gate_meta(project: Project) -> dict[str, int]:
    """G3이 보는 수치를 상태에서 다시 센다."""
    store = project.store
    exempt = set(store.get_meta(META_EXEMPT, []))
    rows = store.query(
        "SELECT finding_id FROM findings WHERE kind = ? AND status = ? "
        "AND finding_id NOT IN (SELECT finding_id FROM assessments)",
        [FindingKind.SLOPPY, FindingStatus.REGISTERED],
    )
    pending_solo = len({row["finding_id"] for row in rows} - exempt)
    waiting = [wu for state in ACTIVE for wu in project.queue.list(STAGE, state)]
    waiting += _held_units(project)
    candidates = sum(len(wu.payload.get("candidates", [])) for wu in waiting)
    reevaluate = store.scalar(
        "SELECT COUNT(*) FROM chains WHERE status = ?", [ChainStatus.NEEDS_REEVALUATION]
    )
    with store.transaction():
        store.set_meta(stages.META_PENDING_SOLO, pending_solo)
        store.set_meta(stages.META_PENDING_CANDIDATES, candidates + reevaluate)
    return {"pending_solo": pending_solo, "pending_candidates": candidates + reevaluate}


# ---------------------------------------------------------------- 계획


def _plan(project: Project, payloads: list[dict], round: int) -> list[str]:
    """작업 단위를 넣는다. 이미 있는 것 뒤에 이어서 번호를 매긴다."""
    if not payloads:
        return []
    last = project.store.scalar("SELECT COUNT(*) FROM work_units WHERE stage = ?", [STAGE])
    units = [
        WorkUnit(
            id=f"{STAGE}-{last + number:06d}",
            stage=STAGE,
            kind=payload["kind"],
            payload=payload,
            round=round,
        )
        for number, payload in enumerate(payloads, start=1)
    ]
    project.queue.plan(units)
    return [wu.id for wu in units]


def _registered(project: Project, finding_ids: list[str]) -> tuple[list[str], list[str]]:
    """조합에 쓸 수 있는 발견과 빠진 발견으로 나눈다. 순서를 지키고 겹치는 것은 뺀다."""
    kept: list[str] = []
    removed: list[str] = []
    for finding_id in dict.fromkeys(finding_ids):
        finding = project.store.get_finding(finding_id)
        usable = finding is not None and finding.status is FindingStatus.REGISTERED
        (kept if usable else removed).append(finding_id)
    return kept, removed


def _context_units(project: Project, finding_ids: list[str]) -> list[str]:
    units = set()
    for finding_id in finding_ids:
        finding = project.store.get_finding(finding_id)
        if finding is None or not finding.location:
            continue
        location = finding.location[0]
        unit = unit_at(project, location.bundle_path, location.line_start, location.line_end)
        if unit is not None:
            units.add(unit)
    return sorted(units)


def plan_base(project: Project) -> list[str]:
    """묶음마다 1라운드의 작업 단위를 만든다 (ESC-14, WRK-02).

    새 발견이 더해진 묶음과, 단독 평가가 없는 부실 코드가 남은 묶음만 계획한다. 그래서 여러 번
    불러도 같은 작업이 다시 생기지 않는다.
    """
    store = project.store
    queue = project.queue
    data = load_input(project)
    bundles = build_bundles(project, data)
    limit = project.config.escalate.candidates_max

    bundle_units = [wu for wu in queue.list(STAGE) if wu.payload["kind"] == KIND_BUNDLE]
    covered: dict[str, set[str]] = {}
    for wu in bundle_units:
        covered.setdefault(wu.payload["bundle"], set()).update(wu.payload["finding_ids"])

    def fresh(bundle) -> bool:
        # 이 단계에서 찾은 발견은 찾은 작업이 이미 평가했으므로 다시 계획할 사유가 아니다.
        seen = covered.get(bundle.key, set())
        return any(
            fid not in seen and data.findings[fid].origin.stage != STAGE
            for fid in bundle.finding_ids
        )

    replan = {bundle.key for bundle in bundles if fresh(bundle)}
    for wu in bundle_units:
        if wu.state == PENDING and wu.payload["bundle"] in replan:
            queue.retire(wu.id, "묶음에 새 발견이 더해져 다시 계획함")

    owned = {row["finding_id"] for row in store.query("SELECT finding_id FROM assessments")}
    owned |= set(store.get_meta(META_EXEMPT, []))
    for state in ACTIVE:
        for wu in queue.list(STAGE, state):
            owned |= set(wu.payload.get("assess_ids", []))
    for wu in _held_units(project):
        owned |= set(wu.payload.get("assess_ids", []))

    payloads = []
    for bundle in bundles:
        # ESC-02: 부실 코드는 처음 든 묶음에서 한 번만 단독 평가한다.
        assess = [
            fid
            for fid in bundle.finding_ids
            if data.findings[fid].kind is FindingKind.SLOPPY and fid not in owned
        ]
        if bundle.key not in replan and not assess:
            continue
        owned |= set(assess)
        members = [*bundle.finding_ids, *bundle.bridge_ids]
        payloads.append(
            {
                "kind": KIND_BUNDLE,
                "bundle": bundle.key,
                "label": bundle.label,
                "component": bundle.component,
                "finding_ids": list(bundle.finding_ids),
                "bridge_ids": list(bundle.bridge_ids),
                "assess_ids": assess,
                "candidates": link_candidates(data, members, limit),
                "context_unit_ids": sorted(
                    {data.unit_of[fid] for fid in bundle.finding_ids if data.unit_of[fid]}
                ),
            }
        )
    return _plan(project, payloads, 1)


def plan_reeval(project: Project) -> list[str]:
    """ESC-17: `재평가 필요`인 체인마다, 그 체인만 다시 평가하는 작업 단위를 만든다."""
    store = project.store
    active = {
        wu.payload["chain_id"]
        for state in ACTIVE
        for wu in project.queue.list(STAGE, state)
        if wu.payload["kind"] == KIND_REEVAL
    }
    active |= {wu.payload.get("chain_id") for wu in _held_units(project)}
    payloads = []
    restored = store.get_meta(META_RESTORED, {})
    for chain in store.list_chains(ChainStatus.NEEDS_REEVALUATION):
        if chain.id in active:
            continue
        # 오탐 표시가 되돌려진 발견은 체인에서 빠져 있더라도 다시 재료로 준다.
        back = restored.pop(chain.id, [])
        kept, removed = _registered(project, [*[link.finding_id for link in chain.links], *back])
        if not kept:
            store.save_chain(
                chain.model_copy(
                    update={
                        "status": ChainStatus.NOT_ESTABLISHED,
                        "status_reason": REASON_ALL_LINKS_GONE,
                        "updated_at": store.now(),
                    }
                )
            )
            continue
        payloads.append(
            {
                "kind": KIND_REEVAL,
                "chain_id": chain.id,
                "label": f"체인 {chain.id}의 재평가",
                "finding_ids": kept,
                "removed_ids": removed,
                "assess_ids": [],
                "candidates": [],
                "context_unit_ids": _context_units(project, kept),
            }
        )
    store.set_meta(META_RESTORED, restored)
    return _plan(project, payloads, 1)


def _records(project: Project, work_unit_ids: list[str]) -> list[EscalationRecord]:
    if not work_unit_ids:
        return []
    marks = ",".join("?" for _ in work_unit_ids)
    rows = project.store.query(
        f"SELECT data FROM escalations WHERE work_unit_id IN ({marks}) ORDER BY work_unit_id, id",
        work_unit_ids,
    )
    return [EscalationRecord.model_validate_json(row["data"]) for row in rows]


def chain_version(chain: Chain) -> str:
    """체인의 고리와 등급이 바뀌면 달라지는 값. 같은 체인을 거듭 확대하지 않기 위해 쓴다."""
    text = json.dumps(
        [
            [link.finding_id for link in chain.links],
            chain.likelihood.grade,
            chain.impact.grade,
            chain.attacker_model,
        ],
        ensure_ascii=False,
    )
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def _missing_payloads(project: Project, records: list[EscalationRecord], all_units) -> list:
    """ESC-07: 빠진 고리를 찾아볼 작업. 돌려주는 것은 (작업 내용 또는 None, 체인 ID)의 목록이다.

    같은 곳을 거듭 찾지 않도록 세 가지를 거른다. 발생 가능성이 `낮음`인 체인(도달 경로가 없거나
    방어 코드를 확인한 것)은 찾지 않는다. 고리가 절반 이상 겹치는 체인으로 이미 찾아본 단위는
    뺀다. 라운드의 상한을 넘는 것은 하지 않는다(작업 내용이 None이다).
    """
    store = project.store
    limit = project.config.escalate.missing_max_per_round
    # 이미 찾아본 곳. 체인이 있는 탐색은 그때의 고리 집합과 함께, 없는 탐색은 따로 둔다.
    by_links: list[tuple[frozenset[str], set[str]]] = []
    loose: set[str] = set()
    for wu in all_units:
        if wu.payload["kind"] != KIND_MISSING:
            continue
        if wu.payload.get("chain_id"):
            by_links.append((frozenset(wu.payload["finding_ids"]), set(wu.payload["unit_ids"])))
        else:
            loose.update(wu.payload["unit_ids"])

    items = []
    for record in records:
        for item in record.missing_links:
            chain = store.get_chain(item.chain_id) if item.chain_id else None
            if chain is not None and (
                chain.status is not ChainStatus.NOT_ESTABLISHED
                or chain.likelihood.grade is Likelihood.LOW
            ):
                continue
            items.append((overlap.rank(chain) if chain else (9,), len(items), record, item, chain))

    result = []
    planned = 0
    for _, _, record, item, chain in sorted(items, key=lambda entry: entry[:2]):
        if chain is not None:
            links = overlap.link_set(chain)
            seen: set[str] = set()
            for other, units in by_links:
                if overlap.related(links, other):
                    seen |= units
        else:
            seen = loose
        units = [unit for unit in item.link.next_unit_ids if unit not in seen]
        if not units:
            continue
        if planned >= limit:
            result.append((None, item.chain_id))
            continue
        planned += 1
        if chain is not None:
            by_links.append((links, set(units)))
        else:
            loose.update(units)
        source_ids = [link.finding_id for link in chain.links] if chain else record.finding_ids
        kept, _ = _registered(project, source_ids)
        label = f"체인 {item.chain_id}의 빠진 고리 탐색" if chain else "빠진 고리 탐색"
        result.append(
            (
                {
                    "kind": KIND_MISSING,
                    "chain_id": item.chain_id,
                    "label": label,
                    "finding_ids": kept,
                    "assess_ids": [],
                    "candidates": [],
                    "precondition": item.link.precondition,
                    "capability": item.link.capability,
                    "searched": item.link.searched,
                    "unit_ids": units,
                    "context_unit_ids": units,
                },
                item.chain_id,
            )
        )
    return result


def _escalate_payloads(project: Project, records: list[EscalationRecord], all_units) -> list:
    """ESC-08: 영향을 따로 키워 볼 체인. 돌려주는 것은 (작업 내용 또는 None, 체인 ID)의 목록이다.

    체인을 만든 작업이 이미 체인마다 확대를 시도해 적어 두었다. 여기서 만드는 작업은 다른
    묶음의 체인과 결합해 보는 것이 목적이므로, 겹치는 체인마다 하지 않는다. 다른 성립 체인에
    덮이는 체인은 빼고, 묶음마다 등급이 가장 높은 체인부터 돌아가며 고르되 이미 고른 체인과
    고리가 절반 이상 겹치는 것은 뒤로 미룬다. 라운드의 상한을 넘는 것은 하지 않는다.
    """
    store = project.store
    limit = project.config.escalate.escalate_max_per_round
    targets: set[str] = set()
    for record in records:
        targets.update(record.chain_ids)
        targets.update(record.replaced_chain_ids)
    tried = {
        (wu.payload["chain_id"], wu.payload["chain_version"])
        for wu in all_units
        if wu.payload["kind"] == KIND_ESCALATE
    }
    escalated = [
        frozenset(wu.payload["finding_ids"])
        for wu in all_units
        if wu.payload["kind"] == KIND_ESCALATE
    ]
    top, _ = overlap.split_covered(store.list_chains(ChainStatus.ESTABLISHED))
    by_origin: dict[str, list[Chain]] = {}
    for chain in top:
        if chain.id in targets and (chain.id, chain_version(chain)) not in tried:
            origin = chain.origin.work_unit_id if chain.origin else ""
            by_origin.setdefault(origin, []).append(chain)
    for group in by_origin.values():
        group.sort(key=overlap.rank)

    # 묶음마다 하나씩 돌아가며 늘어놓는다.
    groups = sorted(by_origin.values(), key=lambda group: overlap.rank(group[0]))
    ordered: list[Chain] = []
    for depth in range(max((len(group) for group in groups), default=0)):
        ordered += [group[depth] for group in groups if depth < len(group)]

    fresh: list[Chain] = []
    later: list[Chain] = []
    for chain in ordered:
        links = overlap.link_set(chain)
        close = any(overlap.related(links, other) for other in escalated)
        (later if close else fresh).append(chain)
        escalated.append(links)

    ranked = sorted(top, key=overlap.rank)
    result = []
    for number, chain in enumerate([*fresh, *later]):
        if number >= limit:
            result.append((None, chain.id))
            continue
        links = overlap.link_set(chain)
        kept, _ = _registered(project, [link.finding_id for link in chain.links])
        # 결합해 볼 만한 것은 이 체인과 겹치지 않는 체인이다.
        others = [
            other.id
            for other in ranked
            if other.id != chain.id and not overlap.related(links, overlap.link_set(other))
        ]
        result.append(
            (
                {
                    "kind": KIND_ESCALATE,
                    "chain_id": chain.id,
                    "chain_version": chain_version(chain),
                    "label": f"체인 {chain.id}의 영향 확대",
                    "finding_ids": kept,
                    "assess_ids": [],
                    "candidates": [],
                    "other_chain_ids": others[:OTHER_CHAINS_MAX],
                    "context_unit_ids": _context_units(project, kept),
                },
                chain.id,
            )
        )
    return result


def plan_next_round(project: Project, current: list[str], round: int) -> list[str]:
    """ESC-07, ESC-08, ORC-03: 방금 끝난 라운드의 기록에서 다음 라운드의 작업을 만든다.

    영향 확대 작업이 낸 체인과 빠진 고리는 다음 탐색의 출발점으로 쓰지 않는다. 확대한 것을 다시
    확대하면 서로 겹치는 체인만 늘어난다.
    """
    records = [r for r in _records(project, current) if r.kind != KIND_ESCALATE]
    all_units = project.queue.list(STAGE)
    payloads: list[dict] = []
    for kind, found in (
        (KIND_MISSING, _missing_payloads(project, records, all_units)),
        (KIND_ESCALATE, _escalate_payloads(project, records, all_units)),
    ):
        payloads += [payload for payload, _ in found if payload is not None]
        dropped = [chain_id for payload, chain_id in found if payload is None]
        if dropped:
            project.store.log_event(
                "escalate_skipped",
                {"kind": kind, "reason": REASON_ROUND_CAP, "chains": dropped, "round": round + 1},
            )
    return _plan(project, payloads, round + 1)


# ---------------------------------------------------------------- 실행


def _process(
    project: Project,
    worker: Worker,
    *,
    run_id: str,
    should_stop: Callable[[], bool],
    round: int,
):
    store = project.store
    evidence = project.directory / EVIDENCE_DIR
    source = SourceCache(evidence)
    schema = escalate_schema()
    mode = project.config.escalate.web_search
    checks: dict[str, object] = {}
    started: dict[str, str] = {}

    def prepare(wu: WorkUnit) -> str:
        started[wu.id] = store.now()
        return build_escalate_prompt(project, wu.payload, web_search=mode)

    def call(wu: WorkUnit, prompt: str):
        # ESC-19, WRK-06: 증적 묶음의 루트에서 읽기 전용으로 실행한다.
        return worker.call(prompt, schema, web_search=mode, cwd=evidence)

    def validate(wu: WorkUnit, result) -> Validation:
        add_usage(project, result)
        if not result.ok:
            return Validation(False, result.error or "워커 호출 실패")
        check = validate_escalation(project, wu.payload, result.output, source)
        checks[wu.id] = check
        if not check.ok:
            # 다시 시도해 성공하면 작업 단위의 오류가 지워지므로, 불합격 사유를 따로 남긴다.
            store.log_event("escalate_rejected", {"work_unit": wu.id, "error": check.error})
        return Validation(check.ok, check.error)

    def apply(wu: WorkUnit, result) -> None:
        apply_escalation(
            project,
            wu,
            checks.pop(wu.id),
            source,
            run_id=run_id,
            session_id=result.session_id or "unknown",
            started_at=started.pop(wu.id, store.now()),
            tool_calls=getattr(result, "tool_calls", 0),
        )

    return run_stage(
        project.queue,
        STAGE,
        worker=call,
        validate=validate,
        apply=apply,
        concurrency=project.config.worker.concurrency,
        should_stop=lambda: should_stop() or over_budget(project),
        round=round,
        prepare=prepare,
    )


def _handle_failures(project: Project, summary: EscalateSummary) -> list[str]:
    """시도 횟수를 다 쓴 작업 단위를 처리한다. 새로 만든 작업 단위의 ID를 돌려준다."""
    queue = project.queue
    created: list[str] = []
    for wu in queue.list(STAGE, FAILED):
        kind = wu.payload["kind"]
        assess = wu.payload.get("assess_ids", [])
        if kind == KIND_BUNDLE and len(assess) > 1:
            # 단독 평가할 것을 반으로 나눈 작업 둘로 바꾼다. 연결 후보는 앞쪽에만 둔다.
            half = (len(assess) + 1) // 2
            first = {**wu.payload, "assess_ids": assess[:half]}
            second = {**wu.payload, "assess_ids": assess[half:], "candidates": []}
            created += _plan(project, [first, second], wu.round)
            queue.retire(wu.id, f"작업 둘로 나눔. 마지막 오류: {wu.last_error}")
            summary.split += 1
        elif kind in (KIND_BUNDLE, KIND_REEVAL):
            queue.retire(wu.id, f"반복 실패. 마지막 오류: {wu.last_error}")
            project.requests.create(
                type=RequestType.DECISION,
                reason=(
                    f"취약점 키우기 작업 {wu.id}({wu.payload.get('label', kind)})가 "
                    f"{queue.max_attempts}회 실패했다. 이 작업이 끝나야 다음 단계로 넘어간다."
                ),
                todo=(
                    f"다시 시도하려면 `{OPTION_RETRY}`를, 이 작업의 평가를 건너뛰려면 "
                    f"`{OPTION_EXEMPT}`를 고르고 다시 실행한다."
                ),
                options=[OPTION_RETRY, OPTION_EXEMPT],
                error_text=wu.last_error,
                dedupe_key=f"{FAILED_KEY}{wu.id}",
            )
            summary.given_up.append(wu.id)
        else:
            # 빠진 고리 탐색과 영향 확대는 실패해도 단계를 막지 않는다. 건너뛴 것을 남긴다.
            queue.retire(wu.id, f"탐색 작업 실패로 건너뜀. 마지막 오류: {wu.last_error}")
            project.store.log_event(
                "escalate_skipped", {"work_unit": wu.id, "kind": kind, "error": wu.last_error}
            )
    return created


def _restore_failed(project: Project) -> list[str]:
    """실패한 작업에 대한 사용자의 응답을 반영한다."""
    store = project.store
    handled = set(store.get_meta(META_HANDLED, []))
    exempt = set(store.get_meta(META_EXEMPT, []))
    created: list[str] = []
    for wu in project.queue.list(STAGE, RETIRED):
        if wu.id in handled:
            continue
        answer = _decision(project, f"{FAILED_KEY}{wu.id}")
        if answer is None:
            continue
        if answer == OPTION_RETRY:
            created += _plan(project, [wu.payload], wu.round)
        elif answer == OPTION_EXEMPT:
            exempt |= set(wu.payload.get("assess_ids", []))
            chain = store.get_chain(wu.payload.get("chain_id") or "")
            if wu.payload["kind"] == KIND_REEVAL and chain is not None:
                store.save_chain(
                    chain.model_copy(
                        update={
                            "status": ChainStatus.NOT_ESTABLISHED,
                            "status_reason": REASON_EXEMPTED,
                            "updated_at": store.now(),
                        }
                    )
                )
        handled.add(wu.id)
    with store.transaction():
        store.set_meta(META_HANDLED, sorted(handled))
        store.set_meta(META_EXEMPT, sorted(exempt))
    return created


def _drain(
    project: Project,
    worker: Worker,
    run_id: str,
    should_stop: Callable[[], bool],
    summary: EscalateSummary,
    state: dict,
) -> bool:
    """대기 중인 작업 단위를 라운드 순서로 처리한다. 남김없이 끝났으면 참을 돌려준다."""
    queue = project.queue
    for _ in range(MAX_PASSES):
        rounds = queue.pending_rounds(STAGE)
        if not rounds or should_stop() or over_budget(project):
            break
        for number in rounds:
            stats = _process(project, worker, run_id=run_id, should_stop=should_stop, round=number)
            summary.completed += stats.completed
            summary.failed_attempts += stats.failed_attempts
            if should_stop() or over_budget(project):
                break
        state["current"] += _handle_failures(project, summary)
    return not queue.pending_rounds(STAGE) and not should_stop()


def _finish(project: Project, state: dict, reason: str) -> None:
    """ESC-09: 탐색을 끝내고 사유를 남긴다."""
    store = project.store
    state.update(finished=True, reason=reason)
    with store.transaction():
        store.set_meta(META_STATE, state)
        store.set_meta(stages.META_EXPLORATION_FINISHED, True)
        store.log_event("escalate_finished", {"reason": reason, "rounds": state["round"]})


def run_escalate(
    project: Project,
    worker: Worker,
    *,
    codex_cli_version: str | None = None,
    codex_config: str | None = None,
    should_stop: Callable[[], bool] = lambda: False,
) -> EscalateSummary:
    """취약점 키우기 단계를 실행한다. 멈춘 곳에서 다시 부르면 이어서 진행한다 (OPS-01)."""
    store = project.store
    summary = EscalateSummary()
    snapshot = stages.read_snapshot(store)
    summary.stage = snapshot.stage
    if snapshot.stage in (stages.Stage.S1, stages.Stage.S2):
        gate = stages.current_gate(snapshot)
        summary.status = "시작할 수 없음"
        summary.message = "앞 단계가 끝나지 않았다: " + "; ".join(gate.reasons)
        return summary
    if snapshot.stage is not stages.Stage.S3:
        summary.status = "해당 없음"
        summary.message = f"현재 단계는 {snapshot.stage}이다"
        return summary

    project.queue.recover()  # OPS-09
    worker = stage_worker(worker, STAGE)
    run_id = start_run(project, codex_cli_version, codex_config, prompt_version(), STAGE)
    error = preflight(project, worker)
    if error is not None:
        _preflight_request(project, error)
        summary.status = "도구 문제"
        summary.message = error
        return summary

    state = load_state(project)
    if state["finished"] and not snapshot.exploration_finished:
        # 분모가 늘어 앞 단계로 되돌아갔다가 다시 온 것이다 (OPS-03). 탐색을 처음부터 한다.
        state = _fresh_state()
    planned = _restore_failed(project)
    if not snapshot.exploration_finished:
        planned += plan_base(project)
    planned += plan_reeval(project)
    state["current"] += planned
    summary.planned = len(planned)
    store.set_meta(META_STATE, state)
    max_rounds = project.config.escalate.max_rounds

    while True:
        drained = _drain(project, worker, run_id, should_stop, summary, state)
        store.set_meta(META_STATE, state)
        counts = refresh_gate_meta(project)
        if not drained or over_budget(project):
            summary.status = "일시 정지"
            break
        if stages.read_snapshot(store).exploration_finished:
            break  # 다시 평가할 체인만 처리했다.
        if summary.given_up or _held_units(project) or counts["pending_solo"]:
            summary.status = "사용자 확인 대기"
            summary.message = "실패한 작업에 대한 응답을 기다리고 있다"
            break

        records = _records(project, state["current"])
        outcome = {
            "round": state["round"],
            "work_units": len(state["current"]),
            "new_findings": sum(len(r.new_finding_ids) for r in records),
            "new_chains": sum(len(r.chain_ids) for r in records),
            "changed": any(r.changed for r in records),
        }
        state["history"].append(outcome)
        if state["round"] > 1 and not outcome["changed"]:
            _finish(project, state, REASON_NOTHING_NEW)
            break
        if state["round"] - 1 >= max_rounds:
            _finish(project, state, REASON_ROUND_LIMIT)
            break
        following = plan_next_round(project, state["current"], state["round"])
        if not following:
            _finish(project, state, REASON_NOTHING_LEFT)
            break
        summary.planned += len(following)
        state.update(round=state["round"] + 1, current=following)
        store.set_meta(META_STATE, state)

    if over_budget(project) and not state["finished"]:
        base_left = [
            wu
            for wu in project.queue.list(STAGE, PENDING)
            if wu.payload["kind"] in (KIND_BUNDLE, KIND_REEVAL)
        ]
        if not base_left and not refresh_gate_meta(project)["pending_solo"]:
            # ESC-09: 탐색 도중에 한도에 닿으면 남은 탐색을 접고 끝낸다.
            for wu in project.queue.list(STAGE, PENDING):
                project.queue.retire(wu.id, "사용량 한도에 닿아 하지 않음")
            _finish(project, state, REASON_BUDGET)
            summary.status = "완료"
        else:
            project.requests.create(
                type=RequestType.DECISION,
                reason=(
                    "누적 토큰 사용량이 설정한 한도(limits.token_budget)에 도달해 "
                    "취약점 키우기를 멈추었다."
                ),
                todo=f"한도를 올린 뒤 `{OPTION_PROCEED}`을 고르고 다시 실행한다.",
                options=[OPTION_PROCEED, OPTION_STOP],
                dedupe_key=BUDGET_KEY,
            )
            summary.status = "한도 도달"

    refresh_gate_meta(project)
    summary.round = state["round"]
    summary.finish_reason = state["reason"]
    summary.stage = stages.try_advance(store)
    return summary


# ---------------------------------------------------------------- 사용자 판정 (ESC-17)


def reject_finding(project: Project, finding_id: str, reason: str) -> list[str]:
    """발견을 오탐으로 표시한다. 그 발견을 고리로 쓴 체인의 ID를 돌려준다.

    발견은 조합에서 빠지고, 그 발견을 쓴 체인만 `재평가 필요`가 된다 (AC-19).
    """
    store = project.store
    if not reason.strip():
        raise EscalateError("오탐으로 표시하는 사유를 적어야 한다")
    finding = store.get_finding(finding_id)
    if finding is None:
        raise EscalateError(f"없는 발견이다: {finding_id}")
    if finding.status is not FindingStatus.REGISTERED:
        raise EscalateError(f"이미 조합에서 빠진 발견이다: {finding_id} ({finding.status})")
    affected: list[str] = []
    with store.transaction():
        store.save_finding(
            finding.model_copy(
                update={
                    "status": FindingStatus.USER_REJECTED,
                    "status_reason": reason.strip(),
                    "status_at": store.now(),
                }
            )
        )
        for chain in store.list_chains():
            if all(link.finding_id != finding_id for link in chain.links):
                continue
            affected.append(chain.id)
            store.save_chain(
                chain.model_copy(
                    update={
                        "status": ChainStatus.NEEDS_REEVALUATION,
                        "status_reason": f"{finding_id}이 오탐으로 표시되었다",
                        "updated_at": store.now(),
                    }
                )
            )
        if affected:
            # 영향받는 체인을 다시 평가한 뒤 보고서를 다시 쓴다.
            _back_to_escalation(project)
        store.log_event(
            "finding_rejected", {"finding": finding_id, "reason": reason, "chains": affected}
        )
    refresh_gate_meta(project)
    return affected


def _back_to_escalation(project: Project) -> None:
    """보고서 단계나 완료 단계에 있었으면 취약점 키우기로 되돌린다. 보고서는 다시 쓴다."""
    store = project.store
    stage = stages.Stage(store.get_meta(stages.META_STAGE, stages.Stage.S1))
    if stage in (stages.Stage.S4, stages.Stage.DONE):
        store.set_meta(stages.META_STAGE, stages.Stage.S3)
        store.set_meta(stages.META_REPORTS_DONE, False)
        store.log_event("stage_changed", {"from": stage, "to": stages.Stage.S3})


def restore_finding(project: Project, finding_id: str, reason: str) -> list[str]:
    """DSH-13: 오탐 표시를 되돌린다. 다시 평가하게 되는 체인의 ID를 돌려준다.

    발견은 조합에 돌아오고, 그 발견을 빼느라 다시 평가했던 체인만 `재평가 필요`가 된다.
    """
    store = project.store
    finding = store.get_finding(finding_id)
    if finding is None:
        raise EscalateError(f"없는 발견이다: {finding_id}")
    if finding.status is not FindingStatus.USER_REJECTED:
        raise EscalateError(f"오탐으로 표시된 발견이 아니다: {finding_id} ({finding.status})")
    # 표시할 때 영향을 받았던 체인을 이력에서 찾는다.
    affected: list[str] = []
    rows = store.query("SELECT data FROM events WHERE kind = 'finding_rejected' ORDER BY id")
    for row in rows:
        data = json.loads(row["data"])
        if data.get("finding") == finding_id:
            affected = [c for c in data.get("chains", []) if store.get_chain(c) is not None]
    with store.transaction():
        store.save_finding(
            finding.model_copy(
                update={
                    "status": FindingStatus.REGISTERED,
                    "status_reason": None,
                    "status_at": store.now(),
                }
            )
        )
        restored = store.get_meta(META_RESTORED, {})
        for chain_id in affected:
            chain = store.get_chain(chain_id)
            restored.setdefault(chain_id, [])
            if finding_id not in restored[chain_id]:
                restored[chain_id].append(finding_id)
            store.save_chain(
                chain.model_copy(
                    update={
                        "status": ChainStatus.NEEDS_REEVALUATION,
                        "status_reason": f"{finding_id}의 오탐 표시가 되돌려졌다",
                        "updated_at": store.now(),
                    }
                )
            )
        store.set_meta(META_RESTORED, restored)
        if affected:
            _back_to_escalation(project)
        store.log_event(
            "finding_restored", {"finding": finding_id, "reason": reason, "chains": affected}
        )
    refresh_gate_meta(project)
    return affected
