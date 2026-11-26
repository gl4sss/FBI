"""대시보드의 조회 (DSH-01 ~ DSH-13).

화면에 보이는 모든 수치와 목록은 여기서 상태 저장소 하나를 읽어 만든다 (DSH-09).
원문은 증적 묶음의 파일에서 읽고, 비밀값은 일부를 가린다 (RPT-06).
"""

from __future__ import annotations

import json
from pathlib import Path

from fbi.models.records import (
    ChainStatus,
    Finding,
    FindingKind,
    FindingStatus,
    Likelihood,
    Scope,
)
from fbi.orchestrator import stages
from fbi.orchestrator.stages import STAGE_NAMES, Stage
from fbi.project import EVIDENCE_DIR, Project
from fbi.report.export import REPORTS_DIR
from fbi.report.facts import mask, secret_literals

PAGE_SIZE = 50
CONTEXT_LINES = 6
NOT_ASSESSED = "미평가"
STAGE_PREFIXES = {
    "S1": "펌웨어 추출",
    "S2-pilot": "코드 검토 (시험 실행)",
    "S2-recheck": "코드 검토 (표본 재검토)",
    "S2": "코드 검토",
    "S3": "취약점 키우기",
    "S4": "보고서 작성",
}


def _chain_links(project: Project) -> dict[str, list[str]]:
    """발견 ID → 그 발견을 고리로 쓴 체인 ID."""
    used: dict[str, list[str]] = {}
    for row in project.store.query("SELECT chain_id, data FROM chains ORDER BY chain_id"):
        for link in json.loads(row["data"])["links"]:
            chains = used.setdefault(link["finding_id"], [])
            if row["chain_id"] not in chains:
                chains.append(row["chain_id"])
    return used


# ---------------------------------------------------------------- 상단 지표 (DSH-01 ~ DSH-04)


def top_metrics(project: Project) -> dict:
    store = project.store
    snapshot = stages.read_snapshot(store)
    coverage = stages.coverage(snapshot)
    sloppy = store.query(
        "SELECT finding_id, group_id FROM findings WHERE kind = ? AND status = ?",
        [FindingKind.SLOPPY, FindingStatus.REGISTERED],
    )
    in_chain = _chain_links(project)
    known = store.scalar(
        "SELECT COUNT(*) FROM findings WHERE kind = ? AND status = ?",
        [FindingKind.KNOWN_VULN, FindingStatus.REGISTERED],
    )
    # DSH-04: 취약점 키우기 전에는 등급이 없다.
    likelihood = None
    if snapshot.stage not in (Stage.S1, Stage.S2):
        rows = store.query(
            "SELECT likelihood, COUNT(*) AS n FROM chains WHERE status = ? GROUP BY likelihood",
            [ChainStatus.ESTABLISHED],
        )
        counts = {row["likelihood"]: row["n"] for row in rows}
        likelihood = [(grade.value, counts.get(grade.value, 0)) for grade in Likelihood]
    return {
        "stage": snapshot.stage.value,
        "stage_name": STAGE_NAMES[snapshot.stage],
        "coverage_percent": coverage.percent,
        "done_units": coverage.done_units,
        "total_units": coverage.total_units,
        "sloppy": len(sloppy),
        "groups": len({row["group_id"] for row in sloppy if row["group_id"]}),
        "sloppy_in_chains": sum(1 for row in sloppy if row["finding_id"] in in_chain),
        "known_vulns": known,
        "likelihood": likelihood,
        "not_assessed": NOT_ASSESSED,
        "pending_requests": len(project.requests.pending()),
        "blocking_requests": len(project.requests.pending(blocking_only=True)),
    }


# ---------------------------------------------------------------- 단계와 게이트 (DSH-05)


def gates(project: Project) -> list[dict]:
    snapshot = stages.read_snapshot(project.store)
    order = [Stage.S1, Stage.S2, Stage.S3, Stage.S4, Stage.DONE]
    here = order.index(snapshot.stage)
    result = []
    for index, gate in enumerate(stages.all_gates(snapshot)):
        result.append(
            {
                "name": gate.name,
                "from": STAGE_NAMES[order[index]],
                "to": STAGE_NAMES[order[index + 1]],
                # 이미 지나온 게이트는 통과한 것이다.
                "open": gate.open or index < here,
                "current": index == here,
                "reasons": [] if index < here else list(gate.reasons),
            }
        )
    return result


# ---------------------------------------------------------------- 제외 현황 (DSH-06)


def scope_counts(project: Project) -> dict:
    store = project.store
    rows = store.unit_counts()
    by_kind = [dict(row) for row in rows]
    return {
        "exclusions": store.exclusion_counts(),
        "unreviewable": store.scalar(
            "SELECT COUNT(*) FROM units WHERE scope = ?", [Scope.UNREVIEWABLE]
        ),
        "by_kind": by_kind,
        "files": [dict(row) for row in store.file_counts()],
        "unclassified_files": store.count_unclassified_files(),
        "selection": file_selection(project),
    }


SELECTION_LIMIT = 300


def file_selection(project: Project) -> dict:
    """범위 선정의 결과. 펌웨어에서는 범위를 파일 단위로 정한다."""
    store = project.store
    infos = store.file_infos()
    by_label: dict[str, int] = {}
    chosen = []
    apks = 0
    for row in store.list_files():
        reason = row["reason"] or ""
        if row["file_type"] == "apk":
            apks += 1
        if row["scope"] is None:
            label = "미분류"
        elif row["scope"] == Scope.IN_SCOPE:
            label = str(Scope.IN_SCOPE)
        else:
            label = f"{row['scope']}: " + reason.split(":", 1)[0].split(".", 1)[0].split(" (", 1)[0]
        by_label[label] = by_label.get(label, 0) + 1
        triage = (infos.get(row["container_path"]) or {}).get("triage") or {}
        if triage.get("decision") == "검토":
            chosen.append(
                {
                    "path": row["container_path"].split("!/", 1)[-1],
                    "file_type": row["file_type"],
                    "size": row["size"],
                    "state": row["scope"] or "추출 대기",
                    "by": triage.get("by", "-"),
                    "reason": triage.get("reason", "-"),
                }
            )
    chosen.sort(key=lambda item: (-item["size"], item["path"]))
    return {
        "by_label": dict(sorted(by_label.items())),
        "chosen": chosen[:SELECTION_LIMIT],
        "chosen_total": len(chosen),
        "apks": apks,
    }


def excluded_units(project: Project, label: str, page: int) -> dict:
    """제외된 단위의 목록. `label`은 제외 사유이거나 분류 상태이다."""
    store = project.store
    where = "COALESCE(exclusion_reason, scope) = ? AND scope NOT IN (?, ?)"
    params = [label, Scope.IN_SCOPE, Scope.UNREVIEWABLE]
    if label == Scope.UNREVIEWABLE:
        where, params = "scope = ?", [Scope.UNREVIEWABLE]
    total = store.scalar(f"SELECT COUNT(*) FROM units WHERE {where}", params)
    rows = store.query(
        f"SELECT unit_id, code_kind, line_count, json_extract(data, '$.symbol') AS symbol, "
        f"json_extract(data, '$.bundle_path') AS bundle_path, "
        f"json_extract(data, '$.scope_evidence') AS evidence FROM units WHERE {where} "
        f"ORDER BY unit_id LIMIT ? OFFSET ?",
        [*params, PAGE_SIZE, (page - 1) * PAGE_SIZE],
    )
    items = [dict(row) for row in rows]
    return {"label": label, "total": total, "items": items, **_pages(total, page)}


def _pages(total: int, page: int) -> dict:
    last = max((total + PAGE_SIZE - 1) // PAGE_SIZE, 1)
    return {"page": page, "last_page": last, "page_size": PAGE_SIZE}


# ---------------------------------------------------------------- 품질 지표 (DSH-11, DSH-12)


def quality(project: Project) -> dict:
    store = project.store
    recheck = store.get_meta("recheck_result") or {}
    work = []
    rows = store.query(
        "SELECT stage, COUNT(*) AS units, SUM(attempts) AS attempts, "
        "SUM(CASE WHEN state = 'done' THEN 1 ELSE 0 END) AS done, "
        "SUM(CASE WHEN state IN ('failed', 'retired') THEN 1 ELSE 0 END) AS given_up, "
        "SUM(CASE WHEN state IN ('pending', 'running', 'blocked') THEN 1 ELSE 0 END) AS waiting "
        "FROM work_units GROUP BY stage ORDER BY stage"
    )
    for row in rows:
        attempts = row["attempts"] or 0
        failed = max(attempts - row["done"], 0)
        work.append(
            {
                "stage": STAGE_PREFIXES.get(row["stage"], row["stage"]),
                "units": row["units"],
                "done": row["done"],
                "waiting": row["waiting"],
                "given_up": row["given_up"],
                "attempts": attempts,
                "failed_attempts": failed,
                # DSH-12: 시도 가운데 완료로 이어지지 않은 것의 비율.
                "failure_rate": failed / attempts if attempts else None,
            }
        )
    usage = store.get_meta("usage_totals") or {}
    calls = usage.get("calls", 0)
    rejected = store.scalar(
        "SELECT COUNT(*) FROM events WHERE kind IN ('escalate_rejected', 'report_rejected')"
    )
    return {
        "recheck": recheck,
        "work": work,
        "usage": usage,
        # 호출 자체가 실패한 비율. 모델이 작업을 거부한 것도 여기에 든다.
        "call_failure_rate": usage.get("failed_calls", 0) / calls if calls else None,
        "validation_rejections": rejected,
        "token_budget": project.config.limits.token_budget,
    }


# ---------------------------------------------------------------- 발견 (DSH-08, DSH-13)


def finding_filters(project: Project) -> dict:
    rows = project.store.query(
        "SELECT json_extract(data, '$.category') AS category, COUNT(*) AS n FROM findings "
        "GROUP BY 1 ORDER BY n DESC, 1 LIMIT 40"
    )
    return {
        "kinds": [kind.value for kind in FindingKind],
        "statuses": [status.value for status in FindingStatus],
        "categories": [row["category"] for row in rows],
    }


def findings_page(
    project: Project,
    *,
    kind: str = "",
    status: str = "",
    category: str = "",
    text: str = "",
    page: int = 1,
) -> dict:
    store = project.store
    where, params = ["1 = 1"], []
    if kind:
        where.append("kind = ?")
        params.append(kind)
    if status:
        where.append("status = ?")
        params.append(status)
    if category:
        where.append("json_extract(data, '$.category') = ?")
        params.append(category)
    if text:
        where.append("data LIKE ?")
        params.append(f"%{text}%")
    clause = " AND ".join(where)
    total = store.scalar(f"SELECT COUNT(*) FROM findings WHERE {clause}", params)
    rows = store.query(
        f"SELECT data FROM findings WHERE {clause} ORDER BY finding_id LIMIT ? OFFSET ?",
        [*params, PAGE_SIZE, (page - 1) * PAGE_SIZE],
    )
    used = _chain_links(project)
    grades = {
        row["finding_id"]: (row["likelihood"], row["impact"])
        for row in store.query("SELECT finding_id, likelihood, impact FROM assessments")
    }
    items = []
    for row in rows:
        finding = Finding.model_validate_json(row["data"])
        location = finding.location[0] if finding.location else None
        items.append(
            {
                "id": finding.id,
                "kind": finding.kind.value,
                "status": finding.status.value,
                "category": finding.category,
                "where": (
                    f"{location.bundle_path}:{location.line_start}"
                    if location
                    else f"{finding.known_vuln.library} {finding.known_vuln.version}"
                ),
                "symbol": location.symbol if location else finding.known_vuln.vuln_id,
                "precondition": finding.precondition.tag if finding.precondition else "",
                "capability": finding.capability.tag if finding.capability else "",
                "chains": used.get(finding.id, []),
                "grade": grades.get(finding.id),
            }
        )
    return {"total": total, "items": items, **_pages(total, page)}


def source_excerpt(project: Project, bundle_path: str, start: int, end: int) -> list[dict]:
    """발견이 가리키는 줄과 그 앞뒤. 비밀값은 가린다."""
    path = project.directory / EVIDENCE_DIR / bundle_path
    root = (project.directory / EVIDENCE_DIR).resolve()
    if not path.is_file() or root not in path.resolve().parents:
        return []
    lines = path.read_text(encoding="utf-8", errors="replace").split("\n")
    secrets = secret_literals(project)
    first = max(start - CONTEXT_LINES, 1)
    last = min(end + CONTEXT_LINES, len(lines))
    return [
        {
            "number": number,
            "text": mask(lines[number - 1], secrets),
            "marked": start <= number <= end,
        }
        for number in range(first, last + 1)
    ]


def finding_detail(project: Project, finding_id: str) -> dict | None:
    store = project.store
    finding = store.get_finding(finding_id)
    if finding is None:
        return None
    secrets = secret_literals(project)
    location = finding.location[0] if finding.location else None
    assessment = store.scalar("SELECT data FROM assessments WHERE finding_id = ?", [finding_id])
    reviews = []
    if location is not None:
        rows = store.query(
            "SELECT r.data FROM reviews r JOIN units u ON u.unit_id = r.unit_id "
            "WHERE json_extract(u.data, '$.bundle_path') = ? "
            "AND json_extract(u.data, '$.symbol') = ? ORDER BY r.id",
            [location.bundle_path, location.symbol],
        )
        reviews = [json.loads(row["data"]) for row in rows]
    return {
        "finding": finding,
        "location": location,
        "excerpt": (
            source_excerpt(project, location.bundle_path, location.line_start, location.line_end)
            if location
            else []
        ),
        "rationale": mask(finding.rationale, secrets),
        "assessment": json.loads(assessment) if assessment else None,
        "chains": _chain_links(project).get(finding_id, []),
        "reviews": reviews,
        "rejected": finding.status is FindingStatus.USER_REJECTED,
        "can_reject": finding.status is FindingStatus.REGISTERED,
    }


# ---------------------------------------------------------------- 체인 (DSH-08)


def chains_page(project: Project, *, status: str = "") -> dict:
    chains = project.store.list_chains(status or None)
    missing = [
        {"chain_id": chain.id, "link": link} for chain in chains for link in chain.missing_links
    ]
    return {
        "chains": chains,
        "missing": missing,
        "statuses": [s.value for s in ChainStatus],
    }


def chain_detail(project: Project, chain_id: str) -> dict | None:
    store = project.store
    chain = store.get_chain(chain_id)
    if chain is None:
        return None
    secrets = secret_literals(project)
    links = []
    for link in chain.links:
        finding = store.get_finding(link.finding_id)
        location = finding.location[0] if finding and finding.location else None
        links.append(
            {
                "link": link,
                "finding": finding,
                "location": location,
                "excerpt": (
                    source_excerpt(
                        project, location.bundle_path, location.line_start, location.line_end
                    )
                    if location
                    else []
                ),
            }
        )
    return {
        "chain": chain,
        "links": links,
        "repro": mask(chain.repro_draft, secrets) if chain.repro_draft else None,
        "report": _report_for(project, chain_id),
    }


# ---------------------------------------------------------------- 보고서


def _reports_dir(project: Project) -> Path:
    return project.directory / EVIDENCE_DIR / REPORTS_DIR


def report_files(project: Project) -> list[str]:
    folder = _reports_dir(project)
    return sorted(path.name for path in folder.glob("*.md")) if folder.is_dir() else []


def _report_for(project: Project, chain_id: str) -> str | None:
    name = f"vuln-{chain_id}.md"
    return name if name in report_files(project) else None


def report_text(project: Project, name: str) -> str | None:
    """보고서의 본문. 폴더에 실제로 있는 이름만 받는다."""
    if name not in report_files(project):
        return None
    return (_reports_dir(project) / name).read_text(encoding="utf-8")
