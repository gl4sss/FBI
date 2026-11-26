"""검토 단위의 분류 (요구 명세서 5.2절).

펌웨어에서는 범위를 파일 단위로 정한다. 참조 해시 대조, 범위 선정, 사용자의 재정의가
파일의 분류를 정하고, 여기서는 그 결과를 그 파일에서 나온 검토 단위에 옮긴다.
분류는 검토 범위를 정하는 데만 쓴다 (SCP-09).
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass, field

from fbi.extract.base import EXTRACTED_DIR, write_artifact
from fbi.extract.hashref import REASON_PREFIX, STATUS_MATCH
from fbi.extract.triage import REASON_DUPLICATE, REASON_THIRD_PARTY
from fbi.models.records import ExclusionReason, Scope
from fbi.project import EVIDENCE_DIR, Project

THIRD_PARTY_JSON = f"{EXTRACTED_DIR}/third-party.json"

# 분류가 다시 손대지 않는 제외 사유. 사용자 판단이나 검토 단계의 사정으로 정해진 것이다.
_FIXED_REASONS = (ExclusionReason.EXEMPTED, ExclusionReason.UNOBTAINED)


def reason_of(file_reason: str | None) -> ExclusionReason:
    """파일의 제외 사유 문구에서 단위의 제외 범주를 정한다."""
    text = file_reason or ""
    if text.startswith(REASON_THIRD_PARTY):
        return ExclusionReason.THIRD_PARTY
    if text.startswith(REASON_DUPLICATE):
        return ExclusionReason.DUPLICATE
    if text.startswith(ExclusionReason.EXEMPTED):
        return ExclusionReason.EXEMPTED
    return ExclusionReason.NOT_SELECTED


@dataclass
class ClassificationSummary:
    units: int = 0
    in_scope: int = 0
    third_party: int = 0
    not_selected: int = 0
    changed: int = 0
    labels: Counter = field(default_factory=Counter)


def classify_units(project: Project) -> ClassificationSummary:
    """파일의 분류를 검토 단위에 옮긴다. 선정을 고치면 다시 실행해 반영한다 (SCP-08)."""
    store = project.store
    summary = ClassificationSummary()
    files = {row["container_path"]: row for row in store.list_files()}
    updates = []
    rows = store.query(
        "SELECT unit_id, scope, exclusion_reason, "
        "json_extract(data, '$.container_path') AS container_path, "
        "json_extract(data, '$.scope_evidence') AS evidence FROM units ORDER BY unit_id"
    )
    for row in rows:
        summary.units += 1
        if row["exclusion_reason"] in _FIXED_REASONS or row["scope"] == Scope.UNREVIEWABLE:
            continue
        file = files.get(row["container_path"])
        excluded = file is not None and file["scope"] == Scope.EXCLUDED
        if excluded:
            reason = reason_of(file["reason"])
            wanted = (Scope.EXCLUDED, reason, file["reason"])
            if reason is ExclusionReason.THIRD_PARTY:
                summary.third_party += 1
            else:
                summary.not_selected += 1
        else:
            wanted = (Scope.IN_SCOPE, None, None)
            summary.in_scope += 1
        if (row["scope"], row["exclusion_reason"], row["evidence"]) != wanted:
            updates.append((wanted[0], wanted[1], wanted[0], wanted[1], wanted[2], row["unit_id"]))

    with store.transaction():
        store.conn.executemany(
            "UPDATE units SET scope = ?, exclusion_reason = ?, data = json_set(data, "
            "'$.scope', ?, '$.exclusion_reason', ?, '$.scope_evidence', ?) WHERE unit_id = ?",
            updates,
        )
        store.log_event(
            "units_classified",
            {
                "units": summary.units,
                "third_party": summary.third_party,
                "not_selected": summary.not_selected,
                "changed": len(updates),
            },
        )
    summary.changed = len(updates)
    _write_third_party_list(project, summary)
    return summary


def third_party_listing(project: Project) -> list[dict]:
    """SCP-03: 제외한 공개 구성요소의 이름, 식별된 버전, 판별 근거."""
    store = project.store
    infos = store.file_infos()
    listing = []
    for row in store.list_files():
        reason = row["reason"] or ""
        if row["scope"] != Scope.EXCLUDED or not reason.startswith(REASON_THIRD_PARTY):
            continue
        info = infos.get(row["container_path"], {})
        component = info.get("component") or {}
        package = info.get("package") or {}
        listing.append(
            {
                "path": row["container_path"],
                "name": component.get("name") or package.get("name") or "(이름을 식별하지 못함)",
                "version": component.get("version") or package.get("version"),
                "hash_match": (info.get("hash") or {}).get("status") == STATUS_MATCH,
                "evidence": reason,
                "version_evidence": component.get("evidence"),
            }
        )
    return listing


def _write_third_party_list(project: Project, summary: ClassificationSummary) -> None:
    listing = third_party_listing(project)
    for item in listing:
        summary.labels[item["name"]] += 1
    data = json.dumps(listing, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    path = project.directory / EVIDENCE_DIR / THIRD_PARTY_JSON
    write_artifact(path, data.encode())
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    project.store.record_artifact(THIRD_PARTY_JSON, digest, "fbi", "file-classifier")


__all__ = ["REASON_PREFIX", "THIRD_PARTY_JSON", "classify_units", "third_party_listing"]
