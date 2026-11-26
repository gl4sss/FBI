"""알려진 취약점 대조 (SCP-10, SCP-11).

펌웨어 안에 남은 버전 표기로 식별한 공개 구성요소를 공개 취약점 데이터베이스와 대조한다.
검토에서 뺀 구성요소도, 검토하기로 한 구성요소도 대조한다.

- 자바스크립트 라이브러리: OSV. 사용자가 받아 둔 OSV 형식의 로컬 파일이 있으면 그것을 쓴다.
- 네이티브 구성요소: NVD. 구성요소 목록에 CPE의 vendor:product가 적힌 것만 대조한다.

보내는 것은 구성요소의 이름과 버전뿐이다. 상대는 `fbi.extract.net`에 고정되어 있다
(P-8, NFR-07).
"""

from __future__ import annotations

import json
import re
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from fbi.extract.net import NVD_HOST, OSV_HOST, http_json
from fbi.models.records import (
    Finding,
    FindingKind,
    KnownVuln,
    Origin,
    RequestType,
    UserRequest,
)
from fbi.project import Project
from fbi.userreq.requests import OPTION_SKIP, OPTION_SUPPLIED

ECOSYSTEM_NPM = "npm"
CATEGORY = "알려진 취약점"
META_VULN_DATA = "vuln_data"
REQUEST_KEY = "vuln-data"
SOURCE_LOCAL = "로컬 파일"
SOURCE_ONLINE = "OSV·NVD 서버 조회"

OSV_API = f"https://{OSV_HOST}"
NVD_API = f"https://{NVD_HOST}/rest/json/cves/2.0"
OSV_BATCH = 500
NVD_PAGE = 2000
# NVD는 키 없이 30초에 5번까지 받는다.
NVD_INTERVAL_SECONDS = 6.5
_MAX_PAGES = 50

Fetch = Callable[[str, dict | None], dict]

_VERSION = re.compile(r"^\d[\w.\-+]*$")
_CPE_PART = re.compile(r"^[a-z0-9][a-z0-9._\-]*$")


@dataclass(frozen=True)
class Library:
    """버전이 식별된 공개 구성요소 하나."""

    name: str
    version: str
    evidence: str
    ecosystem: str | None = None  # OSV의 생태계 이름
    package: str | None = None  # 그 생태계에서의 이름
    cpe: str | None = None  # NVD에 물을 때의 vendor:product


def identify_libraries(project: Project) -> list[Library]:
    """SCP-13: 파일마다 모아 둔 식별 정보에서 이름과 버전이 모두 있는 것을 고른다."""
    found: dict[tuple[str, str], Library] = {}
    for path, info in sorted(project.store.file_infos().items()):
        component = info.get("component") or {}
        version = component.get("version") or ""
        if not component.get("name") or not _VERSION.match(version):
            continue
        key = (component["name"], version)
        if key in found:
            continue
        cpe = component.get("cpe")
        found[key] = Library(
            name=component["name"],
            version=version,
            evidence=f"`{path}`: {component.get('evidence', '버전 표기')}",
            ecosystem=ECOSYSTEM_NPM if component.get("npm") else None,
            package=component.get("npm"),
            cpe=cpe if cpe and all(_CPE_PART.match(p) for p in cpe.split(":")) else None,
        )
    return [found[key] for key in sorted(found)]


# ---------------------------------------------------------------- 버전 비교 (로컬 OSV 기록)


def version_key(version: str) -> tuple:
    """버전을 비교할 수 있는 꼴로 바꾼다. 숫자는 수로, 한정자는 정식판보다 앞으로 둔다."""
    parts = re.split(r"[.\-+_]", version.strip().lower())
    key = []
    for part in parts:
        for piece in re.findall(r"\d+|[a-z]+", part):
            key.append((1, int(piece), "") if piece.isdigit() else (0, 0, piece))
    # 한정자가 없는 정식판이 `-alpha`, `-rc` 붙은 것보다 뒤에 오게 끝을 표시한다.
    return (*key, (1, -1, ""))


def _in_range(version: str, events: list[dict]) -> bool:
    current = version_key(version)
    affected = False
    for event in events:
        if "introduced" in event:
            start = event["introduced"]
            affected = start == "0" or current >= version_key(start)
        elif "fixed" in event and current >= version_key(event["fixed"]):
            affected = False
        elif "last_affected" in event and current > version_key(event["last_affected"]):
            affected = False
    return affected


def is_affected(library: Library, record: dict) -> bool:
    if library.ecosystem is None:
        return False
    for affected in record.get("affected", []):
        package = affected.get("package", {})
        if package.get("ecosystem") != library.ecosystem or package.get("name") != library.package:
            continue
        if library.version in affected.get("versions", []):
            return True
        for rng in affected.get("ranges", []):
            if rng.get("type") in ("ECOSYSTEM", "SEMVER") and _in_range(
                library.version, rng.get("events", [])
            ):
                return True
    return False


def load_osv(path: Path) -> list[dict]:
    """OSV 기록을 읽는다. 기록 하나짜리 JSON 파일들이 든 폴더이거나 파일 하나이다."""
    path = Path(path)
    files = sorted(path.rglob("*.json")) if path.is_dir() else [path]
    records = []
    for file in files:
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for record in data if isinstance(data, list) else [data]:
            if isinstance(record, dict) and "id" in record and "affected" in record:
                records.append(record)
    return records


# ---------------------------------------------------------------- 서버 조회


def query_osv(
    libraries: list[Library], fetch: Fetch | None = None
) -> tuple[dict[Library, list[str]], dict[str, dict]]:
    """라이브러리마다 영향을 받는 취약점 ID를 묻고, 그 기록을 받아 온다.

    보내는 것은 라이브러리의 이름과 버전뿐이다. 영향 범위의 판정은 OSV 서버가 한다.
    """
    fetch = fetch or http_json
    ids: dict[Library, list[str]] = {library: [] for library in libraries}
    pending: list[tuple[Library, str | None]] = [(library, None) for library in libraries]
    pages = 0
    while pending:
        pages += 1
        if pages > _MAX_PAGES + len(libraries) // OSV_BATCH:
            raise ValueError("OSV 응답의 쪽 넘김이 끝나지 않는다")
        batch, pending = pending[:OSV_BATCH], pending[OSV_BATCH:]
        queries = []
        for library, token in batch:
            query: dict = {
                "package": {"name": library.package, "ecosystem": library.ecosystem},
                "version": library.version,
            }
            if token:
                query["page_token"] = token
            queries.append(query)
        results = fetch(f"{OSV_API}/v1/querybatch", {"queries": queries}).get("results") or []
        if len(results) != len(batch):
            raise ValueError("OSV 응답의 결과 수가 질의 수와 다르다")
        for (library, _), result in zip(batch, results, strict=True):
            ids[library] += [vuln["id"] for vuln in result.get("vulns") or []]
            if result.get("next_page_token"):
                pending.append((library, result["next_page_token"]))
    records = {}
    for vuln_id in sorted({vuln_id for found in ids.values() for vuln_id in found}):
        records[vuln_id] = fetch(f"{OSV_API}/v1/vulns/{urllib.parse.quote(vuln_id, safe='')}", None)
    return ids, records


def query_nvd(
    libraries: list[Library],
    fetch: Fetch | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[dict[Library, list[str]], dict[str, dict]]:
    """구성요소마다 그 버전의 CPE에 걸린 CVE를 NVD에 묻는다. 기록은 OSV와 같은 꼴로 줄인다."""
    fetch = fetch or http_json
    ids: dict[Library, list[str]] = {library: [] for library in libraries}
    records: dict[str, dict] = {}
    first = True
    for library in libraries:
        version = urllib.parse.quote(library.version.lower(), safe="._-")
        cpe = f"cpe:2.3:a:{library.cpe}:{version}:*:*:*:*:*:*:*"
        start = 0
        for _ in range(_MAX_PAGES):
            if not first:
                sleep(NVD_INTERVAL_SECONDS)
            first = False
            query = urllib.parse.urlencode(
                {"cpeName": cpe, "resultsPerPage": NVD_PAGE, "startIndex": start}
            )
            page = fetch(f"{NVD_API}?{query}", None)
            for item in page.get("vulnerabilities") or []:
                cve = item.get("cve") or {}
                if not cve.get("id"):
                    continue
                text = next(
                    (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""
                )
                ids[library].append(cve["id"])
                records[cve["id"]] = {
                    "id": cve["id"],
                    "summary": text[:300],
                    "modified": cve.get("lastModified", ""),
                }
            start += len(page.get("vulnerabilities") or [])
            if start >= int(page.get("totalResults") or 0) or not page.get("vulnerabilities"):
                break
    return ids, records


# ---------------------------------------------------------------- 실행


@dataclass
class VulnSummary:
    libraries: int = 0
    unchecked: int = 0
    records: int = 0
    registered: int = 0
    request: UserRequest | None = None
    data_modified: str | None = None
    source: str | None = None
    error: str | None = None
    withdrawn: str | None = None


def _request_data(project: Project, libraries: int, error: str | None) -> UserRequest | None:
    """대조할 데이터를 얻지 못했을 때의 자료 공급 요청. 이미 응답했으면 다시 묻지 않는다."""
    answered = project.store.scalar(
        "SELECT COUNT(*) FROM requests WHERE dedupe_key = ? AND state = 'responded'",
        [REQUEST_KEY],
    )
    if answered:
        return None
    if error:
        why = f"취약점 데이터베이스 조회에 실패했다 ({error})."
        retry = "네트워크를 확인하고 추출을 다시 실행하면 다시 조회한다. 또는 "
    else:
        why = "설정이 로컬 파일만 쓰도록 되어 있는데 (tools.vuln_lookup) 데이터가 없다."
        retry = ""
    return project.requests.create(
        type=RequestType.MATERIAL,
        reason=(
            f"버전이 식별된 공개 구성요소가 {libraries}개 있다. 알려진 취약점과 "
            f"대조하려면 취약점 데이터가 필요하다. {why}"
        ),
        todo=(
            f"{retry}OSV 형식의 취약점 데이터를 받아 풀어 둔 폴더의 경로를 프로젝트 설정의 "
            f"tools.vuln_data에 적은 뒤 `{OPTION_SUPPLIED}`을 고르고 추출을 다시 실행한다. "
            "로컬 파일로는 자바스크립트 라이브러리만 대조한다. "
            f"대조하지 않으려면 `{OPTION_SKIP}`을 고른다."
        ),
        options=[OPTION_SUPPLIED, OPTION_SKIP],
        error_text=error,
        dedupe_key=REQUEST_KEY,
    )


def _register(project: Project, library: Library, record: dict, basis: str) -> None:
    store = project.store
    text = record.get("summary") or record.get("details", "")[:200] or record["id"]
    store.add_finding(
        Finding(
            id=store.next_id("F"),
            kind=FindingKind.KNOWN_VULN,
            category=CATEGORY,
            rationale=f"{library.name} {library.version}: {text}",
            known_vuln=KnownVuln(
                library=library.name,
                version=library.version,
                vuln_id=record["id"],
                version_evidence=library.evidence,
            ),
            verified=[basis],
            unverified=[
                "버전 표기만으로 대조했다. 벤더가 따로 고쳐 넣었는지, 취약한 기능이 켜져 있고 "
                "도달할 수 있는지는 확인하지 않았다"
            ],
            origin=Origin(stage="S1", run_id="extract"),
        )
    )


def match_known_vulnerabilities(
    project: Project,
    fetch: Fetch | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> VulnSummary:
    """SCP-10: 로컬 파일이 있으면 그것과, 없으면 서버에 물어 대조한다."""
    store = project.store
    libraries = identify_libraries(project)
    summary = VulnSummary(libraries=len(libraries))
    tools = project.config.tools
    if not libraries:
        return summary
    by_osv = [lib for lib in libraries if lib.ecosystem]
    by_nvd = [lib for lib in libraries if lib.cpe and not lib.ecosystem]
    summary.unchecked = len(libraries) - len(by_osv) - len(by_nvd)

    # (구성요소, 기록)의 쌍과, 대조의 근거로 적을 말.
    matches: list[tuple[Library, dict]] = []
    if tools.vuln_data and Path(tools.vuln_data).exists():
        summary.source = SOURCE_LOCAL
        summary.unchecked += len(by_nvd)
        records = load_osv(Path(tools.vuln_data))
        matches = [(lib, rec) for lib in by_osv for rec in records if is_affected(lib, rec)]
        basis = "펌웨어 안의 버전 표기와 취약점 데이터의 영향 범위가 일치한다"
    elif tools.vuln_lookup == "online":
        summary.source = SOURCE_ONLINE
        try:
            ids, by_id = query_osv(by_osv, fetch) if by_osv else ({}, {})
            nvd_ids, nvd_by_id = query_nvd(by_nvd, fetch, sleep) if by_nvd else ({}, {})
        except (OSError, ValueError, KeyError, TypeError) as exc:
            summary.error = f"{type(exc).__name__}: {exc}"
            summary.request = _request_data(project, len(libraries), summary.error)
            return summary
        ids = {**ids, **nvd_ids}
        by_id = {**by_id, **nvd_by_id}
        records = list(by_id.values())
        matches = [(lib, by_id[vuln_id]) for lib in libraries for vuln_id in ids.get(lib, [])]
        basis = "펌웨어 안의 버전 표기로 취약점 데이터베이스에 물은 결과 이 버전이 영향 범위에 든다"
    else:
        summary.request = _request_data(project, len(libraries), None)
        return summary

    summary.records = len(records)
    newest = max((r.get("modified", "") for r in records), default="")
    summary.data_modified = newest or None
    known = {
        (f.known_vuln.library, f.known_vuln.version, f.known_vuln.vuln_id)
        for f in store.list_findings(FindingKind.KNOWN_VULN)
    }
    with store.transaction():
        store.set_meta(
            META_VULN_DATA,
            {
                "source": summary.source,
                "records": len(records),
                "newest_modified": newest,
                "checked_at": store.now(),
                "libraries": len(libraries),
                "unchecked": summary.unchecked,
            },
        )
        for library, record in matches:
            key = (library.name, library.version, record["id"])
            if key in known:
                continue
            known.add(key)
            _register(project, library, record, basis)
            summary.registered += 1
    # 데이터를 얻었으므로, 데이터가 없어 만들었던 요청은 사정이 없어졌다.
    stale = project.requests.pending_keys().get(REQUEST_KEY)
    if stale:
        project.requests.withdraw(stale)
        summary.withdrawn = stale
    return summary
