"""3단계 취약점 키우기 (T3-01 ~ T3-06)."""

from __future__ import annotations

import json
import re
import threading

import pytest
from typer.testing import CliRunner

from fbi.cli import app
from fbi.config import CONFIG_FILENAME
from fbi.escalate.bundles import (
    CONFIG_KEY,
    CROSS_COMPONENT_TAGS,
    UNASSIGNED,
    build_bundles,
    load_input,
)
from fbi.escalate.candidates import BASIS_CALL, TRANSFER_TAGS, link_candidates
from fbi.escalate.prompt import (
    ACCESS,
    CRITERIA,
    INSTRUCTIONS,
    KIND_BUNDLE,
    KIND_ESCALATE,
    KIND_MISSING,
    KIND_REEVAL,
    PURPOSE,
    WEB_SEARCH_RULE,
    build_escalate_prompt,
)
from fbi.escalate.run import (
    FAILED_KEY,
    REASON_NOTHING_LEFT,
    REASON_NOTHING_NEW,
    REASON_ROUND_LIMIT,
    EscalateError,
    load_state,
    plan_base,
    reject_finding,
    run_escalate,
)
from fbi.escalate.validate import validate_escalation
from fbi.models.records import (
    ChainStatus,
    Finding,
    FindingKind,
    FindingStatus,
    KnownVuln,
    Origin,
    PrimitiveSide,
)
from fbi.orchestrator import stages
from fbi.project import create_project, open_project
from fbi.review.chunker import SourceCache
from fbi.review.prompt import guideline
from fbi.userreq.requests import OPTION_EXEMPT
from fbi.worker.codex import Usage, WorkerResult
from helpers import make_location, make_unit

PARAM = "요청의 매개변수 값을 통제한다"
SHELL = "셸 명령의 일부를 통제한다"
CROSS_TAG = "설정 저장소의 값을 통제한다"
OTHER = "기타"
HTTPD = "fw.bin!/usr/sbin/httpd"
SYNCD = "fw.bin!/usr/sbin/syncd"
LIBSHELL = "fw.bin!/usr/lib/libshell.so"
LIBUTIL = "fw.bin!/usr/lib/libutil.so"
LIBORPHAN = "fw.bin!/usr/lib/liborphan.so"
ROOT = "extracted/native/fw.bin"
# 이름 → (바이너리, 의사코드 파일, 내용)
SOURCES = {
    "request": (
        HTTPD,
        "usr/sbin/httpd/part-0001.c",
        "// httpd: 요청 처리\n\nvoid handle_request(char *url) {\n        do_fetch(url);\n}\n",
    ),
    "diag": (
        HTTPD,
        "usr/sbin/httpd/part-0002.c",
        "// httpd: 진단\n\nvoid diag_init(void) { }\nvoid do_fetch(char *url) {\n"
        '        if (strncmp(url, "https://a.example", 17) == 0) '
        'snprintf(cmd, 256, "wget %s", join(url));\n'
        "        run_cmd(cmd);\n}\n",
    ),
    "shell": (
        LIBSHELL,
        "usr/lib/libshell.so/part-0001.c",
        "// libshell.so\n\nvoid shell_init(void) { }\nint run_cmd(char *cmd) {\n"
        "        return system(cmd);\n}\n",
    ),
    "util": (
        LIBUTIL,
        "usr/lib/libutil.so/part-0001.c",
        "// libutil.so\n\nchar *join(char *s) { return s; }\n",
    ),
    "syncd": (
        SYNCD,
        "usr/sbin/syncd/part-0001.c",
        "// syncd\n\nvoid sync_run(char *s) {\n        join(s);\n}\n",
    ),
    "orphan": (
        LIBORPHAN,
        "usr/lib/liborphan.so/part-0001.c",
        "// liborphan.so\n\nvoid unused(char *s) { }\n",
    ),
}
FILES = {name: text for name, (_, _, text) in SOURCES.items()}
# 단위 번호 → (파일, 시작 줄, 끝 줄, 식별자)
UNITS = {
    1: ("request", 3, 5, "handle_request@0x1000"),
    2: ("diag", 3, 3, "diag_init@0x1100"),
    3: ("diag", 4, 7, "do_fetch@0x1140"),
    4: ("shell", 3, 3, "shell_init@0x2000"),
    5: ("shell", 4, 6, "run_cmd@0x2040"),
    6: ("util", 3, 3, "join@0x3000"),
    7: ("syncd", 3, 5, "sync_run@0x4000"),
    8: ("orphan", 3, 3, "unused@0x5000"),
}
EDGES = [(1, 2), (1, 3), (3, 6), (3, 5), (7, 6)]
HTTPD_KEY = "file:usr/sbin/httpd"
SYNCD_KEY = "file:usr/sbin/syncd"


def path_of(name: str) -> str:
    return f"{ROOT}/{SOURCES[name][1]}"


def add_finding(
    project,
    unit: int,
    line: int,
    *,
    kind=FindingKind.SLOPPY,
    pre: str | None = OTHER,
    cap: str | None = OTHER,
    stage: str = "S2",
) -> str:
    name, _, _, symbol = UNITS[unit]
    text = FILES[name].split("\n")[line - 1]
    store = project.store
    finding = Finding(
        id=store.next_id("F"),
        kind=kind,
        category="입력 검증",
        location=[
            make_location(
                text,
                bundle_path=path_of(name),
                line_start=line,
                line_end=line,
                symbol=symbol,
                container_path=SOURCES[name][0],
            )
        ],
        rationale="외부에서 온 값을 그대로 쓴다.",
        precondition=PrimitiveSide(tag=pre, text="전제의 설명") if pre else None,
        capability=PrimitiveSide(tag=cap, text="능력의 설명") if cap else None,
        verified=["원문에서 확인함"],
        unverified=[],
        origin=Origin(stage=stage, run_id="run-1"),
    )
    store.add_finding(finding)
    return finding.id


def setup_project(project, *, spec_example: bool = True) -> dict[str, str]:
    """가상의 펌웨어 하나. 요청의 주소 → 명령 문자열 → 셸 실행의 세 항목을 담는다.

    httpd와 syncd는 실행 파일이고 나머지는 공유 라이브러리이다. 묶음은 실행 파일을 기준으로
    만들어지고, 공유 라이브러리의 발견은 그것을 부르는 실행 파일의 묶음에 든다.
    """
    evidence = project.directory / "evidence"
    for name, text in FILES.items():
        path = evidence / path_of(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    for container in sorted({c for c, _, _ in SOURCES.values()}):
        inner = container.split("!/", 1)[1]
        project.store.record_file(container, "0" * 64, "elf", f"raw/fw.bin/{inner}", 4096)
        kind = "shared" if ".so" in inner else "executable"
        project.store.set_file_info(
            container,
            {"elf": {"arch": "mips-be-32", "type": kind, "needed": [], "notable_imports": []}},
        )
    project.store.add_units(
        [
            make_unit(
                n,
                bundle_path=path_of(name),
                line_start=start,
                line_end=end,
                line_count=end - start + 1,
                symbol=symbol,
                container_path=SOURCES[name][0],
            )
            for n, (name, start, end, symbol) in UNITS.items()
        ]
    )
    with project.store.transaction():
        for caller, callee in EDGES:
            project.store.execute(
                "INSERT INTO call_edges VALUES (?, ?)", [f"U-{caller:06d}", f"U-{callee:06d}"]
            )
    project.store.set_meta(stages.META_STAGE, "S3")
    ids = {}
    if spec_example:
        ids["link"] = add_finding(project, 1, 4, cap=PARAM)
        ids["host"] = add_finding(project, 3, 5, pre=PARAM, cap=SHELL)
        ids["bridge"] = add_finding(project, 5, 5, pre=SHELL)
        ids["shared"] = add_finding(project, 6, 3)
        ids["orphan"] = add_finding(project, 8, 3)
    return ids


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        p.ids = setup_project(p)
        yield p


def grade(likelihood: str = "가능", impact: str = "낮음") -> dict:
    return {
        "likelihood": {"grade": likelihood, "rationale": "근거"},
        "impact": {"grade": impact, "rationale": "근거"},
    }


def chain_draft(links: list[str], *, likelihood="유력", impact="높음", verified=True, **extra):
    fields = dict(
        replaces=None,
        hypothesis="진단 요청 하나로 기기에서 임의의 명령을 실행한다.",
        attacker_model=["인증된 사용자"],
        links=[
            {
                "finding_id": fid,
                "satisfies": "앞 고리의 능력",
                "gains": "다음 능력",
                "verified": verified,
                "evidence": None,
            }
            for fid in links
        ],
        escalation_attempts=[],
        dynamic_checks=[],
        assumptions=[],
        repro_draft=None,
        **grade(likelihood, impact),
    )
    fields.update(extra)
    return fields


def read_prompt(prompt: str) -> dict:
    """가짜 워커가 프롬프트에서 할 일을 읽는다."""
    target = None
    if "## 대상 체인" in prompt:
        target = re.search(r"### (C-\d{6}) \|", prompt.split("## 대상 체인", 1)[1]).group(1)
    if "## 찾을 고리" in prompt:
        kind = KIND_MISSING
    elif "이 체인의 영향을 키울 수 있는지" in prompt:
        kind = KIND_ESCALATE
    elif target:
        kind = KIND_REEVAL
    else:
        kind = KIND_BUNDLE
    return {
        "kind": kind,
        "chain_id": target,
        "assess": re.findall(r"^### (F-\d{6}) \|.*\| 단독 평가 대상$", prompt, flags=re.M),
        "findings": re.findall(r"^### (F-\d{6}) \|", prompt, flags=re.M),
        "candidates": re.findall(r"^- (F-\d{6}) → (F-\d{6}) \| 태그", prompt, flags=re.M),
        "prompt": prompt,
    }


def default_output(info: dict) -> dict:
    return {
        "chains": [],
        "solo_assessments": [{"finding_id": fid, **grade()} for fid in info["assess"]],
        "candidate_verdicts": [
            {"from_id": a, "to_id": b, "hypothesis": "가설", "holds": False, "reason": "확인"}
            for a, b in info["candidates"]
        ],
        "missing_links": [],
        "new_findings": [],
        "opened": [],
    }


class FakeWorker:
    """프롬프트를 읽어 형식에 맞는 응답을 내는 가짜 워커."""

    def __init__(self, respond=None) -> None:
        self.respond = respond
        self.calls: list[dict] = []
        self._lock = threading.Lock()

    def call(self, prompt: str, schema: dict, *, web_search="disabled", cwd=None):
        usage = Usage(input_tokens=1000, output_tokens=100)
        if "점검용 호출" in prompt:
            return WorkerResult(ok=True, output={"ok": True}, usage=usage, seconds=1.0)
        info = read_prompt(prompt) | {"web_search": web_search, "cwd": cwd}
        with self._lock:
            self.calls.append(info)
            number = len(self.calls)
        default = default_output(info)
        output = self.respond(info, default) if self.respond else default
        if isinstance(output, WorkerResult):
            return output
        return WorkerResult(
            ok=True,
            output=output,
            session_id=f"session-{number}",
            usage=usage,
            seconds=2.0,
            tool_calls=3,
        )

    def kinds(self) -> list[str]:
        return [call["kind"] for call in self.calls]


def spec_chain(project, **extra):
    """부록 B.5의 체인을 묶음 작업에서 내놓는 응답 함수."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [chain_draft([ids["link"], ids["host"], ids["bridge"]], **extra)]
        if info["kind"] == KIND_ESCALATE:
            default["chains"] = [
                chain_draft(
                    [ids["link"], ids["host"], ids["bridge"]],
                    replaces=info["chain_id"],
                    escalation_attempts=[
                        {
                            "direction": "인증 없이",
                            "result": "실패",
                            "failure_reason": "로그인한 세션이 있어야 한다",
                        }
                    ],
                    **extra,
                )
            ]
        return default

    return respond


def work_units_for_test(project) -> list[str]:
    """막아 볼 대기 중인 작업 단위 하나를 만든다. 다른 시험 파일이 쓴다."""
    from fbi.orchestrator.queue import WorkUnit

    unit = WorkUnit(id="S2-900001", stage="S2", kind="review", payload={"units": []})
    project.queue.plan([unit])
    return [unit.id]


# ---------------------------------------------------------------- 묶음 (T3-01)


def bundle_map(project) -> dict[str, tuple[str, ...]]:
    return {b.key: b.finding_ids for b in build_bundles(project)}


def test_bundles_follow_files_shared_code_and_leftovers(project):
    """ESC-14, ESC-18: 실행 파일에서 도달하는 발견을 묶고, 공용 코드는 모든 묶음에 넣는다."""
    ids = project.ids
    bundles = bundle_map(project)
    assert set(bundles) == {HTTPD_KEY, SYNCD_KEY, UNASSIGNED}
    # 공유 라이브러리는 기준이 되지 않는다. 그 발견은 그것을 부르는 실행 파일의 묶음에 든다.
    assert set(bundles[HTTPD_KEY]) == {
        ids["link"],
        ids["host"],
        ids["bridge"],
        ids["shared"],
    }
    assert bundles[SYNCD_KEY] == (ids["shared"],)
    assert bundles[UNASSIGNED] == (ids["orphan"],)
    assert {fid for members in bundles.values() for fid in members} == set(ids.values())  # ESC-01
    assert bundle_map(project) == bundles  # 같은 입력에서 같은 묶음


def test_bundle_carries_the_file_it_is_built_around(project):
    bundles = {b.key: b for b in build_bundles(project)}
    component = bundles[HTTPD_KEY].component
    assert component["type"] == "실행 파일" and component["name"] == "usr/sbin/httpd"
    assert component["arch"] == "mips-be-32"
    assert bundles[UNASSIGNED].component is None


def test_bundle_over_the_limit_is_split(tmp_path):
    """ESC-18: 상한을 넘는 묶음은 나눈다. 빠지는 발견은 없다."""
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        (p.directory / CONFIG_FILENAME).write_text(
            "[escalate]\nbundle_max_findings = 2\n", encoding="utf-8"
        )
    with open_project(root, "demo") as p:
        ids = setup_project(p)
        bundles = build_bundles(p)
        assert all(len(b.finding_ids) <= 2 for b in bundles)
        main = [b for b in bundles if b.key.startswith(f"{HTTPD_KEY}#")]
        assert len(main) == 2
        assert {fid for b in bundles for fid in b.finding_ids} == set(ids.values())


def test_bundle_over_the_limit_is_split_by_entry_point(tmp_path):
    """ESC-18: 진입점이 있으면 진입점에서 도달하는 것끼리 나눈다."""
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        (p.directory / CONFIG_FILENAME).write_text(
            "[escalate]\nbundle_max_findings = 4\n", encoding="utf-8"
        )
    with open_project(root, "demo") as p:
        ids = setup_project(p)
        entry = add_finding(p, 3, 4, kind=FindingKind.ENTRY, pre=None)  # do_fetch의 첫 줄
        bundles = {b.key: b for b in build_bundles(p)}
        by_entry = bundles[f"{HTTPD_KEY}#{entry}"]
        # do_fetch에서 도달하는 것: 자신, run_cmd, join. handle_request는 도달하지 못한다.
        assert set(by_entry.finding_ids) == {entry, ids["host"], ids["bridge"], ids["shared"]}
        rest = bundles[f"{HTTPD_KEY}#rest"]
        assert rest.finding_ids == (ids["link"],)
        everything = {fid for b in bundles.values() for fid in b.finding_ids}
        assert everything == set(ids.values()) | {entry}


def test_primitive_that_crosses_processes_joins_the_other_bundles(project):
    """ESC-15."""
    assert CROSS_TAG in CROSS_COMPONENT_TAGS
    crossing = add_finding(project, 7, 4, cap=CROSS_TAG)
    bundles = {b.key: b for b in build_bundles(project)}
    assert crossing in bundles[SYNCD_KEY].finding_ids
    assert bundles[HTTPD_KEY].bridge_ids == (crossing,)
    assert bundles[SYNCD_KEY].bridge_ids == ()
    assert bundles[UNASSIGNED].bridge_ids == ()


def test_code_no_file_reaches_is_bundled_by_entry_point(project):
    """ESC-14: 어느 기준 파일에서도 도달하지 못한 코드는 진입점을 기준으로 묶는다."""
    entry = add_finding(project, 8, 3, kind=FindingKind.ENTRY, pre=None)
    bundles = bundle_map(project)
    assert set(bundles[f"entry:{entry}"]) == {entry, project.ids["orphan"]}
    assert UNASSIGNED not in bundles


def test_findings_in_configuration_files_get_their_own_bundle(project):
    """설정 파일에는 호출 관계가 없다. 한데 묶어 넘어오는 프리미티브와 엮어 본다."""
    evidence = project.directory / "evidence"
    path = "raw/fw.bin/etc/passwd"
    (evidence / path).parent.mkdir(parents=True, exist_ok=True)
    (evidence / path).write_text("root::0:0:root:/root:/bin/sh\n", encoding="utf-8")
    project.store.add_units(
        [
            make_unit(
                20,
                kind="설정 파일",
                code_kind="설정 파일",
                bundle_path=path,
                line_start=1,
                line_end=1,
                line_count=1,
                symbol="etc/passwd",
                container_path="fw.bin!/etc/passwd",
            )
        ]
    )
    finding = Finding(
        id=project.store.next_id("F"),
        kind=FindingKind.SLOPPY,
        category="하드코딩 비밀값",
        location=[
            make_location(
                "root::0:0:root:/root:/bin/sh",
                bundle_path=path,
                line_start=1,
                line_end=1,
                symbol="etc/passwd",
                container_path="fw.bin!/etc/passwd",
            )
        ],
        rationale="root 계정에 비밀번호가 없다.",
        precondition=PrimitiveSide(tag=OTHER, text="로그인 창에 도달한다"),
        capability=PrimitiveSide(tag="루트 권한으로 동작한다", text="root로 로그인한다"),
        verified=["비밀번호 칸이 비어 있다"],
        unverified=[],
        origin=Origin(stage="S2", run_id="run-1"),
    )
    project.store.add_finding(finding)
    crossing = add_finding(project, 7, 4, cap=CROSS_TAG)
    bundles = {b.key: b for b in build_bundles(project)}
    assert bundles[CONFIG_KEY].finding_ids == (finding.id,)
    assert bundles[CONFIG_KEY].component["type"] == "설정 파일"
    assert bundles[CONFIG_KEY].bridge_ids == (crossing,)  # ESC-15
    assert "file:etc/passwd" not in bundles  # 설정 파일 하나하나는 기준이 되지 않는다


# ---------------------------------------------------------------- 연결 후보 (T3-02)


def test_spec_example_gives_two_candidates(project):
    """ESC-03, ORC-04: 부록 B.5의 세 항목에서 연결 후보 둘이 나온다."""
    ids = project.ids
    data = load_input(project)
    candidates = link_candidates(data, [ids["link"], ids["host"], ids["bridge"]], 10)
    assert [(c["from"], c["to"], c["tag"]) for c in candidates] == [
        (ids["link"], ids["host"], PARAM),
        (ids["host"], ids["bridge"], SHELL),
    ]
    assert candidates[0]["basis"] == BASIS_CALL


def test_candidates_need_a_structural_link_and_a_standard_tag(project):
    path = "경로의 일부를 통제한다"
    a = add_finding(project, 7, 4, cap=path)
    b = add_finding(project, 8, 3, pre=path)  # 호출 관계가 없는 곳
    c = add_finding(project, 6, 3, pre=path)  # sync_run이 호출하는 곳
    d = add_finding(project, 8, 3, pre=SHELL)
    e = add_finding(project, 7, 4, cap=SHELL)
    data = load_input(project)
    found = {(x["from"], x["to"]): x["basis"] for x in link_candidates(data, [a, b, c, d, e], 10)}
    assert (a, c) in found and (a, b) not in found
    # 호출 그래프 밖에서 전달되는 능력은 호출 관계가 없어도 잇는다.
    assert found[(e, d)] == TRANSFER_TAGS[SHELL]
    # `기타`끼리는 워커가 판단한다.
    assert all(data.findings[x].capability.tag != OTHER for x, _ in found)


def test_transfer_tags_are_standard_tags():
    text = guideline()
    assert all(f"- {tag}" in text for tag in TRANSFER_TAGS)


# ---------------------------------------------------------------- 프롬프트 (T3-03)


def bundle_payload(project) -> dict:
    plan_base(project)
    (wu,) = [w for w in project.queue.list("S3") if w.payload["bundle"] == HTTPD_KEY]
    return wu.payload


def test_prompt_follows_the_order_of_the_spec(project):
    """부록 C.3."""
    ids = project.ids
    payload = bundle_payload(project)
    prompt = build_escalate_prompt(project, payload, web_search="cached")
    order = [
        PURPOSE[:20],
        CRITERIA[:10],
        "## 참고 자료",
        "## 할당된 발견",
        "## 연결 후보",
        ACCESS[:10],
        "## 할 일",
        INSTRUCTIONS[:10],
    ]
    positions = [prompt.index(part) for part in order]
    assert positions == sorted(positions)
    assert f"### {ids['link']} | 부실 코드 | 입력 검증 | 단독 평가 대상" in prompt
    assert f"- {ids['link']} → {ids['host']} | 태그: {PARAM}" in prompt
    assert "4:         do_fetch(url);" in prompt  # 줄 번호를 붙인 코드
    assert "호출 대상: diag_init@0x1100" in prompt  # 호출 그래프에서 이 묶음에 해당하는 부분
    assert WEB_SEARCH_RULE in prompt  # WRK-06: 펌웨어에서 나온 주소를 검색어로 쓰지 않는다
    assert WEB_SEARCH_RULE not in build_escalate_prompt(project, payload)


def test_known_vulnerabilities_are_offered_as_links(project):
    """ESC-16."""
    project.store.add_finding(
        Finding(
            id=project.store.next_id("F"),
            kind=FindingKind.KNOWN_VULN,
            category="알려진 취약점",
            rationale="BusyBox 1.30.1: 경로 검증 누락",
            known_vuln=KnownVuln(
                library="BusyBox",
                version="1.30.1",
                vuln_id="CVE-2099-0001",
                version_evidence="버전 표기",
            ),
            verified=["버전이 영향 범위에 든다"],
            unverified=["도달 여부"],
            origin=Origin(stage="S1", run_id="extract"),
        )
    )
    prompt = build_escalate_prompt(project, bundle_payload(project))
    assert "BusyBox 1.30.1 | CVE-2099-0001" in prompt


# ---------------------------------------------------------------- 출력 검증 (T3-04)


def check(project, payload, output):
    source = SourceCache(project.directory / "evidence")
    return validate_escalation(project, payload, output, source)


def valid_output(project, payload) -> dict:
    info = {
        "assess": payload["assess_ids"],
        "candidates": [(c["from"], c["to"]) for c in payload["candidates"]],
    }
    return default_output(info)


def test_every_assigned_finding_needs_a_solo_assessment(project):
    """ESC-02, C.4."""
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    assert check(project, payload, output).ok
    output["solo_assessments"].pop()
    result = check(project, payload, output)
    assert not result.ok and "단독 평가가 빠진" in result.error


def test_every_candidate_needs_a_verdict(project):
    """ESC-03."""
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    output["candidate_verdicts"].pop()
    result = check(project, payload, output)
    assert not result.ok and "판정하지 않은 연결 후보" in result.error


def test_chain_links_must_point_at_registered_findings(project):
    ids = project.ids
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    output["chains"] = [chain_draft([ids["link"], "F-000999"])]
    assert "없는 발견" in check(project, payload, output).error
    reject_finding(project, ids["host"], "방어 코드가 있다")
    output["chains"] = [chain_draft([ids["link"], ids["host"]])]
    assert "조합에서 빠진 발견" in check(project, payload, output).error
    output["chains"] = [chain_draft([ids["link"], "N1"])]
    assert "`new_findings`에 없는 표지" in check(project, payload, output).error


def test_confirmed_grade_needs_every_link_verified_and_a_repro_draft(project):
    """ESC-13, T3-04의 완료 기준."""
    ids = project.ids
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    links = [ids["link"], ids["host"]]
    output["chains"] = [
        chain_draft(
            links, likelihood="확정(정적)", verified=False, repro_draft="실행하지 않은 초안"
        )
    ]
    assert "모든 고리가 원문으로 확인" in check(project, payload, output).error
    output["chains"] = [chain_draft(links, likelihood="확정(정적)")]
    assert "재현 절차 초안" in check(project, payload, output).error
    output["chains"] = [
        chain_draft(links, likelihood="확정(정적)", repro_draft="실행하지 않은 초안")
    ]
    assert check(project, payload, output).ok
    output["missing_links"] = [
        {
            "chain_index": 0,
            "precondition": "p",
            "capability": "c",
            "searched": "s",
            "next_locations": [],
        }
    ]
    assert "빠진 고리가 있다" in check(project, payload, output).error
    output["chains"] = [chain_draft(links, attacker_model=[])]
    assert "형식에 맞지 않는다" in check(project, payload, output).error  # ESC-06
    output["chains"] = [chain_draft(links, likelihood="90%")]
    assert "형식에 맞지 않는다" in check(project, payload, output).error  # ESC-10


def test_known_vulnerability_counts_as_verified_only_with_evidence(project):
    """ESC-16."""
    store = project.store
    vuln = store.next_id("F")
    store.add_finding(
        Finding(
            id=vuln,
            kind=FindingKind.KNOWN_VULN,
            category="알려진 취약점",
            rationale="x",
            known_vuln=KnownVuln(
                library="g:a", version="1", vuln_id="CVE-1", version_evidence="버전 표기"
            ),
            verified=[],
            unverified=[],
            origin=Origin(stage="S1", run_id="extract"),
        )
    )
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    output["chains"] = [chain_draft([project.ids["link"], vuln])]
    assert "도달을 확인한 위치" in check(project, payload, output).error
    output["chains"][0]["links"][1]["evidence"] = {
        "bundle_path": path_of("request"),
        "line_start": 4,
        "line_end": 4,
    }
    assert check(project, payload, output).ok
    output["chains"][0]["links"][1]["evidence"]["bundle_path"] = (
        f"{ROOT}/usr/sbin/httpd/part-0099.c"
    )
    assert "증적 묶음에 없다" in check(project, payload, output).error


def new_finding(ref: str, name: str, line: int, **extra) -> dict:
    fields = dict(
        ref=ref,
        kind="부실 코드",
        category="입력 검증",
        bundle_path=path_of(name),
        line_start=line,
        line_end=line,
        snippet=FILES[name].split("\n")[line - 1],
        rationale="검증 없이 넘긴다.",
        precondition={"tag": OTHER, "text": "값을 통제한다"},
        capability={"tag": OTHER, "text": "다음 호출에 넘긴다"},
        constraints=None,
        trust_assumption=None,
        verified=["원문에서 확인함"],
        unverified=[],
    )
    fields.update(extra)
    return fields


def test_new_findings_pass_the_same_citation_check_as_the_review(project):
    """ESC-07, REV-10."""
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    output["new_findings"] = [new_finding("N1", "syncd", 4)]
    assert "단독 평가가 빠진" in check(project, payload, output).error  # 새 부실 코드도 평가한다
    output["solo_assessments"].append({"finding_id": "N1", **grade()})
    result = check(project, payload, output)
    assert result.ok and result.drafts["N1"].unit_id == "U-000007"
    output["new_findings"] = [new_finding("N1", "syncd", 4, snippet="join(other);")]
    assert "원문" in check(project, payload, output).error
    assert f"- {SHELL}" in build_escalate_prompt(project, payload)
    output["new_findings"] = [new_finding("N1", "syncd", 1)]  # 검토 단위 밖의 줄
    assert "검토 단위 하나의 안쪽이 아니다" in check(project, payload, output).error


def test_opened_locations_must_exist(project):
    """ESC-19."""
    payload = bundle_payload(project)
    output = valid_output(project, payload)
    output["opened"] = [{"bundle_path": path_of("request"), "line_start": 1, "line_end": 6}]
    assert check(project, payload, output).ok
    output["opened"] = [
        {"bundle_path": f"{ROOT}/usr/sbin/httpd/part-0098.c", "line_start": 1, "line_end": 2}
    ]
    assert "열람한 위치" in check(project, payload, output).error


# ---------------------------------------------------------------- 실행과 라운드 (T3-05)


def test_chain_is_registered_and_the_gate_opens(project):
    """3단계 종료 조건: 체인이 등록되고 G3이 열린다."""
    ids = project.ids
    worker = FakeWorker(spec_chain(project))
    summary = run_escalate(project, worker)

    assert summary.status == "완료" and summary.stage == "S4"
    assert worker.kinds() == [KIND_BUNDLE] * 3 + [KIND_ESCALATE]
    (chain,) = project.store.list_chains()
    assert chain.id == "C-000001" and chain.status is ChainStatus.ESTABLISHED
    assert [link.finding_id for link in chain.links] == [ids["link"], ids["host"], ids["bridge"]]
    assert chain.escalation_attempts[0].failure_reason  # ESC-08: 시도와 실패 사유를 남긴다
    assert chain.origin.work_unit_id == "S3-000001"
    # ESC-02: 모든 부실 코드에 단독 평가가 하나씩 있다.
    assert {a.finding_id for a in project.store.list_assessments()} == set(ids.values())
    snapshot = stages.read_snapshot(project.store)
    assert snapshot.exploration_finished and stages.gate_g3(snapshot).open
    # ESC-09: 확대해도 달라진 것이 없어 끝났고, 사유가 남는다.
    state = load_state(project)
    assert state["reason"] == summary.finish_reason == REASON_NOTHING_NEW
    assert [h["new_chains"] for h in state["history"]] == [1, 0]
    # WRK-06, ESC-19: 증적 묶음의 루트에서 실행하고, 이 단계만 색인 웹 검색을 켠다.
    assert {str(call["cwd"]) for call in worker.calls} == {str(project.directory / "evidence")}
    assert {call["web_search"] for call in worker.calls} == {"cached"}
    record = json.loads(
        project.store.scalar("SELECT data FROM escalations WHERE work_unit_id = 'S3-000001'")
    )
    assert record["chain_ids"] == ["C-000001"] and len(record["candidate_verdicts"]) == 2


def test_shared_finding_is_assessed_once_and_same_chain_is_not_duplicated(project):
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["shared"] in info["findings"]:
            default["chains"] = [chain_draft([ids["shared"]], likelihood="가능")]
        return default

    worker = FakeWorker(respond)
    run_escalate(project, worker)
    owners = [call for call in worker.calls if ids["shared"] in call["assess"]]
    assert len(owners) == 1  # 공용 코드는 두 묶음에 들지만 단독 평가는 한 번이다
    assert len(project.store.list_chains()) == 1  # 두 묶음이 같은 체인을 내도 하나만 둔다


def test_missing_link_becomes_the_next_rounds_work(project):
    """ESC-07, ORC-03: 빠진 고리에 적힌 곳이 다음 라운드의 작업 단위가 된다."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [chain_draft([ids["link"], ids["host"]], likelihood="가능")]
            default["missing_links"] = [
                {
                    "chain_index": 0,
                    "precondition": "명령 문자열을 통제한다",
                    "capability": "임의의 명령을 실행한다",
                    "searched": "do_fetch",
                    "next_locations": [
                        {"bundle_path": path_of("syncd"), "line_start": 3, "line_end": 5}
                    ],
                }
            ]
        if info["kind"] == KIND_MISSING:
            assert "- U-000007: sync_run" in info["prompt"]
            assert "필요한 능력: 임의의 명령을 실행한다" in info["prompt"]
            default["new_findings"] = [new_finding("N1", "syncd", 4)]
            default["solo_assessments"] = [{"finding_id": "N1", **grade()}]
            default["chains"] = [
                chain_draft([ids["link"], ids["host"], "N1"], replaces=info["chain_id"])
            ]
        return default

    worker = FakeWorker(respond)
    summary = run_escalate(project, worker)
    assert worker.kinds() == [KIND_BUNDLE] * 3 + [KIND_MISSING, KIND_ESCALATE]
    (chain,) = project.store.list_chains()
    found = chain.links[2].finding_id
    assert chain.status is ChainStatus.ESTABLISHED and found not in ids.values()
    finding = project.store.get_finding(found)
    assert finding.origin.stage == "S3" and finding.location[0].symbol == UNITS[7][3]
    assert found in {a.finding_id for a in project.store.list_assessments()}
    assert summary.stage == "S4" and stages.gate_g3(stages.read_snapshot(project.store)).open
    rounds = [h["round"] for h in load_state(project)["history"]]
    assert rounds == [1, 2, 3]


def test_new_finding_on_recorded_lines_joins_the_existing_one(project):
    """EVD-08: 여러 묶음의 워커가 같은 곳을 적어 내도 발견은 하나만 둔다."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE:
            # 묶음마다 이미 기록된 줄(do_fetch 5행)을 다른 분류로 다시 적어 낸다.
            default["new_findings"] = [new_finding("N1", "diag", 5, category="명령 인젝션")]
            default["solo_assessments"].append({"finding_id": "N1", **grade()})
            default["chains"] = [chain_draft([ids["link"], "N1"], likelihood="가능")]
        return default

    run_escalate(project, FakeWorker(respond))
    assert len(project.store.list_findings()) == len(ids)
    (chain,) = project.store.list_chains()
    assert [link.finding_id for link in chain.links] == [ids["link"], ids["host"]]


def test_unestablished_chain_keeps_its_missing_link(project):
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [chain_draft([ids["link"]], likelihood="가능")]
            default["missing_links"] = [
                {
                    "chain_index": 0,
                    "precondition": "p",
                    "capability": "c",
                    "searched": "s",
                    "next_locations": [],
                }
            ]
        return default

    summary = run_escalate(project, FakeWorker(respond))
    (chain,) = project.store.list_chains()
    assert chain.status is ChainStatus.NOT_ESTABLISHED and chain.missing_links[0].capability == "c"
    # 찾아볼 곳도, 확대할 성립한 체인도 없으므로 1라운드에서 끝난다.
    assert summary.finish_reason == REASON_NOTHING_LEFT and summary.stage == "S4"


def test_rounds_stop_at_the_configured_number(tmp_path):
    """ESC-09."""
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        (p.directory / CONFIG_FILENAME).write_text("[escalate]\nmax_rounds = 1\n", encoding="utf-8")
    with open_project(root, "demo") as p:
        p.ids = setup_project(p)
        grades = iter(["중간", "높음", "치명"])

        def respond(info, default):
            default = spec_chain(p)(info, default)
            if info["kind"] == KIND_ESCALATE:
                default["chains"][0]["impact"]["grade"] = next(grades)  # 매번 더 커진다
            return default

        worker = FakeWorker(respond)
        summary = run_escalate(p, worker)
        assert summary.finish_reason == REASON_ROUND_LIMIT
        assert worker.kinds().count(KIND_ESCALATE) == 1
        assert p.store.list_chains()[0].impact.grade == "중간"


def test_interrupted_run_resumes_without_repeating_work(project):
    """OPS-01, AC-08."""
    worker = FakeWorker(spec_chain(project))
    first = run_escalate(project, worker, should_stop=lambda: len(worker.calls) >= 1)
    assert first.status == "일시 정지" and first.stage == "S3"
    assert not stages.gate_g3(stages.read_snapshot(project.store)).open
    done = len(worker.calls)
    second = run_escalate(project, worker)
    assert second.stage == "S4"
    assert len(worker.calls) == 4  # 묶음 셋과 확대 하나. 끝난 작업은 다시 하지 않는다
    assert done < 4 and len(project.store.list_chains()) == 1
    third = run_escalate(project, worker)
    assert third.status == "해당 없음" and len(worker.calls) == 4


def test_stage_must_be_reached_first(project):
    """AC-01."""
    project.store.set_meta(stages.META_STAGE, "S2")
    worker = FakeWorker()
    summary = run_escalate(project, worker)
    assert summary.status == "시작할 수 없음" and worker.calls == []


def test_work_that_keeps_failing_is_split_then_asked_about(project):
    ids = project.ids

    def respond(info, default):
        if ids["link"] in info["findings"] and info["assess"]:
            return WorkerResult(ok=False, error="응답이 잘렸다")
        return default

    worker = FakeWorker(respond)
    summary = run_escalate(project, worker)
    assert summary.status == "사용자 확인 대기" and summary.split >= 1 and summary.stage == "S3"
    requests = [r for r in project.requests.pending() if "취약점 키우기 작업" in r.reason]
    assert requests and all(r.blocking for r in requests)
    gate = stages.gate_g3(stages.read_snapshot(project.store))
    assert not gate.open and any("단독 평가" in reason for reason in gate.reasons)
    # 면제는 사용자의 응답으로만 일어난다.
    for request in requests:
        project.requests.respond(request.id, OPTION_EXEMPT)
    final = run_escalate(project, FakeWorker())
    assert final.stage == "S4"
    keys = project.store.query("SELECT dedupe_key FROM requests")
    assert all(row["dedupe_key"].startswith(FAILED_KEY) for row in keys)


# ---------------------------------------------------------------- 사용자 판정 (T3-06)


def test_rejected_finding_leaves_and_only_its_chains_are_reevaluated(project):
    """ESC-17, AC-19."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [
                chain_draft([ids["link"], ids["host"], ids["bridge"]]),
                chain_draft([ids["shared"]]),
            ]
        return default

    run_escalate(project, FakeWorker(respond))
    spec, other = project.store.list_chains()
    assert stages.read_snapshot(project.store).stage == "S4"

    affected = reject_finding(project, ids["host"], "호스트 검사가 충분하다")
    assert affected == [spec.id]
    finding = project.store.get_finding(ids["host"])
    assert finding.status is FindingStatus.USER_REJECTED and finding.status_at
    assert project.store.get_chain(spec.id).status is ChainStatus.NEEDS_REEVALUATION
    assert project.store.get_chain(other.id).status is ChainStatus.ESTABLISHED
    snapshot = stages.read_snapshot(project.store)
    assert snapshot.stage == "S3" and not stages.gate_g3(snapshot).open

    worker = FakeWorker()
    summary = run_escalate(project, worker)
    assert worker.kinds() == [KIND_REEVAL]  # 그 체인만 다시 평가한다
    call = worker.calls[0]
    assert call["chain_id"] == spec.id and ids["host"] not in call["findings"]
    assert f"조합에서 빠진 발견: {ids['host']}" in call["prompt"]
    assert project.store.get_chain(spec.id).status is ChainStatus.NOT_ESTABLISHED
    assert project.store.get_chain(other.id).status is ChainStatus.ESTABLISHED
    assert summary.stage == "S4"
    with pytest.raises(EscalateError):
        reject_finding(project, ids["host"], "다시")
    with pytest.raises(EscalateError):
        reject_finding(project, ids["link"], " ")


def test_reevaluated_chain_keeps_its_id_when_it_still_holds(project):
    """EVD-08."""
    ids = project.ids
    run_escalate(project, FakeWorker(spec_chain(project)))
    (chain,) = project.store.list_chains()
    reject_finding(project, ids["host"], "오탐")

    def respond(info, default):
        default["chains"] = [chain_draft([ids["link"], ids["bridge"]], replaces=info["chain_id"])]
        return default

    run_escalate(project, FakeWorker(respond))
    (after,) = project.store.list_chains()
    assert after.id == chain.id and after.status is ChainStatus.ESTABLISHED
    assert [link.finding_id for link in after.links] == [ids["link"], ids["bridge"]]


def test_new_code_brings_the_stage_back_and_new_findings_are_bundled(project):
    """OPS-03, AC-06."""
    ids = project.ids
    run_escalate(project, FakeWorker(spec_chain(project)))
    stages.on_denominator_grew(project.store, 1)
    project.store.set_meta(stages.META_STAGE, "S3")  # 추가된 코드의 검토가 끝났다고 본다
    added = add_finding(project, 7, 4)
    (chain,) = project.store.list_chains()
    assert chain.status is ChainStatus.NEEDS_REEVALUATION

    def respond(info, default):
        if info["kind"] == KIND_REEVAL:
            default["chains"] = [
                chain_draft([ids["link"], ids["host"], ids["bridge"]], replaces=info["chain_id"])
            ]
        return default

    worker = FakeWorker(respond)
    summary = run_escalate(project, worker)
    assert worker.kinds().count(KIND_REEVAL) == 1
    bundles = [call for call in worker.calls if call["kind"] == KIND_BUNDLE]
    assert [call["assess"] for call in bundles] == [[added]]  # 새 발견이 든 묶음만 다시 한다
    assert project.store.list_chains()[0].status is ChainStatus.ESTABLISHED
    assert summary.stage == "S4"


# ---------------------------------------------------------------- 명령줄


def test_commands_show_chains_and_take_a_rejection(tmp_path):
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        p.ids = setup_project(p)
        run_escalate(p, FakeWorker(spec_chain(p)))
        host = p.ids["host"]
    runner = CliRunner()
    shown = runner.invoke(app, ["chains", "demo", "--root", str(root)])
    assert "[C-000001] 성립" in shown.output and "고리 3:" in shown.output
    status = runner.invoke(app, ["status", "demo", "--root", str(root)])
    assert "취약점 키우기 탐색: 종료" in status.output and "체인: 1건" in status.output
    result = runner.invoke(
        app, ["reject", "demo", host, "--reason", "방어 코드가 있다", "--root", str(root)]
    )
    assert result.exit_code == 0 and "다시 평가할 체인: C-000001" in result.output
    assert "S3 취약점 키우기" in result.output
    missing = runner.invoke(
        app, ["reject", "demo", "F-000999", "--reason", "x", "--root", str(root)]
    )
    assert missing.exit_code != 0


def test_bundles_wholly_inside_another_are_not_repeated(project):
    """구성원이 같은 진입점 묶음은 하나만 두고, 다른 묶음에 통째로 든 묶음은 뺀다."""
    # 같은 함수(unused)에 진입점 발견이 셋 있으면 세 묶음의 구성원이 똑같다.
    entries = [add_finding(project, 8, 3, kind=FindingKind.ENTRY, pre=None) for _ in range(3)]
    bundles = bundle_map(project)
    kept = [key for key in bundles if key.startswith("entry:")]
    assert kept == [f"entry:{entries[0]}"]
    assert set(bundles[kept[0]]) == {*entries, project.ids["orphan"]}
    # 빠진 발견은 없다 (ESC-01).
    everything = {f.id for f in project.store.list_findings()}
    assert {fid for members in bundles.values() for fid in members} == everything
