"""S1 전체 흐름: 풀기 → 식별과 해시 대조 → 범위 선정 → 사용자 확인 → 단위 만들기 → 분석.

선정은 가짜 워커가, 디컴파일은 가짜 도구가 한다. 네트워크는 쓰지 않는다.
"""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

import test_extract_units as units
from fbi.cli import app
from fbi.config import CONFIG_FILENAME
from fbi.extract import triage
from fbi.extract.detect import OPTION_EXCLUDE_DATA
from fbi.extract.fwmap import FIRMWARE_MAP_JSON
from fbi.extract.inventory import APK_INDEX, APKS_DIR, add_target
from fbi.extract.native import BACKEND_IDA
from fbi.extract.pipeline import run_extraction
from fbi.models.records import ExclusionReason, RequestType, ReviewState, Scope
from fbi.ops.driver import resume
from fbi.ops.keepawake import keep_awake
from fbi.ops.netmon import ConnectionMonitor
from fbi.orchestrator import stages
from fbi.orchestrator.stages import Stage
from fbi.project import create_project, open_project
from fbi.report.facts import scope_markdown, summary_facts, third_party_markdown
from fbi.resume import resume_summary
from fbi.review.run import META_USAGE
from fbi.userreq.requests import OPTION_PROCEED
from helpers import TriageWorker, inner, make_firmware

JQUERY = "/*! jQuery v3.6.0 | (c) OpenJS Foundation */\n!function(e,t){}();\n"
FILES = dict(units.FILES) | {
    "rootfs/usr/sbin/httpd.old": units.HTTPD,  # 내용이 같은 파일
    "rootfs/www/js/jquery.min.js": JQUERY,
}
# 기본 가짜 워커는 공개 구성요소로 식별된 것(busybox, jquery)만 뺀다.
SELECTED = [
    "etc/empty.conf",  # 고르기는 하지만 내용이 없어 단위가 되지 못한다
    "etc/init.d/rcS",
    "etc/passwd",
    "etc/shadow",
    "usr/lib/libshell.so",
    "usr/sbin/httpd",
    "usr/sbin/syncd",
    "www/app.js",
    "www/index.html",
]


def make_project(tmp_path, config: str = "", files=FILES):
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        if config:
            (p.directory / CONFIG_FILENAME).write_text(config, encoding="utf-8")
    project = open_project(root, "demo")
    add_target(project, make_firmware(tmp_path / "fw.zip", files))
    return project


@pytest.fixture
def project(tmp_path):
    with make_project(tmp_path) as p:
        yield p


@pytest.fixture
def tools(monkeypatch):
    return units.FakeTools(monkeypatch)


def confirm_selection(project) -> None:
    (request,) = [r for r in project.requests.pending() if "검토할 파일로" in r.reason]
    project.requests.respond(request.id, OPTION_PROCEED)


def to_the_end_of_s1(project, worker=None):
    """선정, 확인, 추출, 남은 파일의 판단까지 마친다."""
    worker = worker or TriageWorker()
    run_extraction(project, worker=worker)
    confirm_selection(project)
    run_extraction(project, worker=worker)
    for request in project.requests.pending():
        if OPTION_EXCLUDE_DATA in request.options:
            project.requests.respond(request.id, OPTION_EXCLUDE_DATA)
        elif "DEX" in request.reason:
            project.requests.respond(request.id, "해당 항목 면제")
    return run_extraction(project, worker=worker)


def chosen(project) -> list[str]:
    return sorted(
        e.inner_path.split("rootfs/", 1)[1]
        for e, t in triage.selection(project)
        if t["decision"] == "검토"
    )


def unit_count(project) -> int:
    return project.store.scalar("SELECT COUNT(*) FROM units")


# ---------------------------------------------------------------- 단계별 멈춤


def test_without_a_worker_extraction_stops_before_the_selection(project, tools):
    summary = run_extraction(project)
    assert summary.stage == "S1" and "범위 선정 작업 1건이 남았다" in summary.waiting
    assert summary.units_added == {} and tools.calls == [] and unit_count(project) == 0
    assert summary.requests_created == []
    # 워커 없이 할 수 있는 일은 끝나 있다: 인벤토리, APK 분리, 식별, 해시 대조, 중복 제외.
    assert summary.inventory.apks == 1 and (project.directory / APKS_DIR / APK_INDEX).is_file()
    notes = "\n".join(summary.notes)
    assert "[식별] 이름으로 알아본 공개 구성요소 파일 2개" in notes
    assert "[해시 대조]" in notes and "0개가 공개 배포판과 일치해" in notes
    assert "참조를 얻지 못함: cdnjs의 jquery 3.6.0" in notes  # 시험에서는 조회가 막혀 있다
    assert "중복으로 제외한 파일 1개" in notes
    assert project.store.get_meta(META_USAGE) is None  # LLM을 부르지 않았다


def test_selection_waits_for_the_user_and_nothing_is_decompiled_meanwhile(project, tools):
    worker = TriageWorker()
    summary = run_extraction(project, worker=worker)
    assert "선정 결과의 확인을 기다린다" in summary.waiting
    assert "검토할 파일 9개를 골랐다 (제외 3개)" in summary.waiting
    assert chosen(project) == SELECTED
    (request,) = project.requests.pending()
    assert request.type is RequestType.DECISION and request.blocking
    assert summary.requests_created == [request.id]
    assert tools.calls == [] and unit_count(project) == 0  # 확인 전에는 디컴파일하지 않는다
    gate = stages.gate_g1(stages.read_snapshot(project.store))
    assert not gate.open and any("차단 요청" in reason for reason in gate.reasons)

    again = run_extraction(project, worker=worker)
    assert len(worker.prompts) == 1 and len(project.requests.pending()) == 1  # 다시 묻지 않는다
    assert again.requests_created == [] and tools.calls == []


def test_confirmed_selection_is_turned_into_review_units(project, tools):
    worker = TriageWorker()
    run_extraction(project, worker=worker)
    confirm_selection(project)
    summary = run_extraction(project, worker=worker)
    assert summary.waiting is None
    assert summary.units_added == {"script": 5, "config": 2, "native": 6, "leftover": 0}
    assert sorted(name for _, name in tools.calls) == ["httpd", "libshell.so", "syncd"]
    assert {backend for backend, _ in tools.calls} == {BACKEND_IDA}
    for name in SELECTED:
        row = units.file_row(project, name)
        expected = Scope.EXCLUDED if name == "etc/empty.conf" else Scope.IN_SCOPE
        assert row["scope"] == expected, name
    notes = "\n".join(summary.notes)
    assert "[호출 그래프]" in notes and "[분류] 검토 대상 단위 13개" in notes
    assert "[알려진 취약점] 버전이 식별된 구성요소 2개. 조회에 실패함" in notes
    assert (project.directory / "evidence" / FIRMWARE_MAP_JSON).is_file()
    # 고르지 않은 파일의 단위는 없다. 읽지 않는 것은 디컴파일하지도 않는다.
    assert units.units_of(project, "bin/busybox") == []
    assert units.file_row(project, "bin/busybox")["reason"].startswith("선정 제외: ")
    # 남은 파일의 판단과 취약점 데이터의 요청이 새로 생긴다. 선정 확인 요청은 남아 있지 않다.
    reasons = [r.reason for r in project.requests.pending()]
    assert len(reasons) == 3 and not any("검토할 파일로" in r for r in reasons)
    assert summary.unclassified_files == 2  # DEX와 무엇인지 모르는 자료
    assert summary.stage == "S1"


def test_first_gate_opens_only_when_every_file_is_classified_and_the_user_confirms(project, tools):
    """G1, EXT-03, EXT-13."""
    summary = to_the_end_of_s1(project)
    assert summary.unclassified_files == 0 and summary.units_added["native"] == 0
    snapshot = stages.read_snapshot(project.store)
    assert snapshot.total_units == 13 and snapshot.blocking_requests == 0
    gate = stages.gate_g1(snapshot)
    assert not gate.open and gate.reasons == ("사용자가 검토 시작을 확인하지 않았다",)
    assert stages.try_advance(project.store) is Stage.S1
    project.store.set_meta(stages.META_REVIEW_CONFIRMED, True)
    assert stages.try_advance(project.store) is Stage.S2
    # 모든 파일이 정확히 하나의 상태를 가진다.
    assert all(row["scope"] is not None for row in project.store.list_files())
    # 호출 그래프의 층이 매겨져 있어 아래쪽부터 검토할 수 있다 (REV-23).
    layers = {project.store.get_unit(u).layer for u in project.store.list_unit_ids()}
    assert layers == {0, 1, 2}


def test_whole_stage_can_be_repeated_without_changing_anything(project, tools):
    """NFR-01, OPS-02."""
    worker = TriageWorker()
    to_the_end_of_s1(project, worker)
    before_units = [project.store.get_unit(u) for u in project.store.list_unit_ids()]
    before_files = [dict(r) for r in project.store.list_files()]
    calls, prompts = len(tools.calls), len(worker.prompts)
    summary = run_extraction(project, worker=worker)
    assert sum(summary.units_added.values()) == 0 and summary.requests_created == []
    assert (len(tools.calls), len(worker.prompts)) == (calls, prompts)
    assert [project.store.get_unit(u) for u in project.store.list_unit_ids()] == before_units
    assert [dict(r) for r in project.store.list_files()] == before_files


# ---------------------------------------------------------------- 선정을 고칠 때


def test_changing_the_selection_asks_for_confirmation_again(project, tools):
    worker = TriageWorker()
    run_extraction(project, worker=worker)
    (first,) = project.requests.pending()
    triage.override(project, "busybox", "검토", "벤더가 고쳤다")
    summary = run_extraction(project, worker=worker)
    (second,) = project.requests.pending()
    # 달라진 선정에는 앞의 확인 요청이 맞지 않는다. 거두고 새로 묻는다.
    assert second.id != first.id and "검토할 파일로 10개" in second.reason
    assert project.requests.get(first.id).response != OPTION_PROCEED  # 승인으로 치지 않는다
    assert [r.id for r in project.requests.pending()] == [second.id]
    assert "선정 결과의 확인을 기다린다" in summary.waiting and tools.calls == []


def test_file_taken_out_after_extraction_leaves_the_denominator(project, tools):
    """SCP-08, COV-06, COV-08."""
    worker = TriageWorker()
    to_the_end_of_s1(project, worker)
    triage.override(project, "syncd", "제외", "시험용 도구이다")
    summary = run_extraction(project, worker=worker)
    assert "선정 결과의 확인을 기다린다" in summary.waiting
    confirm_selection(project)
    run_extraction(project, worker=worker)
    (unit,) = units.units_of(project, "usr/sbin/syncd")
    assert (unit.scope, unit.exclusion_reason) == (Scope.EXCLUDED, ExclusionReason.NOT_SELECTED)
    assert unit.scope_evidence == "선정 제외: 시험용 도구이다"
    assert stages.read_snapshot(project.store).total_units == 12
    assert project.store.exclusion_counts() == {"선정 제외": 1}


def test_file_added_after_the_review_started_brings_the_stage_back(project, tools, monkeypatch):
    """OPS-03, AC-06: 분모가 늘면 코드 검토로 되돌아가 늘어난 단위만 검토한다."""
    monkeypatch.setitem(
        units.PSEUDOCODE, "busybox", [("main", 0x400100, "int main(void)\n{\n  return 0;\n}")]
    )
    worker = TriageWorker()
    to_the_end_of_s1(project, worker)
    for unit_id in project.store.list_unit_ids():
        project.store.mark_unit_reviewed(unit_id)
    project.store.set_meta(stages.META_REVIEW_CONFIRMED, True)
    project.store.set_meta(stages.META_RECHECK_DONE, True)
    project.store.set_meta(stages.META_STAGE, Stage.S3)

    triage.override(project, "busybox", "검토", "벤더가 고쳤다")
    run_extraction(project, worker=worker)
    confirm_selection(project)
    summary = run_extraction(project, worker=worker)
    # mips-le-32는 처음 보는 아키텍처가 아니라 같은 도구로 처리된다.
    assert summary.units_added["native"] == 1 and summary.stage == "S2"
    (unit,) = units.units_of(project, "bin/busybox")
    assert unit.scope is Scope.IN_SCOPE and unit.review_state is ReviewState.NOT_REVIEWED
    snapshot = stages.read_snapshot(project.store)
    assert (snapshot.total_units, snapshot.done_units) == (14, 13)


def test_patterns_from_the_settings_are_applied_in_the_pipeline(tmp_path, tools):
    config = '[scope]\nown_files = ["busybox"]\nexclude_files = ["*/www/*"]\n'
    with make_project(tmp_path, config) as p:
        worker = TriageWorker()
        summary = run_extraction(p, worker=worker)
        assert "사용자 설정으로 정한 파일 4개" in "\n".join(summary.notes)
        picked = chosen(p)
        assert "bin/busybox" in picked and not any(name.startswith("www/") for name in picked)
        asked = [row["path"] for row in worker.batches[0]]
        assert not any("busybox" in path or "/www/" in path for path in asked)


def test_apks_stay_out_of_everything_after_the_inventory(project, tools):
    """APK는 꺼내 두기만 한다. 해시 대조, 선정, 추출기, 남은 파일의 판단 어디에도 넣지 않는다."""
    worker = TriageWorker()
    to_the_end_of_s1(project, worker)
    apk = inner(project, "Vendor.apk")
    assert not any("Vendor.apk" in row["path"] for batch in worker.batches for row in batch)
    assert apk not in project.store.file_infos()  # 식별 정보도 모으지 않는다
    assert units.file_row(project, "Vendor.apk")["reason"].startswith("APK.")
    history = " ".join(r.reason for r in project.requests.history())
    assert "Vendor.apk" not in history
    assert not any(
        "Vendor.apk" in u.symbol for u in map(project.store.get_unit, project.store.list_unit_ids())
    )
    index = json.loads((project.directory / APKS_DIR / APK_INDEX).read_text(encoding="utf-8"))
    assert [item["container_path"] for item in index] == [apk]


# ---------------------------------------------------------------- 보고서의 자료와 화면


def test_report_material_states_what_was_and_was_not_read(project, tools):
    """RPT-01, RPT-05: 파일 단위로 고른 범위를 수치와 목록으로 남긴다."""
    to_the_end_of_s1(project)
    facts = summary_facts(project, "2026-11-26")
    total = len(project.store.list_files())
    assert facts.numbers["펌웨어를 풀어 얻은 파일 수"] == total
    assert facts.numbers["파일 수: 검토 대상"] == 8
    assert facts.numbers["범위 선정에서 `검토`로 정한 파일 수 (정한 주체: 워커)"] == 9
    assert facts.numbers["범위 선정에서 `제외`로 정한 파일 수 (정한 주체: 워커)"] == 2
    by_rule = [
        v
        for k, v in facts.numbers.items()
        if k.startswith("범위 선정에서") and k.endswith("(정한 주체: 규칙)")
    ]
    assert by_rule == [1]  # 내용이 같아 뺀 파일
    assert facts.numbers["공개 배포판과 해시가 일치해 제외한 파일 수"] == 0
    assert facts.numbers["따로 꺼내 둔 APK 수 (검토하지 않음)"] == 1
    assert facts.numbers["실행 파일 수: 아키텍처 mips-be-32"] == 4
    text = facts.text()
    assert "커버리지는 선정된 파일에서 나온 검토 단위에 대한 값이다" in text and "scope.md" in text

    listing = scope_markdown(project)
    assert listing.count("\n| `fw.zip!/") == total  # 모든 파일이 한 줄씩
    assert "| `fw.zip!/fw.zip.d/rootfs/bin/busybox` | elf | 제외 | 선정 제외: " in listing
    assert "| 워커 |" in listing and "| 규칙 |" in listing
    assert "APK. 풀지 않고 apks/ 폴더에 꺼내 두었다" in listing
    assert "| 파일 | 이름 | 버전 | 판별 근거 |" in third_party_markdown(project)


def test_resume_summary_points_at_the_next_step_of_the_first_stage(project, tools):
    """OPS-10."""
    assert resume_summary(project).next_steps == [
        "펌웨어 추출을 이어서 실행한다: `fbi extract demo`"
    ]
    run_extraction(project, worker=TriageWorker())
    steps = resume_summary(project).next_steps
    assert len(steps) == 1 and "차단 요청 1건에 응답한다" in steps[0]
    to_the_end_of_s1(project)
    assert resume_summary(project).next_steps == [
        "추출 결과를 확인하고 검토 시작을 승인한다: `fbi confirm demo`"
    ]


def test_resume_runs_the_first_stage_with_the_worker_and_waits_for_the_user(project, tools):
    """OPS-07: `fbi resume`은 S1의 선정도 주입받은 워커로 한다."""
    worker = TriageWorker()
    outcome = resume(project, worker)
    assert outcome.stage == Stage.S1 and len(worker.prompts) == 1
    assert outcome.steps[0][:2] == ("S1", "추출함")
    assert "선정 결과의 확인을 기다린다" in outcome.steps[0][2]
    assert outcome.steps[-1][1] == "대기" and "차단 요청" in outcome.steps[-1][2]


# ---------------------------------------------------------------- 명령줄


@pytest.fixture
def cli(tmp_path, monkeypatch, tools):
    """프로젝트를 만들고 명령을 돌리는 함수를 준다. 워커는 가짜로 바꾼다."""
    root = tmp_path / "projects"
    make_project(tmp_path).close()
    worker = TriageWorker()
    monkeypatch.setattr("fbi.worker.codex.CodexRunner", lambda config: worker)
    monkeypatch.setattr("fbi.ops.guard.keep_awake", lambda enabled=True: keep_awake(False))
    monkeypatch.setattr(
        "fbi.ops.guard.ConnectionMonitor",
        lambda: ConnectionMonitor(lister=lambda group: "", interval=60),
    )
    runner = CliRunner()

    def run(*args: str):
        result = runner.invoke(app, [*args, "--root", str(root)])
        assert result.exit_code == 0, result.output
        return result.output

    run.worker = worker
    run.root = root
    return run


def test_extract_command_walks_through_selection_and_confirmation(cli):
    output = cli("extract", "demo", "--no-worker")
    assert "APK 1개를 프로젝트의 `apks/` 폴더에 꺼내 두었다" in output
    assert "FBI는 APK를 풀거나 검토하지 않는다" in output
    assert "멈춤: 범위 선정 작업 1건이 남았다" in output and cli.worker.prompts == []
    assert "현재 단계: S1 펌웨어 추출" in output

    output = cli("extract", "demo")
    assert "멈춤: 검토할 파일 9개를 골랐다 (제외 3개)" in output
    assert "새 사용자 요청: R-000001" in output and len(cli.worker.prompts) == 1
    assert "호출 1회" in output or "입력" in output  # 선정에 든 사용량을 보여 준다

    listed = cli("scope", "demo")
    assert "검토 대상 9개, 제외 3개, 아직 정해지지 않은 것 0개" in listed
    assert "fw.zip.d/rootfs/usr/sbin/httpd\t[워커]" in listed
    assert "busybox" not in listed and "제외한 파일까지 보려면 `--all`" in listed
    assert "fw.zip.d/rootfs/bin/busybox\t[워커]" in cli("scope", "demo", "--all")

    changed = cli("scope", "demo", "--exclude", "*/www/*", "--note", "웹 자원은 따로 본다")
    # 웹 자원 둘과, 워커가 이미 뺀 jquery까지 사용자의 결정으로 적힌다.
    assert changed.count("고침: 제외") == 3 and "3개를 고쳤다. `fbi extract demo`" in changed
    assert "fw.zip.d/rootfs/www/app.js\t[사용자] 웹 자원은 따로 본다" in cli(
        "scope", "demo", "--all"
    )

    output = cli("extract", "demo")
    assert "새 사용자 요청: R-000002" in output  # 선정이 달라져 다시 묻는다
    cli("respond", "demo", "R-000002", "--choice", OPTION_PROCEED)
    output = cli("extract", "demo")
    assert "native: 6개" in output and "script: 1개" in output and "config: 2개" in output
    assert "분류되지 않은 파일: 2개" in output
    with open_project(cli.root, "demo") as p:
        assert units.file_row(p, "www/app.js")["scope"] == Scope.EXCLUDED
        assert stages.read_snapshot(p.store).total_units == 9


def test_status_and_confirm_explain_the_first_gate(cli):
    cli("extract", "demo", "--no-worker")
    status = cli("status", "demo")
    assert "S1 펌웨어 추출" in status and "분류되지 않은 파일이" in status
    confirmed = cli("confirm", "demo")
    assert "남은 조건" in confirmed and "분류되지 않은 파일이" in confirmed
    with open_project(cli.root, "demo") as p:
        assert stages.read_snapshot(p.store).stage == "S1"


def test_confirming_before_anything_was_extracted_does_not_open_the_gate(cli):
    """G1: "대상 안의 모든 파일이 분류되었다"는 추출을 한 번도 하지 않은 상태에서는 참이 아니다.

    대상만 등록하고 `fbi confirm`을 먼저 실행해도 코드 검토로 넘어가서는 안 된다.
    """
    cli("confirm", "demo")
    with open_project(cli.root, "demo") as p:
        assert p.store.list_files() == []
        assert stages.read_snapshot(p.store).stage == "S1"
