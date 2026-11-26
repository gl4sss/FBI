"""3단계의 작업이 불어나지 않게 하는 규칙 (ESC-07 ~ ESC-09, RPT-02).

실제 대상으로 돌려 보니 확대한 체인을 다시 확대하고, 겹치는 체인마다 같은 곳을 다시 찾아
작업과 체인이 라운드마다 불어났다. 여기서는 그것을 막는 규칙을 확인한다.
"""

from __future__ import annotations

import json

import pytest

import test_escalate as esc
import test_report as rep
from fbi.config import CONFIG_FILENAME
from fbi.escalate import overlap
from fbi.escalate.prompt import CRITERIA, KIND_BUNDLE, KIND_ESCALATE, KIND_MISSING, TASKS
from fbi.escalate.run import REASON_ROUND_CAP, run_escalate
from fbi.models.records import Chain, ChainStatus
from fbi.project import create_project, open_project
from fbi.report.facts import CHAINS_MD, report_chains, summary_facts, vuln_facts
from fbi.report.run import run_report
from fbi.review.run import META_USAGE
from fbi.worker.codex import Usage, WorkerResult

ATTEMPT = {
    "direction": "원격에서",
    "result": "실패",
    "failure_reason": "로그인한 세션이 있어야 한다",
}


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        p.ids = esc.setup_project(p)
        yield p


@pytest.fixture
def serial(tmp_path):
    """작업을 하나씩 차례로 처리하는 프로젝트. 체인이 등록되는 순서가 정해진다."""
    root = tmp_path / "serial"
    with create_project(root, "demo") as p:
        (p.directory / CONFIG_FILENAME).write_text("[worker]\nconcurrency = 1\n", encoding="utf-8")
    with open_project(root, "demo") as p:
        p.ids = esc.setup_project(p)
        yield p


def chain(chain_id: str, links: list[str], likelihood="유력", impact="높음") -> Chain:
    fields = esc.chain_draft(links, likelihood=likelihood, impact=impact)
    fields.pop("replaces")
    return Chain(id=chain_id, status=ChainStatus.ESTABLISHED, **fields)


def missing_link(index: int | None, name: str = "syncd") -> dict:
    return {
        "chain_index": index,
        "precondition": "p",
        "capability": "c",
        "searched": "s",
        "next_locations": [{"bundle_path": esc.path_of(name), "line_start": 3, "line_end": 5}],
    }


# ---------------------------------------------------------------- 겹침 판정


def test_a_chain_inside_another_is_covered():
    whole = chain("C-000001", ["F-000001", "F-000002", "F-000003"])
    part = chain("C-000002", ["F-000002", "F-000001"])
    stronger = chain("C-000003", ["F-000001"], impact="치명")
    apart = chain("C-000004", ["F-000009"])
    assert overlap.dominates(whole, part) and not overlap.dominates(part, whole)
    # 고리가 모두 들어 있어도 등급이 더 높으면 덮이지 않는다.
    assert not overlap.dominates(whole, stronger)
    kept, covered = overlap.split_covered([apart, part, stronger, whole])
    assert [c.id for c in kept] == ["C-000001", "C-000003", "C-000004"]
    assert [c.id for c in covered["C-000001"]] == ["C-000002"]


def test_identical_chains_keep_the_first_one():
    first = chain("C-000001", ["F-000001", "F-000002"])
    second = chain("C-000002", ["F-000002", "F-000001"])
    kept, covered = overlap.split_covered([second, first])
    assert [c.id for c in kept] == ["C-000001"] and covered["C-000001"][0].id == "C-000002"


def test_related_means_half_of_the_smaller_chain():
    assert overlap.related(frozenset("ab"), frozenset("bcd"))
    assert not overlap.related(frozenset("abc"), frozenset("cdef"))
    assert not overlap.related(frozenset(), frozenset("a"))


# ---------------------------------------------------------------- 반영


def test_a_part_of_an_established_chain_is_not_registered_again(project):
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [
                esc.chain_draft([ids["link"], ids["host"], ids["bridge"]]),
                esc.chain_draft([ids["host"], ids["link"]], impact="중간"),  # 앞 체인의 일부
                esc.chain_draft([ids["host"]], impact="치명"),  # 등급이 더 높아 따로 둔다
            ]
        return default

    run_escalate(project, esc.FakeWorker(respond))
    chains = project.store.list_chains()
    assert [len(c.links) for c in chains] == [3, 1]
    record = json.loads(
        project.store.scalar("SELECT data FROM escalations WHERE work_unit_id = 'S3-000001'")
    )
    assert record["merged_chain_ids"] == ["C-000001"]


def test_escalation_does_not_break_an_established_chain(project):
    """영향 확대가 고리가 모자란 확대안을 내도 대상 체인은 성립한 채로 남는다."""
    ids = project.ids
    spec = [ids["link"], ids["host"], ids["bridge"]]

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [esc.chain_draft(spec)]
        if info["kind"] == KIND_ESCALATE:
            default["chains"] = [
                esc.chain_draft(
                    [*spec, ids["shared"]],
                    replaces=info["chain_id"],
                    impact="치명",
                    escalation_attempts=[ATTEMPT],
                )
            ]
            default["missing_links"] = [missing_link(0)]
        return default

    worker = esc.FakeWorker(respond)
    run_escalate(project, worker)
    target, proposal = project.store.list_chains()
    assert target.status is ChainStatus.ESTABLISHED and len(target.links) == 3
    assert target.escalation_attempts[0].failure_reason == ATTEMPT["failure_reason"]
    assert proposal.status is ChainStatus.NOT_ESTABLISHED and len(proposal.links) == 4
    # 확대 작업이 낸 빠진 고리와 체인은 다음 탐색의 출발점이 아니다.
    assert worker.kinds() == [KIND_BUNDLE] * 3 + [KIND_ESCALATE]


def test_a_chain_graded_low_is_not_established(project):
    """빠진 고리가 없어도 방어 코드를 확인했거나 도달 경로를 확인하지 못한 체인은 성립이 아니다."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [
                esc.chain_draft([ids["link"], ids["host"]], likelihood="낮음"),
                esc.chain_draft([ids["bridge"]], likelihood="가능"),
            ]
        return default

    worker = esc.FakeWorker(respond)
    run_escalate(project, worker)
    chains = project.store.list_chains()
    assert [c.status for c in chains] == [ChainStatus.NOT_ESTABLISHED] * 2
    assert "`낮음`" in chains[0].status_reason and not chains[0].missing_links
    assert KIND_ESCALATE not in worker.kinds()


# ---------------------------------------------------------------- 다음 라운드의 계획


def test_chains_made_by_escalation_are_not_escalated_again(project):
    ids = project.ids
    spec = [ids["link"], ids["host"], ids["bridge"]]

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [esc.chain_draft(spec)]
        if info["kind"] == KIND_ESCALATE:
            default["chains"] = [
                esc.chain_draft(spec, replaces=info["chain_id"], escalation_attempts=[ATTEMPT]),
                esc.chain_draft([*spec, ids["shared"]], impact="치명"),  # 결합해 새로 만든 체인
            ]
        return default

    worker = esc.FakeWorker(respond)
    summary = run_escalate(project, worker)
    assert len(project.store.list_chains()) == 2
    assert worker.kinds().count(KIND_ESCALATE) == 1
    assert summary.stage == "S4"


def test_covered_chains_are_not_escalated(serial):
    """다른 성립 체인에 덮이는 체인은 따로 확대하지 않는다."""
    project = serial
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [esc.chain_draft([ids["link"], ids["host"]], impact="중간")]
        if info["kind"] == KIND_BUNDLE and ids["orphan"] in info["assess"]:
            default["chains"] = [
                esc.chain_draft([ids["link"], ids["host"], ids["orphan"]], impact="높음")
            ]
        return default

    worker = esc.FakeWorker(respond)
    run_escalate(project, worker)
    targets = [call["chain_id"] for call in worker.calls if call["kind"] == KIND_ESCALATE]
    assert len(project.store.list_chains()) == 2 and targets == ["C-000002"]


def test_escalations_are_capped_per_round(tmp_path):
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        text = "[worker]\nconcurrency = 1\n[escalate]\nescalate_max_per_round = 1\n"
        (p.directory / CONFIG_FILENAME).write_text(text, encoding="utf-8")
    with open_project(root, "demo") as p:
        ids = esc.setup_project(p)

        def respond(info, default):
            if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
                default["chains"] = [esc.chain_draft([ids["link"], ids["host"]], impact="중간")]
            if info["kind"] == KIND_BUNDLE and ids["orphan"] in info["assess"]:
                default["chains"] = [esc.chain_draft([ids["orphan"]], impact="높음")]
            return default

        worker = esc.FakeWorker(respond)
        run_escalate(p, worker)
        targets = [call["chain_id"] for call in worker.calls if call["kind"] == KIND_ESCALATE]
        assert targets == ["C-000002"]  # 등급이 높은 체인을 고른다
        row = p.store.conn.execute(
            "SELECT data FROM events WHERE kind = 'escalate_skipped' ORDER BY id DESC"
        ).fetchone()
        skipped = json.loads(row["data"])
        assert skipped["reason"] == REASON_ROUND_CAP and skipped["chains"] == ["C-000001"]


def test_missing_links_of_overlapping_chains_are_searched_once(project):
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [
                esc.chain_draft([ids["link"], ids["host"]], likelihood="가능"),
                esc.chain_draft([ids["link"], ids["host"], ids["shared"]], likelihood="가능"),
                esc.chain_draft([ids["bridge"]], likelihood="낮음"),
            ]
            default["missing_links"] = [missing_link(0), missing_link(1), missing_link(2)]
        return default

    worker = esc.FakeWorker(respond)
    run_escalate(project, worker)
    searches = [call for call in worker.calls if call["kind"] == KIND_MISSING]
    # 겹치는 두 체인은 같은 곳을 한 번만 찾고, 발생 가능성이 낮은 체인은 찾지 않는다.
    assert len(searches) == 1 and searches[0]["chain_id"] == "C-000002"
    assert len(project.store.list_chains()) == 3


def test_missing_searches_are_capped_per_round(tmp_path):
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        text = "[worker]\nconcurrency = 1\n[escalate]\nmissing_max_per_round = 1\n"
        (p.directory / CONFIG_FILENAME).write_text(text, encoding="utf-8")
    with open_project(root, "demo") as p:
        ids = esc.setup_project(p)

        def respond(info, default):
            if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
                default["chains"] = [
                    esc.chain_draft([ids["link"]], likelihood="가능", impact="낮음"),
                    esc.chain_draft([ids["bridge"]], likelihood="가능", impact="높음"),
                ]
                default["missing_links"] = [missing_link(0), missing_link(1, "orphan")]
            return default

        worker = esc.FakeWorker(respond)
        run_escalate(p, worker)
        searches = [call["chain_id"] for call in worker.calls if call["kind"] == KIND_MISSING]
        assert searches == ["C-000002"]


# ---------------------------------------------------------------- 프롬프트와 사용량


def test_prompt_states_what_each_attacker_can_do():
    """공격자 전제가 가진 능력을 빠진 고리로 적어 체인이 성립하지 못하는 일을 막는다."""
    assert "### 공격자 전제가 기본으로 가진 능력" in CRITERIA
    assert "| 인접 네트워크의 비인증 공격자 | 기기와 같은 내부망이나 무선망에 있다." in CRITERIA
    assert "| 악성 업데이트·설정 파일의 공급자 |" in CRITERIA
    assert "`missing_links`는 펌웨어의 코드 안에서 찾아야 하는 프리미티브에만 쓴다" in CRITERIA
    assert "다른 체인의 일부인 것" in CRITERIA
    assert "`missing_links`는 비운다" in TASKS[KIND_ESCALATE]


def test_stage_runs_with_and_records_its_reasoning_effort(project):
    """WRK-09, OPS-04: 이 단계의 강도로 호출하고, 실행 기록에 그 강도를 남긴다."""

    class Staged(esc.FakeWorker):
        bound: list[str] = []

        def for_stage(self, stage):
            self.bound.append(stage)
            return self

    worker = Staged()
    run_escalate(project, worker)
    assert worker.bound == ["S3"]
    row = project.store.conn.execute("SELECT data FROM runs ORDER BY created_at DESC").fetchone()
    assert json.loads(row["data"])["reasoning_effort"] == "xhigh"


def test_cached_input_tokens_are_counted(project):
    class Cached(esc.FakeWorker):
        def call(self, prompt, schema, *, web_search="disabled", cwd=None):
            result = super().call(prompt, schema, web_search=web_search, cwd=cwd)
            usage = Usage(input_tokens=1000, cached_input_tokens=800, output_tokens=100)
            return WorkerResult(
                ok=result.ok,
                output=result.output,
                session_id=result.session_id,
                usage=usage,
                seconds=result.seconds,
            )

    worker = Cached()
    run_escalate(project, worker)
    totals = project.store.get_meta(META_USAGE)
    assert totals["cached_input_tokens"] == totals["input_tokens"] * 0.8 > 0


# ---------------------------------------------------------------- 보고서


def test_covered_chains_share_one_report(serial):
    """RPT-02: 다른 체인에 덮이는 체인은 따로 보고서를 쓰지 않는다."""
    project = serial
    ids = project.ids
    spec = [ids["link"], ids["host"], ids["bridge"]]

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [
                esc.chain_draft([ids["link"], ids["host"]], likelihood="확정(정적)", **REPRO)
            ]
        if info["kind"] == KIND_BUNDLE and ids["orphan"] in info["assess"]:
            default["chains"] = [esc.chain_draft(spec, likelihood="확정(정적)", **REPRO)]
        return default

    run_escalate(project, esc.FakeWorker(respond))
    assert len(project.store.list_chains()) == 2
    assert [c.id for c in report_chains(project)] == ["C-000002"]
    facts = vuln_facts(project, project.store.get_chain("C-000002"), "2026-11-23")
    assert "[이 보고서가 함께 다루는 체인]" in facts.text() and "- C-000001 |" in facts.text()
    summary = summary_facts(project, "2026-11-23")
    assert summary.numbers["따로 취약점 보고서를 쓴 체인 수"] == 1
    assert summary.numbers["아래에 내용을 실은 성립한 체인 수"] == 1
    assert "C-000001" not in summary.required_ids and "C-000002" in summary.required_ids

    result = run_report(project, rep.ReportWorker())
    assert result.stage == "DONE"
    files = rep.reports(project)
    assert "vuln-C-000002.md" in files and "vuln-C-000001.md" not in files
    listing = files[CHAINS_MD]
    assert "| C-000001 | 성립 | 확정(정적) |" in listing
    assert listing.count("`vuln-C-000002.md`") == 2  # 두 체인 모두 같은 보고서를 가리킨다


REPRO = {"repro_draft": rep.REPRO}
