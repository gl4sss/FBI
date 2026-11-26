"""5단계 대시보드 (T5-01 ~ T5-06)."""

from __future__ import annotations

import re

import pytest

import test_escalate as esc
import test_report as rep
from fbi.config import DASHBOARD_HOST
from fbi.dashboard.app import create_app
from fbi.escalate.run import EscalateError, reject_finding, restore_finding, run_escalate
from fbi.models.records import ChainStatus, FindingStatus
from fbi.orchestrator import stages
from fbi.project import create_project, open_project
from fbi.report.run import run_report
from fbi.resume import resume_summary
from fbi.userreq.requests import OPTION_PROCEED
from helpers import make_unit

LOCAL = f"http://{DASHBOARD_HOST}:8765"


@pytest.fixture
def root(tmp_path):
    """보고서까지 끝난 프로젝트 하나와, 막 만든 프로젝트 하나."""
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        p.ids = esc.setup_project(p)
        rep.add_secret_finding(p)
        run_escalate(p, esc.FakeWorker(rep.confirmed(p)))
        run_report(p, rep.ReportWorker())
    create_project(root, "fresh").close()
    return root


@pytest.fixture
def client(root):
    app = create_app(root)
    app.testing = True
    client = app.test_client()
    client.token = app.config["FBI_TOKEN"]
    return client


def get(client, path: str):
    return client.get(path, base_url=LOCAL)


def post(client, path: str, **form):
    return client.post(path, base_url=LOCAL, data={"token": client.token, **form})


def text(response) -> str:
    return response.get_data(as_text=True)


# ---------------------------------------------------------------- 뼈대 (T5-01)


def test_only_the_local_address_is_served(client):
    """DSH-14, AC-24."""
    assert DASHBOARD_HOST == "127.0.0.1"
    assert get(client, "/").status_code == 200
    assert client.get("/", base_url="http://localhost:8765").status_code == 200
    for outside in ("http://192.168.0.10:8765", "http://attacker.example", "http://0.0.0.0:8765"):
        assert client.get("/", base_url=outside).status_code == 403


def test_pages_load_nothing_from_outside(client):
    page = get(client, "/p/demo/")
    policy = page.headers["Content-Security-Policy"]
    assert "default-src 'none'" in policy
    assert "script-src 'self'" in policy and "connect-src 'self'" in policy
    body = text(page)
    assert "style=" not in body
    assert not re.search(r"(src|href)=\"https?://", body)
    # 스크립트는 이 대시보드에 든 파일 하나뿐이고, 화면 안에 적어 넣은 스크립트는 없다.
    assert re.findall(r"<script[^>]*>", body) == ['<script src="/static/live.js" defer>']


def test_pages_refresh_themselves_every_second(client):
    """화면이 1초마다 상태를 다시 읽어, 표시해 둔 구역만 바꿔 끼운다."""
    for path in ("/", "/p/demo/", "/p/demo/findings", "/p/demo/chains/C-000001"):
        body = text(get(client, path))
        assert 'data-refresh-ms="1000"' in body and 'data-live="main"' in body, path
        assert "http-equiv" not in body  # 화면 전체를 다시 그리지 않는다
    body = text(get(client, "/p/demo/"))
    for region in ("stage", "metrics", "tabs", "main"):
        assert f'data-live="{region}"' in body
    script = get(client, "/static/live.js")
    assert script.status_code == 200
    source = text(script)
    assert "window.location.href" in source and "http://" not in source and "https://" not in source


def test_changes_need_the_token_and_a_local_origin(client):
    path = "/p/demo/findings/F-000001/reject"
    assert client.post(path, base_url=LOCAL, data={"reason": "x"}).status_code == 403
    forged = client.post(
        path,
        base_url=LOCAL,
        data={"token": client.token, "reason": "x"},
        headers={"Origin": "http://attacker.example"},
    )
    assert forged.status_code == 403


def test_form_sent_from_the_dashboard_itself_is_accepted(root, client):
    """브라우저가 양식 제출에 붙이는 출처가 이 대시보드이면 받는다."""
    page = get(client, "/p/demo/findings/F-000005")
    # `no-referrer`이면 브라우저가 같은 화면의 제출에도 출처를 `null`로 보낸다.
    assert page.headers["Referrer-Policy"] == "same-origin"
    path = "/p/demo/findings/F-000005/reject"
    form = {"token": client.token, "reason": "쓰이지 않는 코드"}
    for origin in ("null", "http://127.0.0.1.attacker.example"):
        refused = client.post(path, base_url=LOCAL, data=form, headers={"Origin": origin})
        assert refused.status_code == 403, origin
    accepted = client.post(path, base_url=LOCAL, data=form, headers={"Origin": LOCAL})
    assert accepted.status_code == 302
    with open_project(root, "demo") as p:
        assert p.store.get_finding("F-000005").status is FindingStatus.USER_REJECTED


def test_unknown_project_and_records_are_not_found(client):
    for path in (
        "/p/none/",
        "/p/../",
        "/p/demo/findings/F-999999",
        "/p/demo/chains/C-999999",
        "/p/demo/reports?file=../state.sqlite",
    ):
        assert get(client, path).status_code == 404


# ---------------------------------------------------------------- 상단 지표와 단계 (T5-02)


def test_three_metrics_are_on_every_project_page(root, client):
    """DSH-01 ~ DSH-04, AC-07."""
    with open_project(root, "demo") as p:
        for finding_id, group in (("F-000001", "G-a"), ("F-000002", "G-a"), ("F-000003", "G-b")):
            finding = p.store.get_finding(finding_id)
            p.store.save_finding(finding.model_copy(update={"group_id": group}))
    pages = [
        "",
        "requests",
        "findings",
        "findings/F-000001",
        "chains",
        "chains/C-000001",
        "scope",
        "quality",
        "reports",
    ]
    for page in pages:
        body = text(get(client, f"/p/demo/{page}"))
        for label in ("커버리지", "부실 코드", "취약점 발생 가능성"):
            assert label in body, page
    body = text(get(client, "/p/demo/"))
    assert "완료 0 / 전체 8 단위" in body  # DSH-02
    assert "그룹 2개" in body and "체인에 든 것 3건" in body  # DSH-03
    assert "<b>1</b> 확정(정적)" in body  # DSH-04


def test_likelihood_is_not_assessed_before_the_chaining_stage(client):
    body = text(get(client, "/p/fresh/"))
    assert "미평가" in body and "확정(정적)" not in body


def test_overview_shows_gates_and_the_next_step(client):
    """DSH-05, DSH-10, OPS-10."""
    fresh = text(get(client, "/p/fresh/"))
    assert "S1 펌웨어 추출" in fresh and "미충족" in fresh
    assert "사용자가 검토 시작을 확인하지 않았다" in fresh
    assert "fbi add fresh" in fresh
    done = text(get(client, "/p/demo/"))
    assert "DONE 완료" in done and "evidence/reports/" in done
    assert "미충족" not in done


def test_rejected_finding_is_not_counted(root, client):
    """DSH-03: 사용자가 오탐으로 표시한 건은 세지 않는다."""
    before = text(get(client, "/p/demo/"))
    assert re.search(r'metric-value">6<span', before)
    with open_project(root, "demo") as p:
        reject_finding(p, "F-000005", "쓰이지 않는 코드")
    assert re.search(r'metric-value">5<span', text(get(client, "/p/demo/")))


# ---------------------------------------------------------------- 제외 현황과 품질 (T5-03)


def test_exclusions_are_counted_and_listed(root, client):
    """DSH-06."""
    with open_project(root, "demo") as p:
        p.store.add_units(
            [
                make_unit(
                    50 + n,
                    scope="제외",
                    exclusion_reason="서드파티",
                    scope_evidence="서드파티: 공개 배포판과 해시가 일치한다",
                    symbol=f"ssl_read_{n}@{0x9000 + n:#x}",
                )
                for n in range(3)
            ]
        )
    body = text(get(client, "/p/demo/scope"))
    assert "서드파티" in body and ">3<" in body
    listed = text(get(client, "/p/demo/scope?label=서드파티"))
    assert "ssl_read_0@0x9000" in listed and "공개 배포판과 해시가 일치한다" in listed


def test_scope_page_shows_the_file_selection(tmp_path, monkeypatch):
    """범위는 파일 단위로 정한다. 무엇을 골랐고 누가 정했는지를 화면에서 본다."""
    import test_extract_pipeline as s1
    import test_extract_units as units
    from fbi.extract.pipeline import run_extraction
    from helpers import TriageWorker

    root = tmp_path / "projects"
    with s1.make_project(tmp_path) as p:
        run_extraction(p, worker=TriageWorker())
    app = create_app(root)
    app.testing = True
    waiting = text(get(app.test_client(), "/p/demo/scope"))
    assert "범위 선정" in waiting and "파일 단위" in waiting
    assert "추출 대기" in waiting  # 골랐지만 아직 단위로 만들지 않았다
    assert "APK 1개는 풀지 않고" in waiting and "AAA로 따로 분석한다" in waiting
    assert "fw.zip.d/rootfs/usr/sbin/httpd</code>" in waiting and ">워커<" in waiting
    assert "busybox</code>" not in waiting  # 뺀 파일은 고른 목록에 없다
    # 대시보드는 파일의 내용을 싣지 않는다.
    assert "$1$abcdefgh" not in waiting and "function login" not in waiting

    units.FakeTools(monkeypatch)
    with open_project(root, "demo") as p:
        s1.confirm_selection(p)
        run_extraction(p, worker=TriageWorker())
    done = text(get(app.test_client(), "/p/demo/scope"))
    assert "추출 대기" not in done
    assert '<td>검토 대상</td><td class="right">8</td>' in done
    assert "제외: 선정 제외" in done and "제외: APK" in done and "제외: 중복 파일" in done
    assert "S1 펌웨어 추출" in text(get(app.test_client(), "/p/demo/"))


def test_scope_page_of_a_project_without_files(client):
    body = text(get(client, "/p/fresh/scope"))
    assert "아직 펌웨어를 풀지 않았다." in body and "검토하기로 한 파일이 없다." in body


def test_quality_shows_miss_rates_failures_and_usage(root, client):
    """DSH-11, DSH-12, AC-16."""
    with open_project(root, "demo") as p:
        p.store.set_meta(
            "recheck_result",
            {
                "status": "완료",
                "sample_units": 4,
                "threshold": 0.1,
                "full_recheck_kinds": [],
                "by_kind": {
                    "Java 수준 소스": {"sampled": 4, "rechecked": 4, "missed": 1, "miss_rate": 0.25}
                },
            },
        )
    body = text(get(client, "/p/demo/quality"))
    assert "Java 수준 소스" in body and "25.0%" in body
    assert "취약점 키우기" in body and "실패율" in body
    assert "입력 토큰" in body and "실패하거나 거부된 호출" in body


# ---------------------------------------------------------------- 사용자 요청 (T5-04)


def test_request_is_answered_from_the_dashboard(root, client):
    """DSH-07, REQ-12: 화면에서 응답하면 막혀 있던 작업이 풀린다."""
    with open_project(root, "demo") as p:
        (wu,) = esc.work_units_for_test(p)
        request = p.requests.create(
            type="판단",
            reason="시험 실행을 마쳤다.",
            todo="진행할지 고른다.",
            options=[OPTION_PROCEED, "중단"],
            affected_work_units=[wu],
        )
        assert p.queue.get(wu).state == "blocked"
    body = text(get(client, "/p/demo/requests"))
    assert request.id in body and "차단" in body and "시험 실행을 마쳤다." in body
    assert 'class="count alert">1<' in text(get(client, "/p/demo/"))
    bad = post(client, f"/p/demo/requests/{request.id}", choice="없는 선택지")
    assert "선택지에 없는 응답" in text(get(client, bad.headers["Location"]))
    done = post(client, f"/p/demo/requests/{request.id}", choice=OPTION_PROCEED, note="확인함")
    assert done.status_code == 302
    with open_project(root, "demo") as p:
        answered = p.requests.get(request.id)
        assert (answered.response, answered.response_note) == (OPTION_PROCEED, "확인함")
        assert p.queue.get(wu).state == "pending"
    assert "응답을 기다리는 요청이 없다" in text(get(client, "/p/demo/requests"))


# ---------------------------------------------------------------- 발견과 체인 (T5-05)


def test_findings_are_listed_filtered_and_opened(client):
    """DSH-08."""
    body = text(get(client, "/p/demo/findings"))
    assert "6건" in body and "F-000001" in body and "C-000001" in body
    assert "F-000002" not in text(get(client, "/p/demo/findings?q=part-0001.c"))
    assert "0건" in text(get(client, "/p/demo/findings?kind=진입점"))
    detail = text(get(client, "/p/demo/findings/F-000001"))
    assert "do_fetch(url);" in detail and 'class="line marked"' in detail
    assert "요청의 매개변수 값을 통제한다" in detail and "단독 평가" in detail
    assert "snippet" not in detail and "스니펫 해시" in detail


def test_secrets_are_masked_on_screen(client):
    """RPT-06."""
    detail = text(get(client, "/p/demo/findings/F-000006"))
    assert "demo****" in detail and "demo-secret-0123456789abcdef" not in detail


def test_chains_show_impact_links_and_source(client):
    """DSH-08."""
    listing = text(get(client, "/p/demo/chains"))
    assert "C-000001" in listing and "<b>높음</b>" in listing and "빠진 고리" in listing
    detail = text(get(client, "/p/demo/chains/C-000001"))
    assert detail.count("원문으로 확인함") == 3
    assert "snprintf(cmd, 256" in detail and "vuln-C-000001.md" in detail
    assert rep.REPRO in detail
    report = text(get(client, "/p/demo/reports?file=vuln-C-000001.md"))
    assert "## 한계" in report


def test_false_positive_mark_and_its_undo(root, client):
    """DSH-13, T5-05의 완료 기준."""
    marked = post(client, "/p/demo/findings/F-000002/reject", reason="호스트 검사가 충분하다")
    assert marked.status_code == 302
    with open_project(root, "demo") as p:
        finding = p.store.get_finding("F-000002")
        assert finding.status is FindingStatus.USER_REJECTED and finding.status_at
        assert finding.status_reason == "호스트 검사가 충분하다"
        # 다시 평가로 이어진다.
        assert p.store.get_chain("C-000001").status is ChainStatus.NEEDS_REEVALUATION
        assert stages.read_snapshot(p.store).stage == "S3"
    detail = text(get(client, "/p/demo/findings/F-000002"))
    assert "호스트 검사가 충분하다" in detail and "표시 되돌리기" in detail
    assert "재평가 필요" in text(get(client, "/p/demo/chains"))
    empty = post(client, "/p/demo/findings/F-000001/reject", reason=" ")
    assert "사유를 적어야 한다" in text(get(client, empty.headers["Location"]))

    undone = post(client, "/p/demo/findings/F-000002/restore", reason="다시 보니 맞다")
    assert undone.status_code == 302
    with open_project(root, "demo") as p:
        assert p.store.get_finding("F-000002").status is FindingStatus.REGISTERED
        events = p.store.query("SELECT data FROM events WHERE kind = 'finding_restored'")
        assert len(events) == 1


def test_restored_finding_returns_to_the_chain_when_reevaluated(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        ids = p.ids = esc.setup_project(p)
        run_escalate(p, esc.FakeWorker(esc.spec_chain(p)))
        reject_finding(p, ids["host"], "오탐")
        run_escalate(p, esc.FakeWorker())  # 그 발견 없이는 성립하지 않는다
        assert p.store.get_chain("C-000001").status is ChainStatus.NOT_ESTABLISHED
        with pytest.raises(EscalateError):
            restore_finding(p, ids["link"], "표시된 적이 없다")
        assert restore_finding(p, ids["host"], "되돌림") == ["C-000001"]
        assert stages.read_snapshot(p.store).stage == "S3"

        def respond(info, default):
            assert ids["host"] in info["findings"]  # 되돌린 발견을 다시 재료로 준다
            default["chains"] = [
                esc.chain_draft(
                    [ids["link"], ids["host"], ids["bridge"]], replaces=info["chain_id"]
                )
            ]
            return default

        worker = esc.FakeWorker(respond)
        run_escalate(p, worker)
        assert worker.kinds() == [esc.KIND_REEVAL]
        assert p.store.get_chain("C-000001").status is ChainStatus.ESTABLISHED


# ---------------------------------------------------------------- 프로젝트 목록 (T5-06)


def test_project_list_shows_what_the_spec_asks(client):
    """DSH-10, OPS-06."""
    body = text(get(client, "/"))
    for part in ("demo", "fresh", "DONE", "S1", "마지막 작업", "대기 요청", "커버리지"):
        assert part in body


def test_resume_summary_names_the_next_command(root):
    """OPS-10."""
    with open_project(root, "fresh") as p:
        summary = resume_summary(p)
        assert summary.stage == "S1" and "fbi add fresh" in summary.next_steps[0]
        assert summary.last_event == "프로젝트를 만듦"
        p.store.add_units([make_unit(1)])
        p.store.set_meta(stages.META_REVIEW_CONFIRMED, True)
        p.store.set_meta(stages.META_STAGE, "S2")
        assert "fbi review fresh" in resume_summary(p).next_steps[0]
        p.requests.create(type="판단", reason="r", todo="t", options=[OPTION_PROCEED])
        assert "차단 요청 1건" in resume_summary(p).next_steps[0]
