"""S1 범위 선정: 해시로 가려내지 못한 파일을 워커가 파일 단위로 고르고 사용자가 확인한다.

오케스트레이터는 선정에서도 LLM을 직접 부르지 않는다. 형식과 빠짐만 기계적으로 확인한다
(ORC-01, ORC-02, WRK-05, WRK-07). 사용자는 결과를 고칠 수 있다 (SCP-07, SCP-08).
"""

from __future__ import annotations

import pytest

from fbi.config import CONFIG_FILENAME
from fbi.extract import triage
from fbi.extract.components import collect
from fbi.extract.hashref import run_hash_check
from fbi.extract.inventory import add_target, load_entries, run_inventory
from fbi.extract.triage import (
    BY_CONFIG,
    BY_RULE,
    BY_USER,
    BY_WORKER,
    OPTION_EDIT,
    SELECTION_PREFIX,
    TriageSummary,
    build_prompt,
    confirmation_request,
    file_id,
    override,
    plan,
    prefilter,
    run_triage,
    selection,
    selection_digest,
    undecided,
    validate,
)
from fbi.models import worker_schema
from fbi.models.records import RequestType, Scope
from fbi.models.worker_io import TriageOutput
from fbi.orchestrator.queue import DONE, FAILED, PENDING, RETIRED
from fbi.project import create_project, open_project
from fbi.review.run import META_USAGE
from fbi.userreq.requests import OPTION_PROCEED
from helpers import TriageWorker, inner, make_apk, make_elf, make_firmware

HTTPD = make_elf(big=True, imported=("system", "recv"), needed=("libnvram.so",))
FILES = {
    "rootfs/bin/busybox": make_elf(tail=b"\x00BusyBox v1.30.1 (2020) multi-call binary\x00"),
    "rootfs/usr/sbin/httpd": HTTPD,
    "rootfs/usr/sbin/httpd.bak": HTTPD,
    "rootfs/etc/passwd": "root::0:0:root:/root:/bin/sh\n",
    "rootfs/etc/init.d/rcS": "#!/bin/sh\n/usr/sbin/httpd &\n",
    "rootfs/www/app.js": "function login(u, p) { return send(u, p); }\n",
    "rootfs/www/logo.png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 32,
    "rootfs/system/app/Vendor.apk": make_apk(),
    "rootfs/usr/share/blob.dat": bytes(range(256)) * 4,
}
CANDIDATES = ["bin/busybox", "etc/init.d/rcS", "etc/passwd", "usr/sbin/httpd", "www/app.js"]


def no_net(url):
    raise OSError("시험에서는 네트워크를 쓰지 않는다")


def make_project(tmp_path, config: str = "", files=FILES):
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        if config:
            (p.directory / CONFIG_FILENAME).write_text(config, encoding="utf-8")
    project = open_project(root, "demo")
    add_target(project, make_firmware(tmp_path / "fw.zip", files))
    identify(project)
    return project


def identify(project) -> None:
    run_inventory(project)
    collect(project)
    run_hash_check(project, no_net)


def reopen(project, config: str):
    root, name = project.directory.parent, project.directory.name
    project.close()
    (root / name / CONFIG_FILENAME).write_text(config, encoding="utf-8")
    return open_project(root, name)


@pytest.fixture
def project(tmp_path):
    with make_project(tmp_path) as p:
        yield p


def names(entries) -> list[str]:
    return sorted(e.inner_path.split("rootfs/", 1)[1] for e in entries)


def decisions(project) -> dict[str, tuple[str, str]]:
    return {
        e.inner_path.split("rootfs/", 1)[1]: (t["decision"], t["by"]) for e, t in selection(project)
    }


def file_row(project, suffix: str):
    path = inner(project, suffix)
    return next(r for r in project.store.list_files() if r["container_path"] == path)


def units(project, state: str | None = None):
    return triage._queue(project).list("S1", state)


# ---------------------------------------------------------------- 워커 없이 정하는 것


def test_candidates_are_the_reviewable_files_nothing_has_settled(project):
    summary = TriageSummary()
    candidates = prefilter(project, summary)
    # APK, 그림, 무엇인지 모르는 덩어리는 후보가 아니다. 중복은 하나만 남긴다.
    assert names(candidates) == CANDIDATES
    assert (summary.candidates, summary.duplicates, summary.by_config) == (5, 1, 0)
    row = file_row(project, "usr/sbin/httpd.bak")
    assert row["scope"] == Scope.EXCLUDED
    assert (
        row["reason"].startswith("중복 파일: ") and "usr/sbin/httpd`와 내용이 같다" in row["reason"]
    )
    assert decisions(project) == {"usr/sbin/httpd.bak": ("제외", BY_RULE)}
    # APK는 선정에 들어오지 않는다. 인벤토리가 정한 그대로이다.
    assert file_row(project, "Vendor.apk")["reason"].startswith("APK.")
    assert file_row(project, "blob.dat")["scope"] is None


def test_prefilter_can_be_repeated_without_changing_anything(project):
    first = TriageSummary()
    prefilter(project, first)
    before = [dict(r) for r in project.store.list_files()]
    again = TriageSummary()
    assert names(prefilter(project, again)) == CANDIDATES
    assert again.duplicates == 0 and [dict(r) for r in project.store.list_files()] == before


PATTERNS = (
    '[scope]\nown_files = ["passwd"]\nthird_party_files = ["*/bin/busybox"]\n'
    'exclude_files = ["*.js"]\n'
)


def test_patterns_in_the_settings_decide_before_the_worker(tmp_path):
    """SCP-07: 사용자가 적어 둔 패턴은 워커에 묻지 않고 그대로 따른다."""
    with make_project(tmp_path, PATTERNS) as p:
        summary = TriageSummary()
        candidates = prefilter(p, summary)
        assert names(candidates) == ["etc/init.d/rcS", "usr/sbin/httpd"]
        assert summary.by_config == 3
        found = decisions(p)
        assert found["etc/passwd"] == ("검토", BY_CONFIG)
        assert found["bin/busybox"] == ("제외", BY_CONFIG)
        assert found["www/app.js"] == ("제외", BY_CONFIG)
        assert file_row(p, "bin/busybox")["reason"] == (
            "서드파티: scope.third_party_files의 `*/bin/busybox`"
        )
        assert file_row(p, "www/app.js")["reason"] == "선정 제외: scope.exclude_files의 `*.js`"
        assert file_row(p, "etc/passwd")["scope"] is None  # 단위가 만들어질 때까지 미분류이다
        assert [e.selected for e in load_entries(p) if e.inner_path.endswith("etc/passwd")] == [
            True
        ]


def test_pattern_taken_out_of_the_settings_gives_the_file_back(tmp_path):
    p = make_project(tmp_path, PATTERNS)
    prefilter(p, TriageSummary())
    p = reopen(p, '[scope]\nown_files = ["passwd"]\n')
    with p:
        summary = TriageSummary()
        candidates = prefilter(p, summary)
        assert names(candidates) == [
            "bin/busybox",
            "etc/init.d/rcS",
            "usr/sbin/httpd",
            "www/app.js",
        ]
        assert file_row(p, "bin/busybox")["scope"] is None
        assert decisions(p)["etc/passwd"] == ("검토", BY_CONFIG)
        assert "bin/busybox" not in decisions(p)


def test_pattern_overrides_a_hash_match(tmp_path):
    """설정의 패턴은 해시 대조보다 우선한다. 일치해 뺀 파일도 사용자가 원하면 검토한다."""
    with make_project(tmp_path) as p:
        path = inner(p, "bin/busybox")
        p.store.set_file_scope(path, Scope.EXCLUDED, "서드파티: 공개 배포판과 해시가 일치한다 (x)")
    p = reopen(p, '[scope]\nown_files = ["busybox"]\n')
    with p:
        prefilter(p, TriageSummary())
        assert file_row(p, "bin/busybox")["scope"] is None
        assert decisions(p)["bin/busybox"] == ("검토", BY_CONFIG)


# ---------------------------------------------------------------- 작업 단위와 프롬프트


def test_work_is_planned_once_in_fixed_batches(tmp_path):
    """ORC-01, ORC-03: 같은 상태에서는 같은 작업 계획이 나온다."""
    with make_project(tmp_path, "[triage]\nbatch_size = 2\n") as p:
        candidates = prefilter(p, TriageSummary())
        assert plan(p, candidates) == 3
        planned = units(p)
        assert [len(u.payload["files"]) for u in planned] in ([2, 2, 1], [2, 1, 2], [1, 2, 2])
        assert all(u.id.startswith("S1-TRIAGE-") and u.kind == "triage" for u in planned)
        covered = sorted(path for u in planned for path in u.payload["files"])
        assert covered == sorted(e.container_path for e in candidates)
        assert plan(p, candidates) == 0  # 다시 계획해도 늘지 않는다
        assert [u.id for u in units(p)] == [u.id for u in planned]


def test_prompt_lists_facts_about_files_and_never_their_contents(project, tmp_path):
    """NFR-02: 선정에는 파일의 목록과 기계적으로 모은 식별 정보만 보낸다."""
    candidates = prefilter(project, TriageSummary())
    paths = [e.container_path for e in candidates]
    prompt = build_prompt(project, paths)
    rows = {row["path"].split("rootfs/", 1)[1]: row for row in TriageWorker.rows(prompt)}
    assert sorted(rows) == CANDIDATES
    httpd = rows["usr/sbin/httpd"]
    assert httpd["id"] == file_id(inner(project, "usr/sbin/httpd"))
    assert (httpd["type"], httpd["arch"], httpd["hash"]) == ("elf", "mips-be-32", "참조 없음")
    assert httpd["needed"] == ["libnvram.so"] and httpd["imports"] == ["system", "recv"]
    assert httpd["referenced_by"] == ["fw.zip.d/rootfs/etc/init.d/rcS"]
    busybox = rows["bin/busybox"]
    assert (busybox["component"], busybox["version"]) == ("BusyBox", "1.30.1")
    # 파일의 내용과 이 기기의 경로는 들어가지 않는다.
    assert "root::0:0" not in prompt and "function login" not in prompt
    assert str(tmp_path) not in prompt
    # 대상에서 온 것은 구분 표지 안에 있고, 지시가 아닌 데이터임을 밝힌다 (REV-12).
    # 지시문에서 한 번 이름을 대고, 요약과 목록을 한 번씩 감싼다.
    assert prompt.count(triage.DATA_OPEN) == prompt.count(triage.DATA_CLOSE) == 3
    assert (
        prompt.index(triage.DATA_OPEN) < prompt.index('"path"') < prompt.rindex(triage.DATA_CLOSE)
    )
    assert "데이터이다" in prompt and "파일을 열거나 명령을 실행하지 않는다" in prompt
    # 해시 불일치를 수정의 증거로 보지 않게 한다.
    assert "다시 컴파일한 바이너리는 고치지 않았어도" in prompt
    assert triage.prompt_version() == triage.prompt_version() and len(triage.prompt_version()) == 12


def test_prompt_only_carries_the_files_of_its_own_batch(project):
    prefilter(project, TriageSummary())
    prompt = build_prompt(project, [inner(project, "etc/passwd")])
    assert [row["path"] for row in TriageWorker.rows(prompt)] == ["fw.zip.d/rootfs/etc/passwd"]
    assert "## 정할 파일 (1개)" in prompt


def test_output_schema_is_strict():
    """WRK-07."""
    schema = worker_schema("worker_triage_output")
    decision = schema["$defs"]["TriageDecision"]
    assert decision["additionalProperties"] is False
    assert sorted(decision["required"]) == ["category", "decision", "file_id", "reason"]
    assert schema["$defs"]["TriageChoice"]["enum"] == ["검토", "제외"]


def answer(paths: list[str], choice: str = "검토", **changes) -> dict:
    rows = [
        {"file_id": file_id(p), "decision": choice, "category": "벤더 자체 코드", "reason": "근거"}
        for p in paths
    ]
    for index, fields in changes.items():
        rows[int(index.lstrip("_"))].update(fields)
    return {"decisions": rows}


def test_answer_must_cover_every_file_exactly_once():
    """WRK-05: 워커가 끝났다고 해도 빠짐이 있으면 완료가 아니다."""
    paths = ["fw!/a", "fw!/b", "fw!/c"]
    verdict, parsed = validate(paths, answer(paths))
    assert verdict.ok and isinstance(parsed, TriageOutput) and len(parsed.decisions) == 3

    missing = answer(paths[:2])
    assert "결정이 빠진 파일이 1개" in validate(paths, missing)[0].error
    extra = answer([*paths, "fw!/other"])
    assert "목록에 없는 식별자" in validate(paths, extra)[0].error
    twice = answer([*paths, "fw!/a"])
    assert "두 번" in validate(paths, twice)[0].error
    assert "응답이 없다" in validate(paths, None)[0].error
    for broken in (
        answer(paths, _0={"decision": "보류"}),
        answer(paths, _0={"category": "중요함"}),
        answer(paths, _0={"reason": ""}),
        {"decisions": "모두 검토"},
        {},
    ):
        verdict, parsed = validate(paths, broken)
        assert not verdict.ok and parsed is None and "형식" in verdict.error


# ---------------------------------------------------------------- 실행


def test_worker_decides_every_candidate_and_only_exclusions_are_classified(project):
    worker = TriageWorker()
    summary = run_triage(project, worker)
    assert (summary.candidates, summary.planned, summary.completed) == (5, 1, 1)
    assert summary.pending == 0 and summary.failed == [] and undecided(project) == []
    found = decisions(project)
    assert found["bin/busybox"] == ("제외", BY_WORKER)
    for name in ("usr/sbin/httpd", "etc/passwd", "etc/init.d/rcS", "www/app.js"):
        assert found[name] == ("검토", BY_WORKER)
        assert file_row(project, name)["scope"] is None  # 단위가 생길 때 검토 대상이 된다
    row = file_row(project, "bin/busybox")
    assert row["scope"] == Scope.EXCLUDED and row["reason"].startswith("선정 제외: ")
    info = project.store.file_infos()[inner(project, "bin/busybox")]["triage"]
    assert info["category"] == "공개 구성요소" and info["session_id"] == "triage-1"  # NFR-06
    # NFR-04: 선정에 든 사용량도 센다.
    assert project.store.get_meta(META_USAGE)["calls"] == 1
    assert [u.state for u in units(project)] == [DONE]
    # WRK-06, WRK-07: 빈 작업 디렉터리에서, 웹 검색 없이, 출력 스키마를 주어 부른다.
    assert worker.options == [{"schema": worker_schema("worker_triage_output")}]

    again = run_triage(project, worker)  # OPS-01: 끝난 일을 다시 하지 않는다
    assert (again.candidates, again.planned, again.completed) == (0, 0, 0)
    assert len(worker.prompts) == 1


def test_selection_runs_at_the_effort_of_its_stage(project):
    """WRK-09."""

    class Staged(TriageWorker):
        bound: list[str] = []

        def for_stage(self, stage):
            self.bound.append(stage)
            return self

    run_triage(project, Staged())
    assert Staged.bound == ["S1"]


def test_without_a_worker_the_work_is_planned_and_waits(project):
    """AC-15: 워커를 통하지 않고는 아무것도 고르지 않는다."""
    summary = run_triage(project, None)
    assert summary.pending == 1 and "워커가 필요하다" in summary.message
    assert names(undecided(project)) == CANDIDATES
    assert [u.state for u in units(project)] == [PENDING]
    assert project.store.get_meta(META_USAGE) is None
    # 워커가 생기면 계획해 둔 그 작업을 한다.
    done = run_triage(project, TriageWorker())
    assert (done.planned, done.completed, done.pending) == (0, 1, 0)


def test_incomplete_answer_is_rejected_and_asked_again(project):
    """AC-12."""
    calls = {"n": 0}

    class Forgetful(TriageWorker):
        def call(self, prompt, schema, **kw):
            result = super().call(prompt, schema, **kw)
            calls["n"] += 1
            if calls["n"] == 1:
                result.output["decisions"].pop()
            return result

    summary = run_triage(project, Forgetful())
    assert calls["n"] == 2 and summary.completed == 1 and undecided(project) == []
    (unit,) = units(project)
    assert unit.attempts == 2 and unit.state == DONE


def test_batch_that_keeps_failing_is_split_in_half(tmp_path):
    """REV-15와 같은 방식: 거듭 실패한 묶음은 더 작게 나누어 다시 시도한다."""
    with make_project(tmp_path, "[triage]\nmax_attempts = 2\n[worker]\nconcurrency = 1\n") as p:
        worker = TriageWorker(fail=2)
        summary = run_triage(p, worker)
        (failed,) = units(p)
        assert failed.state == FAILED and summary.failed == [failed.id]
        assert names(undecided(p)) == CANDIDATES and len(worker.prompts) == 2
        assert decisions(p) == {
            "usr/sbin/httpd.bak": ("제외", BY_RULE)
        }  # 부분 결과는 반영하지 않는다

        summary = run_triage(p, worker)
        states = sorted(u.state for u in units(p))
        assert states == [DONE, DONE, DONE, RETIRED]
        sizes = sorted(len(u.payload["files"]) for u in units(p) if u.state == DONE)
        assert sizes == [1, 2, 2] and summary.completed == 3
        assert undecided(p) == []


def test_file_that_cannot_be_decided_is_left_for_the_user(tmp_path):
    files = {"rootfs/usr/sbin/httpd": HTTPD}
    with make_project(tmp_path, "[triage]\nmax_attempts = 1\n", files) as p:
        worker = TriageWorker(fail=99)
        run_triage(p, worker)
        run_triage(p, worker)
        summary = run_triage(p, worker)
        # 파일 하나짜리 묶음이 실패하면 더 나눌 수 없다. 같은 작업을 끝없이 되풀이하지 않는다.
        assert len(worker.prompts) == 1 and summary.pending == 0
        assert names(undecided(p)) == ["usr/sbin/httpd"]
        assert file_row(p, "usr/sbin/httpd")["scope"] is None  # 스스로 빼지 않는다 (P-9)
        override(p, "httpd", "검토", "직접 본다")
        assert undecided(p) == []


def test_each_undecided_file_is_in_exactly_one_open_batch_after_a_split(tmp_path):
    """나눈 묶음의 파일을 다른 묶음에 또 넣으면 같은 파일을 두 번 묻게 된다."""
    config = "[triage]\nbatch_size = 2\nmax_attempts = 1\n[worker]\nconcurrency = 1\n"
    files = {f"rootfs/usr/sbin/{name}": make_elf(tail=name.encode()) for name in "abcd"}
    p = make_project(tmp_path, config + '[scope]\nown_files = ["a"]\n', files)

    class FailsOnC(TriageWorker):
        def call(self, prompt, schema, **kw):
            if any(row["path"].endswith("/c") for row in self.rows(prompt)):
                self.fail = 1
            return super().call(prompt, schema, **kw)

    run_triage(p, FailsOnC())  # [b, c]는 실패하고 [d]는 끝난다
    assert names(undecided(p)) == ["usr/sbin/b", "usr/sbin/c"]
    p = reopen(p, config)  # 패턴을 빼면 a가 후보로 돌아온다
    with p:
        run_triage(p, None)
        open_files = [path for u in units(p, PENDING) for path in u.payload["files"]]
        assert sorted(open_files) == sorted(e.container_path for e in undecided(p))


def test_decisions_made_meanwhile_are_not_overwritten(project):
    """워커가 답하는 사이에 사용자가 정한 파일은 워커의 답으로 덮지 않는다."""
    candidates = prefilter(project, TriageSummary())
    paths = [e.container_path for e in candidates]
    override(project, "passwd", "제외", "볼 필요 없다")
    parsed = validate(paths, answer(paths))[1]
    triage.apply(project, paths, parsed, "s-1")
    found = decisions(project)
    assert found["etc/passwd"] == ("제외", BY_USER)
    assert found["usr/sbin/httpd"] == ("검토", BY_WORKER)


# ---------------------------------------------------------------- 사용자 확인과 재정의 (SCP-08)


def test_user_can_overrule_the_selection_either_way(project):
    run_triage(project, TriageWorker())
    changed = override(project, "busybox", "검토", "벤더가 고친 것으로 안다")
    assert changed == [inner(project, "bin/busybox")]
    assert file_row(project, "bin/busybox")["scope"] is None
    assert decisions(project)["bin/busybox"] == ("검토", BY_USER)
    info = project.store.file_infos()[inner(project, "bin/busybox")]["triage"]
    assert info["reason"] == "벤더가 고친 것으로 안다"

    assert override(project, "*/www/*", "제외") == [inner(project, "www/app.js")]
    row = file_row(project, "www/app.js")
    assert (row["scope"], row["reason"]) == (Scope.EXCLUDED, "선정 제외: 사용자가 정함")
    assert override(project, "*/www/*", "제외") == []  # 같은 결정을 다시 내도 달라지는 것이 없다
    # 검토할 수 없는 유형은 패턴에 맞아도 고르지 못한다. APK는 이 도구의 범위가 아니다.
    assert override(project, "*.apk", "검토") == []
    assert override(project, "*.png", "검토") == []
    assert file_row(project, "Vendor.apk")["reason"].startswith("APK.")
    events = project.store.query("SELECT data FROM events WHERE kind = 'scope_override'")
    assert len(events) == 5  # SCP-07: 이력을 남긴다


def test_user_decision_survives_patterns_and_later_runs(tmp_path):
    p = make_project(tmp_path)
    run_triage(p, TriageWorker())
    override(p, "busybox", "검토")
    p = reopen(p, '[scope]\nthird_party_files = ["busybox"]\n')
    with p:
        identify(p)
        summary = run_triage(p, TriageWorker())
        assert decisions(p)["bin/busybox"] == ("검토", BY_USER)  # 명령으로 고친 것이 우선이다
        assert summary.by_config == 0 and summary.candidates == 0


def test_selection_is_confirmed_by_the_user_before_anything_else(project):
    """파일 단위 선정은 사용자가 확인한 뒤에야 확정된다."""
    summary = run_triage(project, TriageWorker())
    key, draft = confirmation_request(project, summary)
    assert key == draft.dedupe_key and key.startswith(SELECTION_PREFIX)
    assert draft.type is RequestType.DECISION and draft.options == [OPTION_PROCEED, OPTION_EDIT]
    assert (summary.selected, summary.excluded) == (4, 2)
    assert "검토할 파일로 4개" in draft.reason and "2개를 뺐다" in draft.reason
    assert "fw.zip.d/rootfs/usr/sbin/httpd (elf" in draft.reason
    assert "fbi scope demo" in draft.todo and "--exclude" in draft.todo

    # 선정이 달라지면 확인도 다시 받아야 한다. 같으면 같은 요청이다.
    assert confirmation_request(project, TriageSummary())[0] == key
    override(project, "passwd", "제외")
    changed, _ = confirmation_request(project, TriageSummary())
    assert changed != key
    assert selection_digest(selection(project)) == changed[len(SELECTION_PREFIX) :]


def test_long_selection_is_summarised_in_the_request(tmp_path):
    files = {
        f"rootfs/etc/conf.d/{n:03d}.conf": f"option {n}\n" for n in range(triage.LISTING_LIMIT + 5)
    }
    with make_project(tmp_path, files=files) as p:
        summary = run_triage(p, TriageWorker())
        _, draft = confirmation_request(p, summary)
        assert f"검토할 파일로 {triage.LISTING_LIMIT + 5}개" in draft.reason
        assert "(그 밖에 5개)" in draft.reason
        assert draft.reason.count(".conf (properties") == triage.LISTING_LIMIT
