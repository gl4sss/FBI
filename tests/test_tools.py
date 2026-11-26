"""T0-09 도구 점검기 (REQ-03, REQ-04, REQ-06, AC-05)."""

from __future__ import annotations

import pytest

from fbi.config import Config, ToolsConfig
from fbi.orchestrator.queue import BLOCKED
from fbi.userreq.requests import OPTION_EXEMPT, OPTION_FALLBACK, OPTION_RETRY
from fbi.userreq.tools import (
    TOOL_BINWALK,
    TOOL_CODEX,
    TOOL_GHIDRA,
    TOOL_IDA,
    TOOL_OBJDUMP,
    TOOL_UNSQUASHFS,
    CommandResult,
    ToolChecker,
    ToolState,
    request_tool,
)
from helpers import work_units


def checker(config=None, *, which=None, run=None, connect=None) -> ToolChecker:
    return ToolChecker(
        config or Config(),
        which=which or (lambda name: f"/usr/bin/{name}"),
        run=run or (lambda args: CommandResult(0, "3.1.0")),
        connect=connect or (lambda host, port: None),
    )


def missing_ida(tmp_path) -> ToolChecker:
    """IDA의 설치 폴더가 없는 설정. 이 기기에 IDA가 있든 없든 결과가 같다."""
    return checker(Config(tools=ToolsConfig(ida_dir=str(tmp_path / "no-ida"))))


def test_available_command_reports_its_version():
    status = checker().check(TOOL_BINWALK)
    assert status.available and status.detail == "3.1.0"


def test_command_is_run_from_the_configured_path(tmp_path):
    tool = tmp_path / "binwalk"
    tool.write_text("#!/bin/sh\n")
    seen = []

    def run(args):
        seen.append(args)
        return CommandResult(0, "binwalk 3.1.0")

    config = Config(tools=ToolsConfig(binwalk=str(tool)))
    assert checker(config, which=lambda name: None, run=run).check(TOOL_BINWALK).available
    assert seen == [[str(tool), "--version"]]
    gone = Config(tools=ToolsConfig(binwalk=str(tmp_path / "nope")))
    assert checker(gone).check(TOOL_BINWALK).state is ToolState.NOT_CONFIGURED


def test_missing_command_is_not_configured():
    """REQ-04: 설정되지 않은 경우."""
    status = checker(which=lambda name: None).check(TOOL_CODEX)
    assert status.state is ToolState.NOT_CONFIGURED


def test_failing_command_is_a_connection_failure_with_the_output_as_is():
    """REQ-04: 연결 실패 시 오류 내용을 그대로 보여야 한다."""
    message = "Error: not logged in"
    status = checker(run=lambda args: CommandResult(1, message)).check(TOOL_CODEX)
    assert status.state is ToolState.CONNECTION_FAILED
    assert status.detail == message


def test_unsquashfs_prints_its_version_and_still_exits_nonzero():
    """unsquashfs는 판본을 알려 주고도 0이 아닌 값으로 끝난다. 그것은 실패가 아니다."""
    text = "unsquashfs version 4.6.1 (2023/03/25)\ncopyright (C) 2023 Phillip Lougher"
    status = checker(run=lambda args: CommandResult(1, text)).check(TOOL_UNSQUASHFS)
    assert status.available and status.detail == "unsquashfs version 4.6.1 (2023/03/25)"


def test_ida_needs_its_install_folder(tmp_path):
    status = missing_ida(tmp_path).check(TOOL_IDA)
    assert status.state is ToolState.NOT_CONFIGURED and "libidalib.dylib" in status.detail
    folder = tmp_path / "ida"
    folder.mkdir()
    (folder / "libidalib.dylib").write_bytes(b"")
    config = Config(tools=ToolsConfig(ida_dir=str(folder)))
    status = checker(config).check(TOOL_IDA)
    assert status.available and status.detail == str(folder)


def test_ghidra_and_objdump_need_a_path_that_exists(tmp_path):
    for tool, setting in ((TOOL_GHIDRA, "ghidra_headless"), (TOOL_OBJDUMP, "objdump")):
        path = tmp_path / setting
        config = Config(tools=ToolsConfig(**{setting: str(path)}))
        assert checker(config).check(tool).state is ToolState.NOT_CONFIGURED
        path.write_text("#!/bin/sh\n")
        assert checker(config).check(tool).available


def test_check_all_covers_every_tool_of_the_pipeline(tmp_path):
    names = [status.name for status in missing_ida(tmp_path).check_all()]
    assert names == [
        TOOL_BINWALK,
        TOOL_UNSQUASHFS,
        TOOL_CODEX,
        TOOL_IDA,
        TOOL_GHIDRA,
        TOOL_OBJDUMP,
    ]
    with pytest.raises(ValueError):
        checker().check("jadx")


def test_unavailable_tool_becomes_a_request_and_nothing_else_changes(queue, requests, tmp_path):
    """AC-05: 요청이 생성되고, 응답 전에는 대체 도구로 전환되거나 면제되지 않는다."""
    queue.plan(work_units(1))
    status = missing_ida(tmp_path).check(TOOL_IDA)

    request = request_tool(
        requests,
        status,
        purpose="네이티브 바이너리 추출",
        affected_units=["U-000001"],
        affected_work_units=["S2-000001"],
        fallback="ghidra",
    )

    assert request.blocking and request.response is None
    assert request.options == [OPTION_RETRY, OPTION_FALLBACK, OPTION_EXEMPT]  # REQ-06
    assert "ida" in request.reason and "ghidra" in request.todo
    assert request.error_text == status.detail
    assert queue.get("S2-000001").state == BLOCKED
    assert [r.id for r in requests.pending(blocking_only=True)] == [request.id]


def test_fallback_is_offered_only_when_there_is_one(requests):
    status = checker(which=lambda name: None).check(TOOL_BINWALK)
    request = request_tool(requests, status, purpose="펌웨어 풀기")
    assert request.options == [OPTION_RETRY, OPTION_EXEMPT]


def test_repeated_checks_do_not_pile_up_requests(requests, tmp_path):
    status = missing_ida(tmp_path).check(TOOL_IDA)
    first = request_tool(requests, status, purpose="추출", affected_units=["U-000001"])
    second = request_tool(requests, status, purpose="추출", affected_units=["U-000002"])
    assert first.id == second.id
    assert second.affected_units == ["U-000001", "U-000002"]


def test_no_request_for_an_available_tool(requests):
    with pytest.raises(ValueError):
        request_tool(requests, checker().check(TOOL_BINWALK), purpose="펌웨어 풀기")
