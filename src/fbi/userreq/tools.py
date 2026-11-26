"""외부 도구의 가용성 점검 (REQ-03, REQ-04).

설정되지 않은 경우와, 설정되었으나 연결에 실패한 경우를 구분한다.
연결에 실패하면 오류 내용을 고치지 않고 그대로 요청에 담는다.
"""

from __future__ import annotations

import shutil
import socket
import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from fbi.config import Config
from fbi.models.records import RequestType, UserRequest
from fbi.userreq.requests import (
    OPTION_EXEMPT,
    OPTION_FALLBACK,
    OPTION_RETRY,
    RequestService,
)


class ToolState(StrEnum):
    AVAILABLE = "사용 가능"
    NOT_CONFIGURED = "설정되지 않음"
    CONNECTION_FAILED = "연결 실패"


@dataclass(frozen=True)
class ToolStatus:
    name: str
    state: ToolState
    detail: str = ""

    @property
    def available(self) -> bool:
        return self.state is ToolState.AVAILABLE


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    output: str


def _run_command(args: list[str]) -> CommandResult:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=60, check=False)
    return CommandResult(proc.returncode, (proc.stdout + proc.stderr).strip())


def _connect(host: str, port: int) -> None:
    with socket.create_connection((host, port), timeout=5):
        pass


TOOL_BINWALK = "binwalk"
TOOL_UNSQUASHFS = "unsquashfs"
TOOL_CODEX = "codex"
TOOL_IDA = "ida"
TOOL_GHIDRA = "ghidra"
TOOL_OBJDUMP = "objdump"

# 이름 → (설정에서 경로를 적는 항목, 판본을 묻는 인자).
_COMMANDS = {
    TOOL_BINWALK: ("binwalk", ["--version"]),
    TOOL_UNSQUASHFS: ("unsquashfs", ["-version"]),
    TOOL_CODEX: (None, ["--version"]),
}


class ToolChecker:
    """`which`, `run`은 시험에서 바꿔 끼울 수 있다."""

    def __init__(
        self,
        config: Config,
        *,
        which: Callable[[str], str | None] = shutil.which,
        run: Callable[[list[str]], CommandResult] = _run_command,
        connect: Callable[[str, int], None] = _connect,
    ) -> None:
        self.config = config
        self._which = which
        self._run = run
        self._connect = connect

    def check(self, name: str) -> ToolStatus:
        if name in _COMMANDS:
            return self._check_command(name)
        if name == TOOL_IDA:
            return self._check_ida()
        if name == TOOL_GHIDRA:
            return self._check_ghidra()
        if name == TOOL_OBJDUMP:
            return self._check_objdump()
        raise ValueError(f"알 수 없는 도구이다: {name}")

    def check_all(self, names: Iterable[str] | None = None) -> list[ToolStatus]:
        names = names or [
            TOOL_BINWALK,
            TOOL_UNSQUASHFS,
            TOOL_CODEX,
            TOOL_IDA,
            TOOL_GHIDRA,
            TOOL_OBJDUMP,
        ]
        return [self.check(name) for name in names]

    def _check_command(self, name: str) -> ToolStatus:
        setting, arguments = _COMMANDS[name]
        configured = getattr(self.config.tools, setting) if setting else None
        executable = configured or self._which(name)
        if executable is None or (configured and not Path(configured).is_file()):
            return ToolStatus(name, ToolState.NOT_CONFIGURED, f"`{name}` 명령을 찾을 수 없다")
        try:
            result = self._run([executable, *arguments])
        except (OSError, subprocess.SubprocessError) as exc:
            return ToolStatus(name, ToolState.CONNECTION_FAILED, f"{type(exc).__name__}: {exc}")
        first_line = result.output.splitlines()[0] if result.output else ""
        # unsquashfs는 판본을 알려 주고도 0이 아닌 값으로 끝난다. 그 밖의 도구는 실패로 본다.
        tolerated = name == TOOL_UNSQUASHFS and bool(first_line)
        if result.returncode != 0 and not tolerated:
            return ToolStatus(name, ToolState.CONNECTION_FAILED, result.output)
        return ToolStatus(name, ToolState.AVAILABLE, first_line)

    def _check_ida(self) -> ToolStatus:
        from fbi.extract.native import find_ida_dir

        found = find_ida_dir(self.config.tools.ida_dir)
        if found is None:
            where = self.config.tools.ida_dir or "/Applications/IDA*.app"
            return ToolStatus(
                TOOL_IDA,
                ToolState.NOT_CONFIGURED,
                f"IDA의 설치 폴더(libidalib.dylib)를 찾을 수 없다: {where}",
            )
        return ToolStatus(TOOL_IDA, ToolState.AVAILABLE, str(found))

    def _check_ghidra(self) -> ToolStatus:
        from fbi.extract.native import find_ghidra_headless

        found = find_ghidra_headless(self.config.tools.ghidra_headless)
        if found is None:
            return ToolStatus(
                TOOL_GHIDRA,
                ToolState.NOT_CONFIGURED,
                "analyzeHeadless를 찾을 수 없다. 설정의 tools.ghidra_headless에 경로를 적는다",
            )
        return ToolStatus(TOOL_GHIDRA, ToolState.AVAILABLE, str(found))

    def _check_objdump(self) -> ToolStatus:
        from fbi.extract.native import find_objdump

        found = find_objdump(self.config.tools.objdump)
        if found is None:
            return ToolStatus(
                TOOL_OBJDUMP,
                ToolState.NOT_CONFIGURED,
                "llvm-objdump 또는 objdump를 찾을 수 없다. 설정의 tools.objdump에 경로를 적는다",
            )
        return ToolStatus(TOOL_OBJDUMP, ToolState.AVAILABLE, str(found))


def request_tool(
    requests: RequestService,
    status: ToolStatus,
    *,
    purpose: str,
    affected_units: Iterable[str] = (),
    affected_work_units: Iterable[str] = (),
    fallback: str | None = None,
    standing_choice: str | None = None,
) -> UserRequest:
    """사용할 수 없는 도구에 대해 도구 연결 요청을 만든다 (REQ-05, REQ-06).

    `fallback`은 대체 도구의 이름이다. 대체 도구가 있을 때만 그 선택지를 낸다.
    대체 도구로의 전환은 여기서 일어나지 않는다. 호출한 쪽이 응답을 보고 결정한다.
    """
    if status.available:
        raise ValueError(f"사용할 수 있는 도구에는 요청을 만들지 않는다: {status.name}")
    affected_units = list(affected_units)
    affected_work_units = list(affected_work_units)
    options = [OPTION_RETRY]
    if fallback is not None:
        options.append(OPTION_FALLBACK)
    options.append(OPTION_EXEMPT)

    if status.state is ToolState.NOT_CONFIGURED:
        todo = f"{status.name}를 설치하거나 설정한 뒤 `{OPTION_RETRY}`를 고른다."
    else:
        todo = f"{status.name}의 연결 상태를 확인한 뒤 `{OPTION_RETRY}`를 고른다."
    if fallback is not None:
        todo += f" 대체 도구는 {fallback}이다."

    scope = (
        f"검토 단위 {len(affected_units)}개, 작업 단위 {len(affected_work_units)}개가 막혀 있다."
    )
    return requests.create(
        type=RequestType.TOOL,
        reason=f"{purpose}에 {status.name}가 필요한데 상태가 `{status.state}`이다. {scope}",
        todo=todo,
        options=options,
        affected_units=affected_units,
        affected_work_units=affected_work_units,
        error_text=status.detail or None,
        dedupe_key=f"tool:{status.name}",
        standing_choice=standing_choice,
    )
