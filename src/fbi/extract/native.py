"""네이티브 바이너리 추출 (EXT-05, EVD-03).

범위 선정에서 `검토`로 정해진 ELF를 함수 단위의 의사코드로 바꾼다. 도구는 설정의 순서대로
쓴다. 기본은 IDA, Ghidra, 역어셈블리(objdump)이다.

- IDA와 Ghidra는 화면 없이, 네트워크를 막고 돌린다. 함수마다 의사코드와 가상 주소,
  파일 오프셋, 크기를 얻는다. 디컴파일에 실패한 함수는 그 함수만 디스어셈블리로 싣는다.
- 앞 순위의 도구가 그 아키텍처를 디컴파일하지 못하면 다음 도구로 넘어간다. 넘어가기 전에
  사용자에게 묻는다 (REQ-07). 설정으로 묻지 않고 넘어가게 할 수 있다.
- 어느 도구도 의사코드를 내지 못하면 역어셈블리를 저수준 표현으로 검토한다.

디컴파일에는 시간이 오래 걸리므로 바이너리 단위로 결과를 보관해 이어서 처리한다.
"""

from __future__ import annotations

import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from importlib import resources
from pathlib import Path, PurePosixPath

from fbi.extract.base import (
    EXTRACTED_DIR,
    Artifact,
    ExtractContext,
    ExtractionResult,
    FileEntry,
    RequestDraft,
    UnitDraft,
    write_artifact,
)
from fbi.extract.elf import ElfInfo, read_elf
from fbi.extract.filetypes import FileType
from fbi.extract.sandbox import network_block_available, no_network
from fbi.models.records import (
    CodeKind,
    ExclusionReason,
    NativeLocation,
    RequestType,
    Scope,
    UnitKind,
)
from fbi.userreq.requests import OPTION_EXEMPT, OPTION_FALLBACK, OPTION_RETRY

NATIVE_DIR = f"{EXTRACTED_DIR}/native"
BACKEND_IDA = "ida"
BACKEND_GHIDRA = "ghidra"
BACKEND_OBJDUMP = "objdump"
BACKEND_LABELS = {BACKEND_IDA: "IDA", BACKEND_GHIDRA: "Ghidra", BACKEND_OBJDUMP: "objdump"}

# 의사코드 파일 하나의 최대 줄 수. 함수 경계에서만 나눈다.
SHARD_MAX_LINES = 5000
# 기호가 없는 역어셈블리를 단위로 끊는 줄 수.
DISASM_BLOCK_LINES = 200

_OBJDUMP_LABEL = re.compile(r"^([0-9a-fA-F]+) <([^>]+)>:\s*$")
_OBJDUMP_INSN = re.compile(r"^\s*([0-9a-fA-F]+):\s")


class BackendError(RuntimeError):
    """도구가 이 바이너리를 처리하지 못했다."""


@dataclass
class NativeBuild:
    files: dict[str, str]
    units: list[UnitDraft]
    functions: int = 0
    imports: int = 0
    failed: int = 0


# ---------------------------------------------------------------- 단위 만들기


def build_native_units(
    records: list[dict],
    bundle_dir: str,
    container_path: str,
    library_path: str,
    *,
    code_kind: CodeKind = CodeKind.NATIVE,
) -> NativeBuild:
    """도구가 낸 함수 기록을 의사코드 파일과 검토 단위로 바꾼다.

    함수마다 머리 주석 한 줄을 붙여 한 파일에 이어 쓰고, 파일이 너무 길어지면 함수 경계에서
    다음 파일로 넘어간다. 파일에 본문이 없는 함수(가져오기 항목)는 단위로 만들지 않는다.
    """
    build = NativeBuild(files={}, units=[])
    lines: list[str] = []
    part = 1
    suffix = "c" if code_kind is CodeKind.NATIVE else "asm"

    def path_of(number: int) -> str:
        return f"{bundle_dir}/part-{number:04d}.{suffix}"

    def flush() -> None:
        nonlocal lines, part
        if lines:
            build.files[path_of(part)] = "\n".join(lines) + "\n"
            part += 1
            lines = []

    for record in records:
        if record["file_offset"] < 0:
            build.imports += 1
            continue
        body = (record.get("code") or "").strip("\n").split("\n")
        name = record.get("full_name") or record["name"]
        block = [
            f"// ==== {name} | va {record['va']:#x} | "
            f"file offset {record['file_offset']:#x} | size {record['size']} ===="
        ]
        if record.get("signature"):
            block.append(f"// 시그니처: {record['signature']}")
        if record.get("error") and code_kind is CodeKind.NATIVE:
            build.failed += 1
            block.append(f"// 디컴파일 실패: {record['error']}. 아래는 디스어셈블리이다.")
        block += body
        if lines and len(lines) + len(block) > SHARD_MAX_LINES:
            flush()
        start = len(lines) + 1
        lines += block
        build.units.append(
            UnitDraft(
                kind=UnitKind.NATIVE_FUNCTION,
                code_kind=code_kind,
                bundle_path=path_of(part),
                line_start=start,
                line_end=len(lines),
                symbol=f"{name}@{record['va']:#x}",
                container_path=container_path,
                line_count=len(block),
                native=NativeLocation(
                    library=library_path,
                    virtual_address=record["va"],
                    file_offset=record["file_offset"],
                ),
            )
        )
        lines.append("")
        build.functions += 1
    flush()
    return build


def read_export(path: Path) -> tuple[dict, list[dict]]:
    with open(path, encoding="utf-8") as handle:
        header = json.loads(handle.readline())
        return header, [json.loads(line) for line in handle if line.strip()]


# ---------------------------------------------------------------- 도구 찾기


def find_ida_dir(configured: str | None) -> Path | None:
    candidates = (
        [configured]
        if configured
        else sorted(glob.glob("/Applications/IDA*.app/Contents/MacOS"), reverse=True)
    )
    for candidate in candidates:
        if candidate and (Path(candidate) / "libidalib.dylib").is_file():
            return Path(candidate)
    return None


def find_ghidra_headless(configured: str | None) -> Path | None:
    candidates = [configured] if configured else [
        shutil.which("analyzeHeadless"),
        "/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless",
        "/usr/local/opt/ghidra/libexec/support/analyzeHeadless",
    ]  # fmt: skip
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return Path(candidate)
    return None


def find_objdump(configured: str | None) -> Path | None:
    candidates = [configured] if configured else [
        shutil.which("llvm-objdump"),
        "/opt/homebrew/opt/llvm/bin/llvm-objdump",
        "/usr/local/opt/llvm/bin/llvm-objdump",
        shutil.which("objdump"),
    ]  # fmt: skip
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return Path(candidate)
    return None


def backend_problem(backend: str, ctx: ExtractContext) -> str | None:
    """도구를 쓸 수 없으면 그 까닭을 돌려준다."""
    tools = ctx.config.tools
    if backend in (BACKEND_IDA, BACKEND_GHIDRA) and not network_block_available():
        return "외부 도구의 네트워크를 막을 방법이 없다 (macOS의 sandbox-exec 필요)"
    if backend == BACKEND_IDA and find_ida_dir(tools.ida_dir) is None:
        return "IDA의 설치 폴더(libidalib.dylib)를 찾을 수 없다. 설정의 tools.ida_dir을 확인한다"
    if backend == BACKEND_GHIDRA and find_ghidra_headless(tools.ghidra_headless) is None:
        return "Ghidra의 analyzeHeadless를 찾을 수 없다. 설정의 tools.ghidra_headless를 확인한다"
    if backend == BACKEND_OBJDUMP and find_objdump(tools.objdump) is None:
        return "llvm-objdump 또는 objdump를 찾을 수 없다. 설정의 tools.objdump를 확인한다"
    return None


# ---------------------------------------------------------------- 도구 실행


def _work_dir(ctx: ExtractContext, entry: FileEntry) -> Path:
    work = ctx.cache_dir / "native-work" / entry.sha256[:16]
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    return work


def _tail(proc: subprocess.CompletedProcess) -> str:
    return "\n".join((proc.stdout + proc.stderr).strip().splitlines()[-12:])


def run_ida_export(ctx: ExtractContext, entry: FileEntry, output: Path) -> None:
    """바이너리 하나를 IDA로 분석해 함수 기록을 쓴다. 네트워크는 막고 실행한다."""
    ida_dir = find_ida_dir(ctx.config.tools.ida_dir)
    work = _work_dir(ctx, entry)
    try:
        copy = work / (PurePosixPath(entry.inner_path).name or "binary")
        shutil.copyfile(ctx.local(entry.bundle_path), copy)
        partial = work / "export.jsonl"
        script = resources.files("fbi.resources.ida").joinpath("export_functions.py")
        with resources.as_file(script) as script_path:
            command = no_network([sys.executable, str(script_path), str(copy), str(partial)])
            try:
                proc = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    check=False,
                    timeout=ctx.config.tools.native_timeout_seconds,
                    env={**os.environ, "IDADIR": str(ida_dir)},
                )
            except subprocess.TimeoutExpired as exc:
                raise BackendError("IDA가 시간 제한을 넘었다") from exc
        if proc.returncode != 0 or not partial.is_file():
            raise BackendError(
                f"IDA가 처리하지 못했다 (종료 코드 {proc.returncode}):\n{_tail(proc)}"
            )
        output.parent.mkdir(parents=True, exist_ok=True)
        os.replace(partial, output)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def run_ghidra_export(ctx: ExtractContext, entry: FileEntry, output: Path) -> None:
    """바이너리 하나를 Ghidra로 분석해 함수 기록을 쓴다. 네트워크는 막고 실행한다."""
    headless = find_ghidra_headless(ctx.config.tools.ghidra_headless)
    work = _work_dir(ctx, entry)
    project_dir: Path | None = None
    try:
        copy = work / (PurePosixPath(entry.inner_path).name or "binary")
        shutil.copyfile(ctx.local(entry.bundle_path), copy)
        partial = work / "export.jsonl"
        # Ghidra는 점으로 시작하는 폴더가 낀 경로를 프로젝트 위치로 받지 않는다.
        project_dir = Path(tempfile.mkdtemp(prefix="fbi-ghidra-"))
        script = resources.files("fbi.resources.ghidra").joinpath("FbiExportFunctions.java")
        with resources.as_file(script) as script_path:
            command = no_network(
                [
                    str(headless), str(project_dir), "fbi", "-import", str(copy),
                    "-scriptPath", str(script_path.parent),
                    "-postScript", script_path.name, str(partial), "-deleteProject",
                ]
            )  # fmt: skip
            try:
                proc = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    check=False,
                    timeout=ctx.config.tools.native_timeout_seconds,
                )
            except subprocess.TimeoutExpired as exc:
                raise BackendError("Ghidra가 시간 제한을 넘었다") from exc
        if not partial.is_file() or partial.stat().st_size == 0:
            raise BackendError(
                f"Ghidra가 처리하지 못했다 (종료 코드 {proc.returncode}):\n{_tail(proc)}"
            )
        output.parent.mkdir(parents=True, exist_ok=True)
        os.replace(partial, output)
    finally:
        shutil.rmtree(work, ignore_errors=True)
        if project_dir is not None:
            shutil.rmtree(project_dir, ignore_errors=True)


def load_map(path: Path) -> list[tuple[int, int, int]]:
    """ELF의 적재 구간: (가상 주소, 파일 오프셋, 파일에서의 크기)."""
    import struct

    data = Path(path).read_bytes()
    if len(data) < 52 or data[:4] != b"\x7fELF" or data[5] not in (1, 2):
        return []
    e = ">" if data[5] == 2 else "<"
    try:
        if data[4] == 2:
            phoff = struct.unpack_from(e + "Q", data, 0x20)[0]
            phentsize, phnum = struct.unpack_from(e + "HH", data, 0x36)
        else:
            phoff = struct.unpack_from(e + "I", data, 0x1C)[0]
            phentsize, phnum = struct.unpack_from(e + "HH", data, 0x2A)
        segments = []
        for index in range(phnum):
            at = phoff + index * phentsize
            if struct.unpack_from(e + "I", data, at)[0] != 1:  # PT_LOAD
                continue
            if data[4] == 2:
                offset, vaddr, _paddr, filesz = struct.unpack_from(e + "QQQQ", data, at + 8)
            else:
                offset, vaddr, _paddr, filesz = struct.unpack_from(e + "IIII", data, at + 4)
            segments.append((vaddr, offset, filesz))
        return segments
    except struct.error:
        return []


def parse_objdump(text: str, segments: list[tuple[int, int, int]]) -> list[dict]:
    """objdump의 역어셈블리를 함수 기록으로 끊는다. 기호가 없으면 일정한 줄 수로 끊는다."""

    def offset_of(va: int) -> int:
        for vaddr, offset, filesz in segments:
            if vaddr <= va < vaddr + filesz:
                return offset + (va - vaddr)
        return 0

    records: list[dict] = []
    current: dict | None = None

    def close() -> None:
        nonlocal current
        if current and current["lines"]:
            current["code"] = "\n".join(current.pop("lines"))
            records.append(current)
        current = None

    def open_block(name: str, va: int) -> None:
        nonlocal current
        close()
        current = {"name": name, "va": va, "file_offset": offset_of(va), "size": 0, "lines": []}

    for line in text.splitlines():
        label = _OBJDUMP_LABEL.match(line)
        if label:
            open_block(label.group(2), int(label.group(1), 16))
            continue
        insn = _OBJDUMP_INSN.match(line)
        if not insn:
            continue
        va = int(insn.group(1), 16)
        if current is None or len(current["lines"]) >= DISASM_BLOCK_LINES:
            base = current["name"].split("+", 1)[0] if current else "block"
            open_block(f"{base}+{va:#x}" if current else f"block_{va:x}", va)
        current["lines"].append(line.rstrip())
        current["size"] = va - current["va"] + 4
    close()
    return records


def run_objdump_export(ctx: ExtractContext, entry: FileEntry, output: Path) -> None:
    """역어셈블리만 얻는다. 디컴파일러가 없는 아키텍처의 마지막 수단이다."""
    tool = find_objdump(ctx.config.tools.objdump)
    source = ctx.local(entry.bundle_path)
    command = [str(tool), "-d", "--no-show-raw-insn", str(source)]
    if network_block_available():
        command = no_network(command)
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
            timeout=ctx.config.tools.native_timeout_seconds,
        )
    except subprocess.TimeoutExpired as exc:
        raise BackendError("objdump가 시간 제한을 넘었다") from exc
    records = parse_objdump(proc.stdout, load_map(source))
    if proc.returncode != 0 or not records:
        raise BackendError(f"objdump가 역어셈블리를 내지 못했다:\n{_tail(proc)}")
    version = subprocess.run([str(tool), "--version"], capture_output=True, text=True, check=False)
    header = {
        "backend": BACKEND_OBJDUMP,
        "backend_version": (version.stdout.strip().splitlines() or ["unknown"])[0],
        "hexrays": False,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    partial = output.with_suffix(".partial")
    with open(partial, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(header, ensure_ascii=False) + "\n")
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    os.replace(partial, output)


RUNNERS = {
    BACKEND_IDA: run_ida_export,
    BACKEND_GHIDRA: run_ghidra_export,
    BACKEND_OBJDUMP: run_objdump_export,
}


# ---------------------------------------------------------------- 추출기


class NativeExtractor:
    name = "native"

    def select(self, files: list[FileEntry]) -> list[FileEntry]:
        return [f for f in files if f.file_type is FileType.ELF and f.selected]

    def run(self, ctx: ExtractContext, files: list[FileEntry]) -> ExtractionResult:
        result = ExtractionResult()
        done = 0
        for entry in sorted(files, key=lambda f: (f.size, f.container_path)):
            info = read_elf(ctx.local(entry.bundle_path))
            if self._extract(ctx, entry, info, result):
                done += 1
        result.notes.append(f"네이티브 바이너리 {len(files)}개 가운데 {done}개를 단위로 나눔")
        return result

    # 도구를 차례로 써 본다. 참을 돌려주면 단위가 만들어진 것이다.
    def _extract(
        self, ctx: ExtractContext, entry: FileEntry, info: ElfInfo | None, result: ExtractionResult
    ) -> bool:
        name = PurePosixPath(entry.inner_path).name
        arch = info.arch if info else "unknown"
        backends = list(ctx.config.tools.native_backends)
        auto = ctx.config.tools.when_backend_unavailable == "fallback"
        exports = ctx.cache_dir / "native-export"
        # 앞 순위의 도구가 의사코드 없이 디스어셈블리만 낸 결과.
        # 뒤의 도구가 모두 안 되면 이것을 쓴다.
        disassembly: tuple[dict, list[dict]] | None = None
        for position, backend in enumerate(backends):
            label = BACKEND_LABELS[backend]
            has_next = position + 1 < len(backends)
            export = exports / f"{entry.sha256}.{backend}.jsonl"
            problem = None
            if not export.is_file():
                problem = backend_problem(backend, ctx)
                if problem is None:
                    started = time.monotonic()
                    print(f"[native] {name}: {label}로 처리한다", file=sys.stderr, flush=True)
                    try:
                        RUNNERS[backend](ctx, entry, export)
                    except BackendError as exc:
                        problem = str(exc)
                    else:
                        elapsed = time.monotonic() - started
                        print(
                            f"[native] {name}: 완료 ({elapsed:.0f}초)", file=sys.stderr, flush=True
                        )
            if problem is None:
                header, records = read_export(export)
                pseudocode = backend != BACKEND_OBJDUMP and bool(header.get("hexrays", True))
                if pseudocode or not has_next:
                    self._register(ctx, entry, header, records, pseudocode, result)
                    return True
                if disassembly is None:
                    disassembly = (header, records)
                problem = f"{label}에는 이 아키텍처({arch})의 디컴파일러가 없다"
            # 이 도구로는 안 된다. 다음 도구로 넘어가도 되는지 본다.
            key = f"tool:native:{backend}:{arch}"
            answer = ctx.decisions.get(key)
            if answer == OPTION_EXEMPT:
                result.file_scopes[entry.container_path] = (
                    Scope.EXCLUDED,
                    f"{ExclusionReason.EXEMPTED}: {label}로 처리하지 못해 사용자가 면제함",
                )
                return False
            if has_next and (auto or answer == OPTION_FALLBACK):
                continue
            if not has_next and disassembly is not None:
                self._register(ctx, entry, disassembly[0], disassembly[1], False, result)
                return True
            options = [OPTION_RETRY, OPTION_EXEMPT]
            todo = f"문제를 고친 뒤 `{OPTION_RETRY}`를 고르고 추출을 다시 실행한다."
            if has_next:
                following = BACKEND_LABELS[backends[position + 1]]
                options.insert(1, OPTION_FALLBACK)
                todo += f" {following}로 넘어가려면 `{OPTION_FALLBACK}`을 고른다."
            todo += f" 이 아키텍처의 바이너리를 검토하지 않으려면 `{OPTION_EXEMPT}`를 고른다."
            if not any(draft.dedupe_key == key for draft in result.requests):
                result.requests.append(
                    RequestDraft(
                        type=RequestType.TOOL,
                        reason=(
                            f"{label}로 {arch} 바이너리를 의사코드로 바꾸지 못했다 "
                            f"(예: {entry.inner_path})."
                        ),
                        todo=todo,
                        options=options,
                        dedupe_key=key,
                        error_text=problem,
                    )
                )
            return False
        return False

    def _register(
        self,
        ctx: ExtractContext,
        entry: FileEntry,
        header: dict,
        records: list[dict],
        pseudocode: bool,
        result: ExtractionResult,
    ) -> None:
        backend = header.get("backend", "unknown")
        label = BACKEND_LABELS.get(backend, backend)
        version = str(header.get("backend_version", "unknown"))
        code_kind = CodeKind.NATIVE if pseudocode else CodeKind.DISASM
        bundle_dir = f"{NATIVE_DIR}/{entry.target}/{entry.inner_path}"
        build = build_native_units(
            records, bundle_dir, entry.container_path, entry.inner_path, code_kind=code_kind
        )
        if not build.units:
            result.file_scopes[entry.container_path] = (
                Scope.EXCLUDED,
                f"{ExclusionReason.NOT_SELECTED}: {label}가 본문이 있는 함수를 찾지 못했다",
            )
            return
        for bundle_path, text in build.files.items():
            write_artifact(ctx.local(bundle_path), text.encode("utf-8"))
            result.artifacts.append(Artifact(bundle_path, backend, version))
        result.units += build.units
        if pseudocode:
            how = (
                f"{label} {version}로 의사코드를 추출함 (함수 {build.functions}개, "
                f"디컴파일 실패 {build.failed}개는 디스어셈블리로 대체)"
            )
        else:
            how = (
                f"{label} {version}의 역어셈블리를 저수준 표현으로 추출함 "
                f"(구간 {build.functions}개)"
            )
        result.file_scopes[entry.container_path] = (Scope.IN_SCOPE, how)
        result.notes.append(
            f"{entry.inner_path}: {how}, 가져오기 항목 {build.imports}개(단위 아님), "
            f"파일 {len(build.files)}개"
        )
