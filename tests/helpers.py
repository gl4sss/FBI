"""시험에서 함께 쓰는 도우미."""

from __future__ import annotations

import io
import json
import struct
import zipfile
from pathlib import Path

from fbi.models.records import (
    CodeKind,
    Location,
    NativeLocation,
    Origin,
    PrimitiveSide,
    ReviewUnit,
    UnitKind,
    sha256_text,
)
from fbi.orchestrator.queue import WorkUnit

CONTAINER = "fw.bin!/usr/sbin/httpd"
LIBRARY = "usr/sbin/httpd"


def make_unit(n: int, lines: int = 10, **overrides) -> ReviewUnit:
    """네이티브 함수 단위 하나. 다른 종류는 `code_kind`와 `kind`를 덮어써 만든다."""
    fields = dict(
        id=f"U-{n:06d}",
        kind=UnitKind.NATIVE_FUNCTION,
        code_kind=CodeKind.NATIVE,
        bundle_path=f"extracted/native/fw.bin/usr/sbin/httpd/part-{n:04d}.c",
        line_start=1,
        line_end=lines,
        symbol=f"handler_{n}@{0x1000 + n * 0x40:#x}",
        container_path=CONTAINER,
        line_count=lines,
    )
    fields.update(overrides)
    if fields["code_kind"] in (CodeKind.NATIVE, CodeKind.DISASM) and "native" not in fields:
        fields["native"] = NativeLocation(
            library=LIBRARY, virtual_address=0x1000 + n * 0x40, file_offset=0x1000 + n * 0x40
        )
    return ReviewUnit(**fields)


def make_location(snippet: str = "return input;", **overrides) -> Location:
    fields = dict(
        bundle_path="extracted/native/fw.bin/usr/sbin/httpd/part-0001.c",
        line_start=3,
        line_end=3,
        symbol="handler_1@0x1040",
        container_path=CONTAINER,
        snippet=snippet,
        snippet_sha256=sha256_text(snippet),
    )
    fields.update(overrides)
    return Location(**fields)


def finding_fields(**overrides) -> dict:
    fields = dict(
        id="F-000001",
        kind="부실 코드",
        category="입력 검증",
        location=[make_location()],
        rationale="외부 입력을 검증 없이 돌려준다.",
        precondition=PrimitiveSide(tag="기타", text="요청의 매개변수를 통제한다"),
        capability=PrimitiveSide(
            tag="셸 명령의 일부를 통제한다", text="명령 문자열에 값이 들어간다"
        ),
        verified=["입력이 그대로 반환됨"],
        unverified=[],
        origin=Origin(stage="S2", run_id="run-1"),
    )
    fields.update(overrides)
    return fields


def work_units(count: int, stage: str = "S2") -> list[WorkUnit]:
    return [
        WorkUnit(id=f"{stage}-{i:06d}", stage=stage, kind="review", payload={"n": i})
        for i in range(1, count + 1)
    ]


def make_elf(
    *,
    bits: int = 32,
    big: bool = False,
    machine: int = 0x08,
    elf_type: int = 2,
    exported: tuple[str, ...] = (),
    imported: tuple[str, ...] = (),
    needed: tuple[str, ...] = (),
    soname: str | None = None,
    stripped: bool = True,
    base: int = 0x400000,
    tail: bytes = b"",
) -> bytes:
    """분류에 쓰는 정보만 든 최소한의 ELF. 바이트 순서와 워드 크기를 고를 수 있다.

    적재 구간 하나(파일 전체, 가상 주소 `base`), 동적 기호 표, 동적 구간을 담는다.
    `tail`은 파일 끝에 붙는다. 버전 표기 같은 문자열을 넣는 데 쓴다.
    """
    e = ">" if big else "<"
    is64 = bits == 64
    ehsize, phentsize, shentsize = (64, 56, 64) if is64 else (52, 32, 40)

    names = b"\x00"
    offsets: dict[str, int] = {}
    for name in (*exported, *imported, *needed, *([soname] if soname else [])):
        if name not in offsets:
            offsets[name] = len(names)
            names += name.encode() + b"\x00"

    def symbol(name: str, defined: bool) -> bytes:
        shndx = 1 if defined else 0
        if is64:
            return struct.pack(e + "IBBHQQ", offsets[name], 0x12, 0, shndx, 0x1000, 4)
        return struct.pack(e + "IIIBBH", offsets[name], 0x1000, 4, 0x12, 0, shndx)

    symbols = b"\x00" * (24 if is64 else 16)
    symbols += b"".join(symbol(n, True) for n in exported)
    symbols += b"".join(symbol(n, False) for n in imported)
    dyn_format = e + ("qQ" if is64 else "iI")
    dynamic = b"".join(struct.pack(dyn_format, 1, offsets[n]) for n in needed)
    if soname:
        dynamic += struct.pack(dyn_format, 14, offsets[soname])
    dynamic += struct.pack(dyn_format, 0, 0)

    str_off = ehsize + phentsize
    sym_off = str_off + len(names)
    dyn_off = sym_off + len(symbols)
    shoff = dyn_off + len(dynamic)

    def section(sh_type: int, off: int, size: int, link: int, entsize: int) -> bytes:
        if is64:
            return struct.pack(e + "IIQQQQIIQQ", 0, sh_type, 0, 0, off, size, link, 0, 8, entsize)
        return struct.pack(e + "IIIIIIIIII", 0, sh_type, 0, 0, off, size, link, 0, 4, entsize)

    sections = [
        section(0, 0, 0, 0, 0),
        section(3, str_off, len(names), 0, 0),
        section(11, sym_off, len(symbols), 1, 24 if is64 else 16),
        section(6, dyn_off, len(dynamic), 1, 16 if is64 else 8),
    ]
    if not stripped:
        sections.append(section(2, sym_off, len(symbols), 1, 24 if is64 else 16))
    total = shoff + shentsize * len(sections) + len(tail)
    ident = b"\x7fELF" + bytes([2 if is64 else 1, 2 if big else 1, 1, 0]) + b"\x00" * 8
    if is64:
        header = ident + struct.pack(
            e + "HHIQQQIHHHHHH",
            elf_type, machine, 1, base, ehsize, shoff, 0,
            ehsize, phentsize, 1, shentsize, len(sections), 0,
        )  # fmt: skip
        program = struct.pack(e + "IIQQQQQQ", 1, 5, 0, base, base, total, total, 0x1000)
    else:
        header = ident + struct.pack(
            e + "HHIIIIIHHHHHH",
            elf_type, machine, 1, base, ehsize, shoff, 0,
            ehsize, phentsize, 1, shentsize, len(sections), 0,
        )  # fmt: skip
        program = struct.pack(e + "IIIIIIII", 1, 0, base, base, total, total, 5, 0x1000)
    return header + program + names + symbols + dynamic + b"".join(sections) + tail


def make_apk() -> bytes:
    """매니페스트와 DEX가 든 최소한의 APK."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00manifest")
        archive.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
    return buffer.getvalue()


def make_firmware(path: Path, files: dict[str, bytes | str]) -> Path:
    """파일들을 ZIP 하나로 묶은 가짜 펌웨어. 인벤토리는 ZIP을 스스로 풀므로 도구가 필요 없다."""
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in sorted(files.items()):
            archive.writestr(name, data.encode("utf-8") if isinstance(data, str) else data)
    return path


def inner(project, suffix: str) -> str:
    """경로가 `suffix`로 끝나는 파일의 대상 안 경로."""
    (path,) = [
        row["container_path"]
        for row in project.store.list_files()
        if row["container_path"].endswith(suffix)
    ]
    return path


class TriageWorker:
    """범위 선정 프롬프트를 읽어 결정을 내는 가짜 워커.

    `decide(row)`가 `검토` 또는 `제외`를 돌려준다. 기본은 공개 구성요소로 식별된 것만 뺀다.
    """

    def __init__(self, decide=None, fail: int = 0) -> None:
        self.decide = decide or (lambda row: "제외" if row.get("component") else "검토")
        self.fail = fail
        self.prompts: list[str] = []
        self.batches: list[list[dict]] = []
        self.options: list[dict] = []

    @staticmethod
    def rows(prompt: str) -> list[dict]:
        section = prompt.split("## 정할 파일", 1)[1]
        return [json.loads(line) for line in section.splitlines() if line.startswith("{")]

    def call(self, prompt: str, schema: dict, **options):
        from fbi.worker.codex import Usage, WorkerResult

        usage = Usage(input_tokens=500, output_tokens=50)
        if "점검용 호출" in prompt:
            return WorkerResult(ok=True, output={"ok": True}, usage=usage, seconds=0.1)
        rows = self.rows(prompt)
        self.prompts.append(prompt)
        self.batches.append(rows)
        self.options.append({"schema": schema, **options})
        if self.fail > 0:
            self.fail -= 1
            return WorkerResult(ok=False, error="응답을 읽을 수 없다", usage=usage, seconds=0.1)
        decisions = []
        for row in rows:
            choice = self.decide(row)
            decisions.append(
                {
                    "file_id": row["id"],
                    "decision": choice,
                    "category": "벤더 자체 코드" if choice == "검토" else "공개 구성요소",
                    "reason": f"{row['path']}을 {choice}로 정함",
                }
            )
        return WorkerResult(
            ok=True,
            output={"decisions": decisions},
            session_id=f"triage-{len(self.prompts)}",
            usage=usage,
            seconds=0.1,
        )
