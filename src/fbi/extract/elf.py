"""ELF 파일에서 분류에 쓸 정보만 읽는다. 도구 없이 순수 파이썬으로 처리한다."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

MACHINES = {
    0x02: "sparc",
    0x03: "x86",
    0x08: "mips",
    0x14: "powerpc",
    0x15: "powerpc64",
    0x28: "arm",
    0x2A: "superh",
    0x3E: "x86_64",
    0x5D: "arc",
    0x5E: "xtensa",
    0xA4: "hexagon",
    0xB7: "aarch64",
    0xC3: "arc",
    0xF3: "riscv",
}
_TYPES = {1: "relocatable", 2: "executable", 3: "shared", 4: "core"}
_SHT_SYMTAB = 2
_SHT_DYNAMIC = 6
_SHT_DYNSYM = 11
_STT_FUNC = 2
_DT_NEEDED = 1
_DT_SONAME = 14
_MAX_SYMBOLS = 200_000


@dataclass(frozen=True)
class ElfInfo:
    machine: str
    is_64bit: bool
    big_endian: bool = False
    elf_type: str = "unknown"
    exported_functions: tuple[str, ...] = field(default=())
    imported_functions: tuple[str, ...] = field(default=())
    needed: tuple[str, ...] = field(default=())
    soname: str | None = None
    stripped: bool = True

    @property
    def arch(self) -> str:
        """`mips-be-32`처럼 아키텍처, 바이트 순서, 워드 크기를 한데 적은 것."""
        return f"{self.machine}-{'be' if self.big_endian else 'le'}-{64 if self.is_64bit else 32}"


def _cstring(table: bytes, index: int) -> str:
    end = table.find(b"\x00", index)
    return table[index : end if end >= 0 else len(table)].decode("utf-8", errors="replace")


def read_elf(path: Path) -> ElfInfo | None:
    """ELF가 아니거나 머리를 읽을 수 없으면 None을 돌려준다."""
    data = Path(path).read_bytes()
    if len(data) < 52 or data[:4] != b"\x7fELF" or data[5] not in (1, 2):
        return None
    is_64 = data[4] == 2
    big = data[5] == 2
    e = ">" if big else "<"
    try:
        elf_type, machine = struct.unpack_from(e + "HH", data, 16)
        if is_64:
            shoff = struct.unpack_from(e + "Q", data, 0x28)[0]
            shentsize, shnum = struct.unpack_from(e + "HH", data, 0x3A)
        else:
            shoff = struct.unpack_from(e + "I", data, 0x20)[0]
            shentsize, shnum = struct.unpack_from(e + "HH", data, 0x2E)
    except struct.error:
        return None
    base = ElfInfo(
        MACHINES.get(machine, f"machine-{machine}"),
        is_64,
        big,
        _TYPES.get(elf_type, "unknown"),
    )

    def section(index: int) -> tuple[int, int, int, int, int]:
        """(유형, 오프셋, 크기, 링크, 항목 크기)."""
        at = shoff + index * shentsize
        sh_type = struct.unpack_from(e + "I", data, at + 4)[0]
        if is_64:
            offset, size = struct.unpack_from(e + "QQ", data, at + 0x18)
            link = struct.unpack_from(e + "I", data, at + 0x28)[0]
            entsize = struct.unpack_from(e + "Q", data, at + 0x38)[0]
        else:
            offset, size = struct.unpack_from(e + "II", data, at + 0x10)
            link = struct.unpack_from(e + "I", data, at + 0x18)[0]
            entsize = struct.unpack_from(e + "I", data, at + 0x24)[0]
        return sh_type, offset, size, link, entsize

    exported: set[str] = set()
    imported: set[str] = set()
    needed: list[str] = []
    soname = None
    stripped = True
    try:
        for index in range(min(shnum, 4096)):
            sh_type, offset, size, link, entsize = section(index)
            if sh_type == _SHT_SYMTAB:
                stripped = False
            if sh_type not in (_SHT_DYNSYM, _SHT_DYNAMIC) or not entsize or link >= shnum:
                continue
            _t, str_off, str_size, _l, _e = section(link)
            strtab = data[str_off : str_off + str_size]
            count = min(size // entsize, _MAX_SYMBOLS)
            for number in range(count):
                pos = offset + number * entsize
                if sh_type == _SHT_DYNAMIC:
                    tag, value = struct.unpack_from(e + ("qQ" if is_64 else "iI"), data, pos)
                    if tag == _DT_NEEDED:
                        needed.append(_cstring(strtab, value))
                    elif tag == _DT_SONAME:
                        soname = _cstring(strtab, value)
                    continue
                if is_64:
                    name_index, info, _other, shndx = struct.unpack_from(e + "IBBH", data, pos)
                else:
                    name_index = struct.unpack_from(e + "I", data, pos)[0]
                    info, _other, shndx = struct.unpack_from(e + "BBH", data, pos + 12)
                if info & 0xF != _STT_FUNC:
                    continue
                name = _cstring(strtab, name_index)
                if name:
                    (imported if shndx == 0 else exported).add(name)
    except struct.error:
        return base
    return ElfInfo(
        base.machine,
        is_64,
        big,
        base.elf_type,
        tuple(sorted(exported)),
        tuple(sorted(imported)),
        tuple(needed),
        soname,
        stripped,
    )
