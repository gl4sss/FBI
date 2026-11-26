"""S1 추출기: 선정된 파일을 검토 단위로 바꾸고, 분류·호출 그래프·펌웨어 지도를 만든다.

네이티브 도구(IDA, Ghidra, objdump)는 실행하지 않는다. 도구가 내는 함수 기록을 흉내 낸다.
"""

from __future__ import annotations

import json

import pytest

from fbi.config import CONFIG_FILENAME
from fbi.extract import native, triage
from fbi.extract.base import EXTRACTED_DIR
from fbi.extract.callgraph import assign_layers, build_call_graph, native_calls, unit_name
from fbi.extract.classify import THIRD_PARTY_JSON, classify_units, reason_of, third_party_listing
from fbi.extract.components import collect
from fbi.extract.detect import OPTION_EXCLUDE_DATA, LeftoverExtractor, entropy
from fbi.extract.fwmap import FIRMWARE_MAP_JSON, build_firmware_map
from fbi.extract.inventory import add_target, run_inventory
from fbi.extract.native import (
    BACKEND_GHIDRA,
    BACKEND_IDA,
    BACKEND_OBJDUMP,
    DISASM_BLOCK_LINES,
    SHARD_MAX_LINES,
    BackendError,
    NativeExtractor,
    build_native_units,
    load_map,
    parse_objdump,
)
from fbi.extract.pipeline import run_extraction
from fbi.extract.script import ConfigExtractor, ScriptExtractor
from fbi.models.records import (
    CodeKind,
    ExclusionReason,
    RequestType,
    Scope,
    UnitKind,
)
from fbi.orchestrator import stages
from fbi.project import create_project, open_project
from fbi.userreq.requests import (
    OPTION_EXEMPT,
    OPTION_FALLBACK,
    OPTION_RETRY,
    OPTION_SUPPLIED,
)
from helpers import inner, make_apk, make_elf, make_firmware

HTTPD = make_elf(
    big=True, imported=("system", "recv", "bind", "listen"), needed=("libshell.so",), tail=b"httpd"
)
LIBSHELL = make_elf(big=True, elf_type=3, exported=("run_cmd",), soname="libshell.so", tail=b"sh")
SYNCD = make_elf(big=True, imported=("recvfrom",), tail=b"syncd")
APP_JS = (
    "function login(user, pass) {\n"
    "  return send('/cgi-bin/login', user, pass);\n"
    "}\n"
    "\n"
    "function send(path, a, b) {\n"
    "  return new Request(path).post(a, b);\n"
    "}\n"
    "var ready = login('admin', 'admin');\n"
)
RCS = "#!/bin/sh\n# 서비스 시작\n/usr/sbin/httpd -p 80 &\ntelnetd -l /bin/sh\n"
PASSWD = (
    "root:$1$abcdefgh$0123456789abcdefghijkl:0:0:root:/root:/bin/sh\nguest::1000:1000::/:/bin/sh\n"
)
SHADOW = "admin:$6$salt$hashhashhash:19000:0:99999:7:::\n"
FILES = {
    "rootfs/usr/sbin/httpd": HTTPD,
    "rootfs/usr/sbin/syncd": SYNCD,
    "rootfs/usr/lib/libshell.so": LIBSHELL,
    "rootfs/bin/busybox": make_elf(tail=b"\x00BusyBox v1.30.1 (2020) multi-call binary\x00"),
    "rootfs/etc/init.d/rcS": RCS,
    "rootfs/etc/passwd": PASSWD + "admin:x:0:0::/:/bin/sh\n",
    "rootfs/etc/shadow": SHADOW,
    "rootfs/etc/empty.conf": "\n\n",
    "rootfs/www/app.js": APP_JS,
    "rootfs/www/index.html": "<html><body><script src=app.js></script></body></html>\n",
    "rootfs/www/logo.png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 32,
    "rootfs/system/app/Vendor.apk": make_apk(),
    "rootfs/usr/share/zoneinfo/UTC": b"TZif2" + bytes(range(1, 200)),
    "rootfs/opt/classes.dex": b"dex\n035\x00" + b"\x00" * 64,
}

# 도구가 낼 함수 기록. 이름 → (주소, 의사코드). 주소가 음수이면 가져오기 항목이다.
PSEUDOCODE = {
    "httpd": [
        ("main", 0x400100, "int main(int argc, char **argv)\n{\n  return do_ping(argv[1]);\n}"),
        (
            "do_ping",
            0x400200,
            'int __fastcall do_ping(char *host)\n{\n  snprintf(cmd, 256, "ping %s", host);\n'
            "  sub_400300(cmd);\n  return run_cmd(cmd);\n}",
        ),
        ("sub_400300", 0x400300, "void sub_400300(char *a1)\n{\n  ;\n}"),
        ("system", -1, ""),
    ],
    "libshell.so": [
        ("run_cmd", 0x1000, "int run_cmd(char *cmd)\n{\n  return system(cmd);\n}"),
        ("sub_400300", 0x1100, "void sub_400300(void)\n{\n  ;\n}"),
    ],
    "syncd": [
        ("main", 0x400100, "int main(void)\n{\n  return 0;\n}"),
    ],
}


def export_lines(name: str, *, backend: str = BACKEND_IDA, hexrays: bool = True) -> str:
    header = {"backend": backend, "backend_version": "9.2", "hexrays": hexrays}
    lines = [json.dumps(header)]
    for symbol, va, code in PSEUDOCODE[name]:
        record = {
            "name": symbol,
            "va": max(va, 0),
            "file_offset": -1 if va < 0 else va & 0xFFFF,
            "size": 32,
            "code": code if hexrays else f"{va:08X}  jr $ra\n{va + 4:08X}  nop",
            "error": None,
        }
        lines.append(json.dumps(record, ensure_ascii=False))
    return "\n".join(lines) + "\n"


class FakeTools:
    """`native.RUNNERS`와 `backend_problem`을 대신한다. 어떤 도구가 불렸는지 적어 둔다."""

    def __init__(self, monkeypatch, *, missing=(), failing=(), no_decompiler=()) -> None:
        self.missing = set(missing)
        self.failing = set(failing)
        self.no_decompiler = set(no_decompiler)
        self.calls: list[tuple[str, str]] = []
        monkeypatch.setattr(native, "backend_problem", self.problem)
        monkeypatch.setattr(
            native,
            "RUNNERS",
            {b: self.runner(b) for b in (BACKEND_IDA, BACKEND_GHIDRA, BACKEND_OBJDUMP)},
        )

    def problem(self, backend, ctx):
        return f"{backend}를 찾을 수 없다" if backend in self.missing else None

    def runner(self, backend):
        def run(ctx, entry, output):
            name = entry.inner_path.rsplit("/", 1)[-1]
            self.calls.append((backend, name))
            if backend in self.failing:
                raise BackendError(f"{backend}가 처리하지 못했다 (종료 코드 1):\nunsupported")
            hexrays = backend != BACKEND_OBJDUMP and backend not in self.no_decompiler
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(
                export_lines(name, backend=backend, hexrays=hexrays), encoding="utf-8"
            )

        return run


# 기본으로 고르는 파일. `bin/busybox`는 고르지 않는다.
SELECT = ("*/usr/*", "*/etc/*", "*/www/*")


def make_project(tmp_path, config: str = "", files=FILES, select=SELECT):
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        if config:
            (p.directory / CONFIG_FILENAME).write_text(config, encoding="utf-8")
    project = open_project(root, "demo")
    add_target(project, make_firmware(tmp_path / "fw.zip", files))
    run_inventory(project)
    collect(project)
    for pattern in select:
        triage.override(project, pattern, "검토")
    return project


@pytest.fixture
def project(tmp_path):
    with make_project(tmp_path) as p:
        yield p


def file_row(project, suffix: str):
    path = inner(project, suffix)
    return next(r for r in project.store.list_files() if r["container_path"] == path)


def units_of(project, suffix: str):
    path = inner(project, suffix)
    rows = project.store.query(
        "SELECT unit_id FROM units WHERE json_extract(data, '$.container_path') = ? "
        "ORDER BY unit_id",
        [path],
    )
    return [project.store.get_unit(row["unit_id"]) for row in rows]


def source_lines(project, unit) -> list[str]:
    text = (project.directory / "evidence" / unit.bundle_path).read_text(encoding="utf-8")
    return text.split("\n")[unit.line_start - 1 : unit.line_end]


def tool_requests(project):
    return [r for r in project.requests.pending() if r.type is RequestType.TOOL]


# ---------------------------------------------------------------- 함수 기록 → 단위 (EXT-05, EVD-03)


def records(count: int, body_lines: int = 3) -> list[dict]:
    return [
        {
            "name": f"fn_{n}",
            "va": 0x1000 + n * 0x100,
            "file_offset": 0x100 + n * 0x100,
            "size": 64,
            "code": "\n".join(["int f(void)", "{"] + ["  x();"] * (body_lines - 3) + ["}"]),
            "error": None,
        }
        for n in range(count)
    ]


def test_each_function_becomes_a_unit_with_address_and_offset():
    items = records(2)
    items.insert(1, {"name": "strcpy", "va": 0, "file_offset": -1, "size": 0, "code": ""})
    items[2] |= {"error": "decompile returned None", "code": "00001100  jr $ra"}
    items[0] |= {"full_name": "Vendor::handler", "signature": "int handler(req *)"}
    build = build_native_units(items, "extracted/native/fw/httpd", "fw!/httpd", "httpd")
    assert (build.functions, build.imports, build.failed) == (2, 1, 1)
    first, second = build.units
    assert first.kind is UnitKind.NATIVE_FUNCTION and first.code_kind is CodeKind.NATIVE
    assert first.symbol == "Vendor::handler@0x1000"  # 도구가 고쳐 쓴 이름보다 원래 이름
    assert (first.native.library, first.native.virtual_address, first.native.file_offset) == (
        "httpd",
        0x1000,
        0x100,
    )
    assert first.bundle_path == "extracted/native/fw/httpd/part-0001.c"
    lines = build.files[first.bundle_path].split("\n")
    assert lines[first.line_start - 1] == (
        "// ==== Vendor::handler | va 0x1000 | file offset 0x100 | size 64 ===="
    )
    assert lines[first.line_start] == "// 시그니처: int handler(req *)"
    assert (
        lines[first.line_end - 1] == "}"
        and first.line_count == first.line_end - first.line_start + 1
    )
    # 단위는 겹치지 않고, 디컴파일에 실패한 함수도 빠지지 않는다 (EXT-04의 뜻).
    assert second.line_start > first.line_end
    block = lines[second.line_start - 1 : second.line_end]
    assert "// 디컴파일 실패: decompile returned None. 아래는 디스어셈블리이다." in block
    assert block[-1] == "00001100  jr $ra"


def test_long_output_is_split_into_files_at_function_boundaries():
    build = build_native_units(records(3, SHARD_MAX_LINES // 2), "d", "fw!/httpd", "httpd")
    assert sorted(build.files) == ["d/part-0001.c", "d/part-0002.c", "d/part-0003.c"]
    for unit in build.units:
        lines = build.files[unit.bundle_path].split("\n")
        assert lines[unit.line_start - 1].startswith(f"// ==== {unit.symbol.split('@')[0]} ")
        assert lines[unit.line_end - 1] == "}"
        assert len(lines) <= SHARD_MAX_LINES + 2


def test_disassembly_only_output_is_a_low_level_unit():
    build = build_native_units(
        records(1)
        + [{"name": "x", "va": 9, "file_offset": 9, "size": 4, "code": "nop", "error": "e"}],
        "d",
        "fw!/dsp.elf",
        "dsp.elf",
        code_kind=CodeKind.DISASM,
    )
    assert {u.code_kind for u in build.units} == {CodeKind.DISASM}
    assert sorted(build.files) == ["d/part-0001.asm"] and build.failed == 0
    assert "디컴파일 실패" not in build.files["d/part-0001.asm"]


OBJDUMP = """\

/x/httpd:	file format elf32-mips

Disassembly of section .text:

00400100 <main>:
  400100:	addiu	$sp, $sp, -32
  400104:	jal	0x400140 <helper>
  400108:	nop

00400140 <helper>:
  400140:	jr	$ra
  400144:	nop
"""


def test_objdump_listing_is_cut_at_symbols():
    found = parse_objdump(OBJDUMP, [(0x400000, 0, 0x1000)])
    assert [(r["name"], r["va"], r["file_offset"], r["size"]) for r in found] == [
        ("main", 0x400100, 0x100, 12),
        ("helper", 0x400140, 0x140, 8),
    ]
    assert found[0]["code"].split("\n")[1] == "  400104:	jal	0x400140 <helper>"
    # 적재 구간을 모르면 오프셋을 지어내지 않고 0으로 둔다.
    assert parse_objdump(OBJDUMP, [])[0]["file_offset"] == 0
    assert parse_objdump("no instructions here\n", []) == []


def test_objdump_listing_without_symbols_is_cut_into_fixed_blocks():
    count = DISASM_BLOCK_LINES * 2 + 10
    body = "\n".join(f"  {0x1000 + 4 * n:x}:\tnop" for n in range(count))
    labelled = parse_objdump(f"00001000 <.text>:\n{body}\n", [(0x1000, 0x40, 0x10000)])
    assert [len(r["code"].split("\n")) for r in labelled] == [
        DISASM_BLOCK_LINES,
        DISASM_BLOCK_LINES,
        10,
    ]
    assert labelled[0]["name"] == ".text"
    assert labelled[1]["name"] == f".text+{0x1000 + 4 * DISASM_BLOCK_LINES:#x}"
    assert labelled[1]["file_offset"] == 0x40 + 4 * DISASM_BLOCK_LINES
    assert len({r["name"] for r in labelled}) == 3  # 식별자가 겹치지 않는다
    bare = parse_objdump(body + "\n", [])
    assert bare[0]["name"] == "block_1000" and len(bare) == 3
    assert len({r["name"] for r in bare}) == 3


@pytest.mark.parametrize("bits", [32, 64])
@pytest.mark.parametrize("big", [False, True])
def test_load_map_reads_the_loadable_segments(tmp_path, bits, big):
    path = tmp_path / "x"
    data = make_elf(bits=bits, big=big, base=0x10000)
    path.write_bytes(data)
    assert load_map(path) == [(0x10000, 0, len(data))]
    path.write_bytes(b"not an elf")
    assert load_map(path) == []


# ---------------------------------------------------------------- 네이티브 추출기와 도구의 순서


def native_only(project):
    return run_extraction(project, extractors=[NativeExtractor()])


def test_only_selected_binaries_are_decompiled(tmp_path, monkeypatch):
    tools = FakeTools(monkeypatch)
    with make_project(tmp_path, select=("httpd", "libshell.so")) as p:
        summary = native_only(p)
        assert sorted(tools.calls) == [(BACKEND_IDA, "httpd"), (BACKEND_IDA, "libshell.so")]
        assert summary.units_added == {"native": 5}
        row = file_row(p, "usr/sbin/httpd")
        assert row["scope"] == Scope.IN_SCOPE and row["reason"].startswith(
            "IDA 9.2로 의사코드를 추출함"
        )
        assert file_row(p, "usr/sbin/syncd")["scope"] is None  # 고르지 않은 것은 손대지 않는다
        assert file_row(p, "bin/busybox")["scope"] is None
        units = units_of(p, "usr/sbin/httpd")
        assert [u.symbol for u in units] == [
            "main@0x400100",
            "do_ping@0x400200",
            "sub_400300@0x400300",
        ]
        assert all(u.bundle_path.startswith(f"{EXTRACTED_DIR}/native/fw.zip/") for u in units)
        assert units[0].native.library == "fw.zip.d/rootfs/usr/sbin/httpd"  # EVD-03, EVD-07
        assert source_lines(p, units[1])[1] == "int __fastcall do_ping(char *host)"
        # EXT-10: 산출물의 해시와 만든 도구를 기록한다.
        artifacts = {
            a["bundle_path"]: (a["tool"], a["tool_version"]) for a in p.store.list_artifacts()
        }
        assert artifacts[units[0].bundle_path] == ("ida", "9.2")


def test_results_are_kept_so_a_rerun_decompiles_nothing_again(project, monkeypatch):
    tools = FakeTools(monkeypatch)
    first = native_only(project)
    calls = len(tools.calls)
    again = native_only(project)
    assert len(tools.calls) == calls  # 디컴파일은 오래 걸린다. 받아 둔 결과를 쓴다
    assert first.units_added["native"] == 6 and again.units_added["native"] == 0  # NFR-01
    assert project.store.scalar("SELECT COUNT(*) FROM units") == 6


def test_missing_first_tool_asks_before_switching(project, monkeypatch):
    """REQ-06, REQ-07, AC-05: 응답 전에는 대체 도구로 넘어가지도, 면제하지도 않는다."""
    tools = FakeTools(monkeypatch, missing={BACKEND_IDA})
    summary = native_only(project)
    assert tools.calls == [] and summary.units_added == {"native": 0}
    (request,) = tool_requests(project)  # 아키텍처마다 한 번만 묻는다
    assert request.blocking and request.options == [OPTION_RETRY, OPTION_FALLBACK, OPTION_EXEMPT]
    assert "IDA로 mips-be-32 바이너리를 의사코드로 바꾸지 못했다" in request.reason
    assert request.error_text == "ida를 찾을 수 없다"  # REQ-04: 오류를 그대로
    assert "Ghidra로 넘어가려면" in request.todo
    for name in ("usr/sbin/httpd", "usr/sbin/syncd", "usr/lib/libshell.so"):
        assert file_row(project, name)["scope"] is None
    assert not stages.gate_g1(stages.read_snapshot(project.store)).open

    native_only(project)
    assert len(tool_requests(project)) == 1 and tools.calls == []  # 같은 요청을 쌓지 않는다

    project.requests.respond(request.id, OPTION_FALLBACK)
    summary = native_only(project)
    assert {backend for backend, _ in tools.calls} == {BACKEND_GHIDRA}
    assert summary.units_added == {"native": 6} and tool_requests(project) == []
    assert file_row(project, "usr/sbin/httpd")["reason"].startswith("Ghidra 9.2로 의사코드를")


def test_retry_uses_the_first_tool_again_once_it_works(project, monkeypatch):
    tools = FakeTools(monkeypatch, missing={BACKEND_IDA})
    native_only(project)
    (request,) = tool_requests(project)
    project.requests.respond(request.id, OPTION_RETRY)
    native_only(project)
    assert tools.calls == [] and len(tool_requests(project)) == 1  # 아직 안 되면 다시 묻는다
    tools.missing.clear()
    summary = native_only(project)
    assert {backend for backend, _ in tools.calls} == {BACKEND_IDA}
    assert summary.units_added == {"native": 6}


def test_exemption_takes_the_binaries_out_only_on_request(project, monkeypatch):
    """COV-07: 시스템이 스스로 면제하지 않는다."""
    FakeTools(monkeypatch, missing={BACKEND_IDA})
    native_only(project)
    (request,) = tool_requests(project)
    project.requests.respond(request.id, OPTION_EXEMPT)
    summary = native_only(project)
    assert summary.units_added == {"native": 0} and tool_requests(project) == []
    row = file_row(project, "usr/sbin/httpd")
    assert row["scope"] == Scope.EXCLUDED
    assert row["reason"].startswith(f"{ExclusionReason.EXEMPTED}: IDA로 처리하지 못해")
    assert reason_of(row["reason"]) is ExclusionReason.EXEMPTED


def test_architecture_without_a_decompiler_falls_through_to_disassembly(project, monkeypatch):
    """IDA에 디컴파일러가 없으면 Ghidra로, 그것도 안 되면 역어셈블리를 저수준 표현으로 쓴다."""
    FakeTools(
        monkeypatch,
        no_decompiler={BACKEND_IDA},
        failing={BACKEND_GHIDRA},
        missing={BACKEND_OBJDUMP},
    )
    native_only(project)
    (request,) = tool_requests(project)
    assert "IDA에는 이 아키텍처(mips-be-32)의 디컴파일러가 없다" in request.error_text
    project.requests.respond(request.id, OPTION_FALLBACK)

    native_only(project)
    (request,) = tool_requests(project)
    assert "Ghidra로 mips-be-32" in request.reason and "unsupported" in request.error_text
    assert "objdump로 넘어가려면" in request.todo
    project.requests.respond(request.id, OPTION_FALLBACK)

    # 마지막 도구도 없지만, IDA가 낸 디스어셈블리가 있으므로 그것을 쓴다.
    summary = native_only(project)
    assert summary.units_added == {"native": 6} and tool_requests(project) == []
    row = file_row(project, "usr/sbin/httpd")
    assert row["scope"] == Scope.IN_SCOPE and "역어셈블리를 저수준 표현으로 추출함" in row["reason"]
    units = units_of(project, "usr/sbin/httpd")
    assert {u.code_kind for u in units} == {CodeKind.DISASM}
    assert all(u.bundle_path.endswith(".asm") and u.native is not None for u in units)
    assert source_lines(project, units[0])[1] == "00400100  jr $ra"


def test_last_tool_gives_disassembly_when_nothing_decompiles(tmp_path, monkeypatch):
    config = '[tools]\nwhen_backend_unavailable = "fallback"\n'
    tools = FakeTools(monkeypatch, missing={BACKEND_IDA, BACKEND_GHIDRA})
    with make_project(tmp_path, config, select=("syncd",)) as p:
        summary = native_only(p)
        # 상시 선호를 적어 두면 묻지 않고 넘어간다 (REQ-07의 단서).
        assert tools.calls == [(BACKEND_OBJDUMP, "syncd")] and tool_requests(p) == []
        assert summary.units_added == {"native": 1}
        (unit,) = units_of(p, "usr/sbin/syncd")
        assert unit.code_kind is CodeKind.DISASM
        assert "objdump 9.2의 역어셈블리" in file_row(p, "usr/sbin/syncd")["reason"]


def test_nothing_works_and_nothing_is_skipped_silently(tmp_path, monkeypatch):
    config = '[tools]\nwhen_backend_unavailable = "fallback"\n'
    FakeTools(monkeypatch, missing={BACKEND_IDA, BACKEND_GHIDRA, BACKEND_OBJDUMP})
    with make_project(tmp_path, config, select=("syncd",)) as p:
        native_only(p)
        (request,) = tool_requests(p)
        assert request.options == [OPTION_RETRY, OPTION_EXEMPT]  # 넘어갈 도구가 없다
        assert "objdump로 mips-be-32" in request.reason
        assert file_row(p, "usr/sbin/syncd")["scope"] is None
        assert p.store.scalar("SELECT COUNT(*) FROM units") == 0


def test_backend_order_comes_from_the_settings(tmp_path, monkeypatch):
    tools = FakeTools(monkeypatch)
    with make_project(tmp_path, '[tools]\nnative_backends = ["ghidra"]\n', select=("syncd",)) as p:
        native_only(p)
        assert tools.calls == [(BACKEND_GHIDRA, "syncd")]


def test_binary_with_no_code_of_its_own_is_dropped_with_a_reason(tmp_path, monkeypatch):
    monkeypatch.setitem(PSEUDOCODE, "syncd", [("recvfrom", -1, "")])
    FakeTools(monkeypatch)
    with make_project(tmp_path, select=("syncd",)) as p:
        native_only(p)
        row = file_row(p, "usr/sbin/syncd")
        assert row["scope"] == Scope.EXCLUDED and "본문이 있는 함수를 찾지 못했다" in row["reason"]


# ---------------------------------------------------------------- 스크립트와 설정 (EXT-07, COV-01)


def test_javascript_is_split_into_functions_and_other_scripts_stay_whole(project):
    summary = run_extraction(project, extractors=[ScriptExtractor()])
    assert summary.units_added == {"script": 5}
    js = units_of(project, "www/app.js")
    assert [(u.kind, u.symbol.split("::")[1]) for u in js] == [
        (UnitKind.SCRIPT_BLOCK, "login"),
        (UnitKind.SCRIPT_BLOCK, "send"),
        (UnitKind.SCRIPT_BLOCK, "최상위"),
    ]
    # 모든 줄이 어느 단위엔가 한 번씩 든다.
    covered = [n for u in js for n in range(u.line_start, u.line_end + 1)]
    assert covered == list(range(1, APP_JS.count("\n") + 1))
    (shell,) = units_of(project, "etc/init.d/rcS")
    assert (shell.kind, shell.code_kind) == (UnitKind.SCRIPT_FILE, CodeKind.SCRIPT)
    assert (shell.line_start, shell.line_end, shell.line_count) == (1, 4, 4)
    assert shell.symbol == "fw.zip.d/rootfs/etc/init.d/rcS" and shell.native is None
    # 원문은 푼 그대로의 파일이다. 따로 고쳐 쓰지 않는다 (EXT-10).
    assert shell.bundle_path == "raw/fw.zip/fw.zip.d/rootfs/etc/init.d/rcS"
    (html,) = units_of(project, "www/index.html")
    assert html.kind is UnitKind.SCRIPT_FILE
    assert file_row(project, "www/app.js")["scope"] == Scope.IN_SCOPE
    assert file_row(project, "etc/passwd")["scope"] is None  # 설정 파일은 다른 추출기의 몫이다


def test_minified_javascript_is_reformatted_only_if_the_tokens_stay_the_same(tmp_path):
    packed = "function a(x){return b(x)+1}" + ";function b(y){return y*2}" * 60 + "\n"
    with make_project(tmp_path, files={"www/app.min.js": packed}, select=("*",)) as p:
        summary = run_extraction(p, extractors=[ScriptExtractor()])
        units = units_of(p, "app.min.js")
        assert len(units) > 10 and summary.units_added["script"] == len(units)
        # EXT-15: 줄바꿈을 복원한 것을 따로 두고, 원본에서의 위치도 남긴다.
        assert {u.bundle_path for u in units} == {"extracted/script/fw.zip/fw.zip.d/www/app.min.js"}
        assert units[0].byte_offset == 0 and units[1].byte_offset == packed.index(";function b") + 1
        raw = p.directory / "evidence/raw/fw.zip/fw.zip.d/www/app.min.js"
        assert raw.read_text(encoding="utf-8") == packed


def test_configuration_files_are_one_unit_each(project):
    summary = run_extraction(project, extractors=[ConfigExtractor()])
    assert summary.units_added == {"config": 2}
    (passwd,) = units_of(project, "etc/passwd")
    assert (passwd.kind, passwd.code_kind) == (UnitKind.CONFIG_FILE, CodeKind.CONFIG)
    assert (passwd.line_start, passwd.line_end) == (1, 3) and passwd.symbol.endswith("etc/passwd")
    assert passwd.bundle_path == "raw/fw.zip/fw.zip.d/rootfs/etc/passwd"
    # 내용이 없는 파일은 단위로 만들지 않고, 사유를 적어 뺀다.
    row = file_row(project, "etc/empty.conf")
    assert row["scope"] == Scope.EXCLUDED and "내용이 없는 파일" in row["reason"]
    assert units_of(project, "etc/empty.conf") == []


def test_extractors_ignore_files_that_were_not_selected(tmp_path):
    with make_project(tmp_path, select=("passwd",)) as p:
        summary = run_extraction(p, extractors=[ScriptExtractor(), ConfigExtractor()])
        assert summary.units_added == {"config": 1}
        assert file_row(p, "www/app.js")["scope"] is None


# ---------------------------------------------------------------- 남은 파일 (EXT-03, EXT-09)


def leftover(project):
    return run_extraction(project, extractors=[LeftoverExtractor()])


def test_leftover_files_wait_for_the_user(project):
    leftover(project)
    by_key = {r.reason.split(" ", 1)[0]: r for r in project.requests.pending()}
    restore = next(r for r in project.requests.pending() if "DEX" in r.reason)
    data = next(
        r for r in project.requests.pending() if "유형으로는 코드인지 알 수 없는" in r.reason
    )
    assert len(by_key) == len(project.requests.pending()) == 2
    assert restore.type is RequestType.MATERIAL and restore.options == [
        OPTION_SUPPLIED,
        OPTION_EXEMPT,
    ]
    assert "AAA로 따로 분석" in restore.todo
    assert data.type is RequestType.DECISION and "1개" in data.reason
    # 사용자가 정하기 전에는 분류하지 않는다 (P-9). 검토할 수 있는 유형과 APK는 건드리지 않는다.
    assert file_row(project, "opt/classes.dex")["scope"] is None
    assert file_row(project, "zoneinfo/UTC")["scope"] is None
    assert file_row(project, "usr/sbin/httpd")["scope"] is None
    assert file_row(project, "Vendor.apk")["reason"].startswith("APK.")

    project.requests.respond(data.id, OPTION_EXCLUDE_DATA)
    project.requests.respond(restore.id, OPTION_EXEMPT)
    leftover(project)
    assert (
        file_row(project, "zoneinfo/UTC")["reason"]
        == "코드가 아닌 자료로 보고 제외함 (사용자 확인)"
    )
    row = file_row(project, "opt/classes.dex")
    assert row["scope"] == Scope.EXCLUDED and row["reason"].startswith(ExclusionReason.EXEMPTED)
    assert project.requests.pending() == []


def test_large_unreadable_blob_is_reported_as_unobtained(tmp_path):
    """EXT-09: 암호화되었거나 풀지 못한 덩어리는 미확보로 두고 자료를 요청한다."""
    import hashlib

    noise = b"".join(hashlib.sha512(n.to_bytes(4, "big")).digest() for n in range(20_000))
    assert entropy(noise[:65536]) > 7.9 and entropy(b"aaaa" * 100) == 0.0
    files = {
        "payload.enc": noise,
        "small.enc": noise[:2048],
        "etc/passwd": "root::0:0::/:/bin/sh\n",
    }
    with make_project(tmp_path, files=files, select=()) as p:
        leftover(p)
        row = file_row(p, "payload.enc")
        assert row["scope"] == Scope.UNOBTAINED and "암호화되었거나" in row["reason"]
        (material,) = [r for r in p.requests.pending() if r.type is RequestType.MATERIAL]
        assert not material.blocking and "payload.enc" in material.reason  # REQ-08
        assert "복호화했거나 직접 푼 파일" in material.todo
        assert file_row(p, "small.enc")["scope"] is None  # 작은 것은 자료 파일 판단으로 넘긴다


# ---------------------------------------------------------------- 분류 (SCP-03, SCP-08, SCP-09)


def extract_all(project, monkeypatch):
    FakeTools(monkeypatch)
    return run_extraction(
        project, extractors=[ScriptExtractor(), ConfigExtractor(), NativeExtractor()]
    )


def test_reasons_of_files_map_onto_the_categories_of_units():
    assert reason_of("서드파티: 공개 배포판과 해시가 일치한다 (x)") is ExclusionReason.THIRD_PARTY
    assert reason_of("서드파티: scope.third_party_files의 `busybox`") is ExclusionReason.THIRD_PARTY
    assert reason_of("중복 파일: `a`와 내용이 같다") is ExclusionReason.DUPLICATE
    assert reason_of("검토 불가(면제 승인됨): 사용자가 면제함") is ExclusionReason.EXEMPTED
    assert reason_of("선정 제외: 볼 필요 없다") is ExclusionReason.NOT_SELECTED
    assert reason_of(None) is ExclusionReason.NOT_SELECTED


def test_scope_of_a_file_is_carried_to_its_units(project, monkeypatch):
    extract_all(project, monkeypatch)
    summary = classify_units(project)
    total = project.store.scalar("SELECT COUNT(*) FROM units")
    assert (summary.units, summary.in_scope, summary.changed) == (total, total, 0)

    # 사용자가 선정을 고치면 그 파일의 단위가 분모에서 빠진다 (SCP-08, COV-08).
    triage.override(project, "libshell.so", "제외", "공개 SDK의 것이다")
    project.store.set_file_scope(
        inner(project, "www/app.js"),
        Scope.EXCLUDED,
        "서드파티: 공개 배포판과 해시가 일치한다 (cdnjs)",
    )
    summary = classify_units(project)
    assert (summary.not_selected, summary.third_party, summary.changed) == (2, 3, 5)
    lib = units_of(project, "usr/lib/libshell.so")
    assert {(u.scope, u.exclusion_reason) for u in lib} == {
        (Scope.EXCLUDED, ExclusionReason.NOT_SELECTED)
    }
    assert lib[0].scope_evidence == "선정 제외: 공개 SDK의 것이다"  # COV-06: 사유를 남긴다
    assert {u.exclusion_reason for u in units_of(project, "www/app.js")} == {
        ExclusionReason.THIRD_PARTY
    }
    assert {u.scope for u in units_of(project, "usr/sbin/httpd")} == {Scope.IN_SCOPE}
    assert project.store.exclusion_counts() == {"서드파티": 3, "선정 제외": 2}
    assert classify_units(project).changed == 0

    # 다시 고르면 돌아온다.
    triage.override(project, "libshell.so", "검토")
    project.store.set_file_scope(inner(project, "usr/lib/libshell.so"), Scope.IN_SCOPE, "다시 고름")
    classify_units(project)
    assert {u.scope for u in units_of(project, "usr/lib/libshell.so")} == {Scope.IN_SCOPE}


def test_exempted_and_unreviewable_units_are_not_reclassified(project, monkeypatch):
    extract_all(project, monkeypatch)
    main, ping = units_of(project, "usr/sbin/httpd")[:2]
    project.store.set_unit_scope(main.id, Scope.EXCLUDED, ExclusionReason.EXEMPTED, evidence="면제")
    project.store.set_unit_scope(ping.id, Scope.UNREVIEWABLE)
    classify_units(project)
    assert project.store.get_unit(main.id).exclusion_reason is ExclusionReason.EXEMPTED
    assert project.store.get_unit(ping.id).scope is Scope.UNREVIEWABLE


def test_excluded_public_components_are_listed_with_their_evidence(project):
    """SCP-03."""
    busybox = inner(project, "bin/busybox")
    reason = "서드파티: 공개 배포판과 해시가 일치한다 (OpenWrt 23.05.5의 패키지 busybox 1.30.1-1)"
    project.store.set_file_scope(busybox, Scope.EXCLUDED, reason)
    info = project.store.file_infos()[busybox] | {"hash": {"status": "일치", "source": "x"}}
    project.store.set_file_info(busybox, info)
    triage.override(project, "syncd", "제외")  # 선정에서 뺀 것은 공개 구성요소가 아니다
    listing = third_party_listing(project)
    assert listing == [
        {
            "path": busybox,
            "name": "BusyBox",
            "version": "1.30.1",
            "hash_match": True,
            "evidence": reason,
            "version_evidence": info["component"]["evidence"],
        }
    ]
    classify_units(project)
    written = json.loads(
        (project.directory / "evidence" / THIRD_PARTY_JSON).read_text(encoding="utf-8")
    )
    assert written == listing


# ---------------------------------------------------------------- 호출 그래프 (EXT-16)


def test_calls_are_read_from_pseudocode_bodies_only():
    lines = PSEUDOCODE["httpd"][1][2].split("\n")
    text = ["// ==== do_ping | va 0x400200 ====", *lines]
    assert native_calls(text, 1, len(text)) == ["run_cmd", "snprintf", "sub_400300"]
    assert unit_name("do_ping@0x400200") == "do_ping"
    assert unit_name("fw.zip.d/www/app.js::login#2") == "login"


def edges(project) -> set[tuple[str, str]]:
    symbol = {u: project.store.get_unit(u).symbol for u in project.store.list_unit_ids()}
    container = {u: project.store.get_unit(u).container_path.rsplit("/", 1)[-1] for u in symbol}
    return {
        (f"{container[r['caller']]}:{unit_name(symbol[r['caller']])}",
         f"{container[r['callee']]}:{unit_name(symbol[r['callee']])}")
        for r in project.store.query("SELECT caller, callee FROM call_edges")
    }  # fmt: skip


def test_call_graph_links_within_a_binary_and_across_to_a_shared_library(project, monkeypatch):
    extract_all(project, monkeypatch)
    summary = build_call_graph(project)
    found = edges(project)
    assert ("httpd:main", "httpd:do_ping") in found
    # 바이너리 밖의 이름은 검토 대상인 다른 바이너리에 하나뿐일 때만 잇는다.
    assert ("httpd:do_ping", "libshell.so:run_cmd") in found
    # 같은 이름이 안에 있으면 안쪽이 먼저이고, 도구가 지어 붙인 이름은 밖으로 잇지 않는다.
    assert ("httpd:do_ping", "httpd:sub_400300") in found
    assert ("httpd:do_ping", "libshell.so:sub_400300") not in found
    # `main`은 두 실행 파일에 다 있다. 서로 잇지 않는다.
    assert not any(a.split(":")[1] == b.split(":")[1] == "main" for a, b in found)
    assert ("app.js:login", "app.js:send") in found and ("app.js:최상위", "app.js:login") in found
    assert summary.edges == len(found) == 5

    calls = {unit_name(u.symbol): u.calls for u in units_of(project, "usr/sbin/httpd")}
    assert calls == {
        "main": ["do_ping"],
        "do_ping": ["run_cmd", "snprintf", "sub_400300"],
        "sub_400300": [],
    }
    js = {unit_name(u.symbol): u.calls for u in units_of(project, "www/app.js")}
    assert js["send"] == ["new Request", "post"]
    # 호출을 뽑을 수 없는 종류는 빈 목록이 아니라 "뽑지 않음"으로 남긴다. 대조에서 뺀다 (REV-22).
    assert units_of(project, "etc/init.d/rcS")[0].calls is None
    assert units_of(project, "etc/passwd")[0].calls is None
    assert summary.units_without_extraction == 4  # 셸 스크립트, HTML, 설정 파일 둘


def test_layers_put_callees_before_their_callers(project, monkeypatch):
    """REV-23."""
    extract_all(project, monkeypatch)
    build_call_graph(project)
    classify_units(project)
    assert assign_layers(project) == 3
    layer = {}
    for unit_id in project.store.list_unit_ids():
        unit = project.store.get_unit(unit_id)
        layer[f"{unit.container_path.rsplit('/', 1)[-1]}:{unit_name(unit.symbol)}"] = unit.layer
    assert layer["libshell.so:run_cmd"] == 0
    assert layer["httpd:do_ping"] == 1 and layer["httpd:main"] == 2
    assert layer["app.js:send"] < layer["app.js:login"] < layer["app.js:최상위"]


def test_disassembly_units_have_no_extracted_calls(tmp_path, monkeypatch):
    FakeTools(monkeypatch, missing={BACKEND_IDA, BACKEND_GHIDRA})
    config = '[tools]\nwhen_backend_unavailable = "fallback"\n'
    with make_project(tmp_path, config, select=("syncd",)) as p:
        native_only(p)
        summary = build_call_graph(p)
        assert units_of(p, "usr/sbin/syncd")[0].calls is None
        assert summary.units_without_extraction == 1 and summary.edges == 0


# ---------------------------------------------------------------- 펌웨어 지도 (EXT-17)


def test_firmware_map_summarises_the_structure_without_secrets(project, monkeypatch):
    extract_all(project, monkeypatch)
    classify_units(project)
    data = build_firmware_map(project)
    assert [t["name"] for t in data["targets"]] == ["fw.zip"]
    assert data["architectures"] == {"mips-be-32": 3, "mips-le-32": 1}
    assert data["network_listeners"] == ["fw.zip.d/rootfs/usr/sbin/httpd"]  # bind·listen과 recv
    assert data["startup_files"] == ["fw.zip.d/rootfs/etc/init.d/rcS"]
    assert {"path": "fw.zip.d/rootfs/www", "files": 3} in data["web_directories"]
    assert data["apks"] == {"count": 1, "directory": "apks"}
    assert data["review_target_total"] == len(data["review_targets"]) == 8
    target = next(t for t in data["review_targets"] if t["path"].endswith("usr/sbin/httpd"))
    assert target["arch"] == "mips-be-32" and target["needed"] == ["libshell.so"]
    assert target["referenced_by"] == ["fw.zip.d/rootfs/etc/init.d/rcS"]
    assert data["unit_counts"]["검토 대상 / 네이티브 의사코드"] == 6
    assert data["files_by_scope"]["검토 대상"] == 8
    assert data["files_by_scope"]["제외 / APK"] == 1
    busybox = next(c for c in data["public_components"] if c["name"] == "BusyBox")
    assert (busybox["version"], busybox["scope"]) == ("1.30.1", None)

    # 계정은 이름과 상태만 싣는다. 비밀번호 해시는 싣지 않는다 (RPT-06).
    (group,) = data["accounts"]
    states = {a["name"]: a["password"] for a in group["accounts"]}
    assert states == {
        "root": "비밀번호 해시 있음",
        "guest": "비밀번호 없음",
        "admin": "비밀번호 해시 있음",  # passwd에는 x, shadow에 해시
    }
    path = project.directory / "evidence" / FIRMWARE_MAP_JSON
    text = path.read_text(encoding="utf-8")
    assert json.loads(text) == data
    for secret in ("$1$abcdefgh", "0123456789abcdefghijkl", "$6$salt", "hashhashhash"):
        assert secret not in text
    artifacts = {a["bundle_path"] for a in project.store.list_artifacts()}
    assert FIRMWARE_MAP_JSON in artifacts
    assert build_firmware_map(project) == data  # NFR-01


def test_firmware_map_is_given_to_the_reviewer_as_reference(project, monkeypatch):
    """REV-24."""
    from fbi.review.prompt import firmware_map_text

    extract_all(project, monkeypatch)
    classify_units(project)
    assert firmware_map_text(project, 4000) == ""  # 지도를 만들기 전
    build_firmware_map(project)
    text = firmware_map_text(project, 4000)
    assert "실행 파일의 아키텍처: mips-be-32 3개" in text
    assert "네트워크에서 입력을 받는 것으로 보이는 검토 대상 실행 파일:" in text
    assert "guest(비밀번호 없음)" in text and "$1$" not in text
    assert "fw.zip.d/rootfs/usr/sbin/httpd (elf)" in text
    short = firmware_map_text(project, 80)
    assert len(short) < 100 and short.endswith("(이하 생략)")
