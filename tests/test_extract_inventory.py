"""S1 인벤토리: 파일 유형 판별, ELF 읽기, 펌웨어 풀기, APK 분리 (EXT-01 ~ EXT-03, EXT-10)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import zipfile

import pytest

from fbi.extract.base import ExtractionError
from fbi.extract.elf import read_elf
from fbi.extract.filetypes import (
    CONFIG_TYPES,
    NON_CODE_TYPES,
    REVIEWABLE_TYPES,
    SCRIPT_TYPES,
    FileType,
    detect,
)
from fbi.extract.inventory import (
    APK_INDEX,
    APK_REASON,
    APKS_DIR,
    CONTAINER_REASON,
    add_target,
    is_apk,
    load_entries,
    run_inventory,
    squashfs_offsets,
)
from fbi.models.records import Scope
from fbi.project import create_project
from helpers import inner, make_apk, make_elf, make_firmware

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
FILES = {
    "rootfs/bin/httpd": make_elf(big=True, imported=("recv", "system")),
    "rootfs/etc/passwd": "root::0:0:root:/root:/bin/sh\n",
    "rootfs/etc/init.d/rcS": "#!/bin/sh\n/bin/httpd &\n",
    "rootfs/www/index.html": "<html><body>관리 화면</body></html>\n",
    "rootfs/www/app.js": "function login(u, p) { return send(u, p); }\n",
    "rootfs/www/logo.png": PNG,
    "rootfs/system/app/Vendor/Vendor.apk": make_apk(),
    "rootfs/usr/share/blob.dat": bytes(range(256)) * 4,
}


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        add_target(p, make_firmware(tmp_path / "fw.zip", FILES))
        yield p


def scopes(project) -> dict[str, tuple[str | None, str | None]]:
    return {
        row["container_path"].split("!/", 1)[1]: (row["scope"], row["reason"])
        for row in project.store.list_files()
    }


# ---------------------------------------------------------------- 파일 유형 (EXT-02)


def test_binary_formats_are_told_apart_by_content_not_by_name():
    assert detect(b"\x7fELF\x01\x02\x01" + b"\x00" * 60, "notes.txt") is FileType.ELF
    assert detect(b"PK\x03\x04" + b"\x00" * 30, "data.bin") is FileType.ZIP
    assert detect(b"hsqs" + b"\x00" * 92, "rootfs") is FileType.SQUASHFS
    assert detect(b"sqsh" + b"\x00" * 92) is FileType.SQUASHFS
    assert detect(b"dex\n035\x00", "x") is FileType.DEX
    assert detect(PNG, "script.sh") is FileType.PNG
    assert detect(b"\x1f\x8b\x08\x00", "a") is FileType.GZIP
    assert detect(b"\xfd7zXZ\x00\x00", "a") is FileType.ARCHIVE
    assert detect(b"\xd0\x0d\xfe\xed" + b"\x00" * 8, "a.dtb") is FileType.DEVICE_TREE
    assert detect(b"", "empty.conf") is FileType.EMPTY
    assert detect(bytes(range(256)), "blob.sh") is FileType.UNKNOWN


def test_text_is_sorted_by_its_first_line_then_by_its_name():
    assert detect(b"#!/bin/sh\necho hi\n", "S50httpd") is FileType.SHELL
    assert detect(b"#!/bin/bash\n", "x") is FileType.SHELL
    assert detect(b"#!/usr/bin/env lua\nprint(1)\n", "x") is FileType.LUA
    assert detect(b"#!/usr/bin/lua5.1\n", "x") is FileType.LUA
    assert detect(b"#!/usr/bin/python3\n", "x") is FileType.PYTHON
    assert detect(b"#!/usr/bin/perl -w\n", "x") is FileType.PERL
    assert detect(b"<?php echo 1; ?>", "index") is FileType.PHP
    assert detect(b"function a() {}\n", "app.js") is FileType.JAVASCRIPT
    assert detect(b"local x = 1\n", "luci.lua") is FileType.LUA
    assert detect(b"echo hi\n", "setup.sh") is FileType.SHELL
    assert detect(b"<!DOCTYPE html><html></html>", "page") is FileType.HTML
    assert detect(b"<% nvram_get() %>\n", "status.asp") is FileType.HTML
    assert detect(b'<?xml version="1.0"?><a/>', "a") is FileType.XML
    assert detect(b'{"a": 1}', "a") is FileType.JSON
    assert detect(b"-----BEGIN RSA PRIVATE KEY-----\nMIIB\n", "server.key") is FileType.PEM
    assert detect(b"port = 80\n", "httpd.conf") is FileType.PROPERTIES
    assert detect(b"root::0:0:root:/root:/bin/sh\n", "passwd") is FileType.TEXT


def test_type_groups_decide_what_can_become_a_review_unit():
    assert FileType.ELF in REVIEWABLE_TYPES
    assert SCRIPT_TYPES <= REVIEWABLE_TYPES and CONFIG_TYPES <= REVIEWABLE_TYPES
    assert not (NON_CODE_TYPES & REVIEWABLE_TYPES)
    # FBI가 단위로 만들지 못하는 형식은 범위 선정의 후보가 아니다.
    for file_type in (FileType.APK, FileType.DEX, FileType.JAVA_CLASS, FileType.UNKNOWN):
        assert file_type not in REVIEWABLE_TYPES


# ---------------------------------------------------------------- ELF


@pytest.mark.parametrize("bits", [32, 64])
@pytest.mark.parametrize("big", [False, True])
def test_elf_is_read_in_either_byte_order_and_word_size(tmp_path, bits, big):
    path = tmp_path / "libvendor.so"
    path.write_bytes(
        make_elf(
            bits=bits,
            big=big,
            machine=0x28,
            elf_type=3,
            exported=("vendor_init", "vendor_exec"),
            imported=("system", "recv"),
            needed=("libc.so.0", "libnvram.so"),
            soname="libvendor.so",
            stripped=False,
        )
    )
    info = read_elf(path)
    assert info.machine == "arm" and info.is_64bit is (bits == 64) and info.big_endian is big
    assert info.arch == f"arm-{'be' if big else 'le'}-{bits}"
    assert info.elf_type == "shared"
    assert info.exported_functions == ("vendor_exec", "vendor_init")
    assert info.imported_functions == ("recv", "system")
    assert info.needed == ("libc.so.0", "libnvram.so") and info.soname == "libvendor.so"
    assert info.stripped is False


def test_elf_reports_machine_type_and_stripping(tmp_path):
    path = tmp_path / "x"
    path.write_bytes(make_elf(machine=0x5E))
    info = read_elf(path)
    assert (info.machine, info.elf_type, info.stripped) == ("xtensa", "executable", True)
    path.write_bytes(make_elf(machine=0xA4, elf_type=1))
    assert (read_elf(path).machine, read_elf(path).elf_type) == ("hexagon", "relocatable")
    path.write_bytes(make_elf(machine=0x1234))
    assert read_elf(path).machine == "machine-4660"


def test_what_is_not_an_elf_gives_none(tmp_path):
    path = tmp_path / "x"
    path.write_bytes(b"#!/bin/sh\n")
    assert read_elf(path) is None
    path.write_bytes(b"\x7fELF\x01\x01")  # 머리가 잘린 파일
    assert read_elf(path) is None
    path.write_bytes(b"\x7fELF\x01\x01\x01" + b"\xff" * 80)  # 표가 엉뚱한 곳을 가리킨다
    assert read_elf(path) is not None  # 읽을 수 있는 데까지만 읽는다


# ---------------------------------------------------------------- 입력 수용 (EXT-01)


def test_target_is_copied_in_and_its_hash_recorded(tmp_path):
    source = make_firmware(tmp_path / "fw.zip", FILES)
    with create_project(tmp_path / "projects", "demo") as p:
        record = add_target(p, source)
        assert record["name"] == "fw.zip" and len(record["sha256"]) == 64
        assert (p.directory / "input" / "fw.zip").read_bytes() == source.read_bytes()
        assert add_target(p, source) == record  # 같은 파일은 다시 넣어도 그대로이다
        (tmp_path / "v2").mkdir()
        changed = make_firmware(tmp_path / "v2" / "fw.zip", {"a": "b"})
        with pytest.raises(ExtractionError, match="새 버전의 펌웨어는 새 프로젝트로"):
            add_target(p, changed)
        with pytest.raises(ExtractionError, match="찾을 수 없다"):
            add_target(p, tmp_path / "none.bin")


def test_inventory_needs_a_target(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        with pytest.raises(ExtractionError, match="등록된 대상이 없다"):
            run_inventory(p)


def test_target_changed_after_registration_is_refused(project):
    target = project.directory / "input" / "fw.zip"
    target.chmod(0o644)
    target.write_bytes(b"tampered")
    with pytest.raises(ExtractionError, match="바뀌었다"):
        run_inventory(project)


# ---------------------------------------------------------------- 풀기와 인벤토리 (EXT-02, EXT-03)


def test_every_file_in_the_firmware_is_listed_with_its_type(project):
    summary, skipped = run_inventory(project)
    assert skipped == []
    found = {e.inner_path.split(".d/", 1)[-1]: e for e in load_entries(project)}
    assert found["rootfs/bin/httpd"].file_type is FileType.ELF
    assert found["rootfs/etc/init.d/rcS"].file_type is FileType.SHELL
    assert found["rootfs/etc/passwd"].file_type is FileType.TEXT
    assert found["rootfs/www/index.html"].file_type is FileType.HTML
    assert found["rootfs/www/app.js"].file_type is FileType.JAVASCRIPT
    assert found["rootfs/www/logo.png"].file_type is FileType.PNG
    assert found["rootfs/system/app/Vendor/Vendor.apk"].file_type is FileType.APK
    assert found["rootfs/usr/share/blob.dat"].file_type is FileType.UNKNOWN
    assert summary.files == len(FILES) + 1  # 대상 파일 자신을 포함한다
    assert summary.by_type["elf"] == 1 and summary.apks == 1
    # EXT-10, EVD-07: 경로는 모두 상대 경로이고, 해시와 크기를 적는다.
    for entry in load_entries(project):
        assert entry.container_path.startswith("fw.zip!/")
        assert entry.bundle_path.startswith("raw/fw.zip/") and len(entry.sha256) == 64
        assert (project.directory / "evidence" / entry.bundle_path).stat().st_size == entry.size


def test_baseline_scope_covers_only_what_the_format_settles(project):
    run_inventory(project)
    found = scopes(project)
    assert found["fw.zip"] == (Scope.EXCLUDED, CONTAINER_REASON)
    assert found["fw.zip.d/rootfs/www/logo.png"] == (Scope.EXCLUDED, "코드가 아닌 파일 (png)")
    assert found["fw.zip.d/rootfs/system/app/Vendor/Vendor.apk"] == (Scope.EXCLUDED, APK_REASON)
    # 코드일 수 있는 것과 무엇인지 모르는 것은 여기서 정하지 않는다.
    for name in ("bin/httpd", "etc/passwd", "etc/init.d/rcS", "www/app.js", "usr/share/blob.dat"):
        assert found[f"fw.zip.d/rootfs/{name}"] == (None, None)
    assert project.store.count_unclassified_files() == 6


def test_extracted_files_are_read_only(project):
    """EXT-10: 추출 산출물은 생성 후 변경하지 않는다."""
    run_inventory(project)
    path = project.directory / "evidence" / "raw/fw.zip/fw.zip.d/rootfs/etc/passwd"
    assert not os.access(path, os.W_OK)


def test_running_again_gives_the_same_inventory_and_keeps_decisions(project):
    """NFR-01."""
    first, _ = run_inventory(project)
    before = [dict(row) for row in project.store.list_files()]
    project.store.set_file_scope(
        inner(project, "rootfs/etc/passwd"), Scope.IN_SCOPE, "사용자가 정함"
    )
    second, skipped = run_inventory(project)
    assert (second.files, second.new_or_changed, skipped) == (first.files, 0, [])
    after = {row["container_path"]: dict(row) for row in project.store.list_files()}
    assert set(after) == {row["container_path"] for row in before}
    assert after[inner(project, "rootfs/etc/passwd")]["scope"] == Scope.IN_SCOPE
    assert first.new_or_changed == first.files


def test_nested_archives_are_unpacked_but_only_so_deep(tmp_path):
    def nest(depth: int) -> bytes:
        data = b"#!/bin/sh\necho deepest\n"
        name = "run.sh"
        for level in range(depth):
            path = tmp_path / f"level{level}.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(name, data)
            data, name = path.read_bytes(), f"inner{level}.zip"
        return data

    source = tmp_path / "fw.zip"
    source.write_bytes(nest(5))
    with create_project(tmp_path / "projects", "demo") as p:
        add_target(p, source)
        _, skipped = run_inventory(p)
        paths = [e.container_path for e in load_entries(p)]
        assert not any(path.endswith("run.sh") for path in paths)  # 상한보다 깊은 곳
        assert any("상한" in line and "풀지 않았다" in line for line in skipped)
        assert sum(path.endswith(".zip") for path in paths) >= 3


def test_dangerous_member_names_are_dropped(tmp_path):
    """NFR-03: 대상 파일은 신뢰하지 않는다. 밖으로 나가는 이름은 버린다."""
    source = tmp_path / "fw.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("../../escape.sh", "#!/bin/sh\n")
        archive.writestr("/abs/passwd", "root::0:0::/:/bin/sh\n")
        archive.writestr("ok/run.sh", "#!/bin/sh\n")
    with create_project(tmp_path / "projects", "demo") as p:
        add_target(p, source)
        _, skipped = run_inventory(p)
        paths = [e.container_path for e in load_entries(p)]
        assert [path for path in paths if path.endswith(".sh")] == ["fw.zip!/fw.zip.d/ok/run.sh"]
        assert sum("위험한 경로" in line for line in skipped) == 2
        assert not (tmp_path / "escape.sh").exists()
        assert not (p.directory / "escape.sh").exists()


def test_symbolic_links_are_counted_but_never_followed(project):
    """NFR-03: 푼 결과에 든 링크가 묶음 밖을 가리켜도 따라가지 않는다."""
    run_inventory(project)
    root = project.directory / "evidence" / "raw/fw.zip/fw.zip.d/rootfs"
    secret = project.directory.parent / "outside.txt"
    secret.write_text("outside\n", encoding="utf-8")
    (root / "etc" / "link-to-outside").symlink_to(secret)
    (root / "linked-dir").symlink_to(project.directory.parent)
    summary, _ = run_inventory(project)
    assert summary.symlinks == 2
    paths = [e.container_path for e in load_entries(project)]
    assert not any("link-to-outside" in path or "linked-dir" in path for path in paths)
    assert summary.files == len(FILES) + 1


# ---------------------------------------------------------------- APK는 꺼내 두기만 한다


def test_apk_is_recognised_by_its_manifest(tmp_path):
    apk = tmp_path / "renamed.bin"
    apk.write_bytes(make_apk())
    plain = make_firmware(tmp_path / "plain.apk", {"a.txt": "a"})
    assert is_apk(apk) and not is_apk(plain)
    broken = tmp_path / "broken.apk"
    broken.write_bytes(b"PK\x03\x04 not really")
    assert not is_apk(broken)


def test_apks_are_set_aside_untouched_for_another_tool(project):
    summary, _ = run_inventory(project)
    folder = project.directory / APKS_DIR
    index = json.loads((folder / APK_INDEX).read_text(encoding="utf-8"))
    assert summary.apks == len(index) == 1
    (item,) = index
    assert item["container_path"] == inner(project, "Vendor.apk")
    assert item["path"] == "fw.zip/fw.zip.d/rootfs/system/app/Vendor/Vendor.apk"
    copy = folder / item["path"]
    assert copy.read_bytes() == FILES["rootfs/system/app/Vendor/Vendor.apk"]
    assert item["size"] == copy.stat().st_size and len(item["sha256"]) == 64
    # APK는 풀지 않는다. 안의 매니페스트와 DEX는 인벤토리에 없다.
    paths = [e.container_path for e in load_entries(project)]
    assert not any("AndroidManifest.xml" in path or "classes.dex" in path for path in paths)
    assert (
        not (project.directory / "evidence/raw/fw.zip/fw.zip.d")
        .joinpath("rootfs/system/app/Vendor/Vendor.apk.d")
        .exists()
    )
    # 다시 실행해도 목록은 그대로이다.
    run_inventory(project)
    assert json.loads((folder / APK_INDEX).read_text(encoding="utf-8")) == index


def test_no_apk_folder_without_apks(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        add_target(p, make_firmware(tmp_path / "fw.zip", {"etc/passwd": "root::0:0::/:/bin/sh\n"}))
        summary, _ = run_inventory(p)
        assert summary.apks == 0 and not (p.directory / APKS_DIR).exists()


# ---------------------------------------------------------------- SquashFS


def fake_squashfs(size: int = 4096) -> bytes:
    """판본 4, 리틀 엔디언의 머리만 갖춘 덩어리. 풀 수는 없다."""
    import struct

    head = bytearray(size)
    head[0:4] = b"hsqs"
    struct.pack_into("<H", head, 28, 4)
    struct.pack_into("<Q", head, 40, size)
    return bytes(head)


def test_squashfs_images_inside_a_blob_are_located(tmp_path):
    image = tmp_path / "fw.bin"
    image.write_bytes(
        b"\x00" * 1000 + fake_squashfs() + b"hsqs junk" + b"\x00" * 200 + fake_squashfs()
    )
    assert squashfs_offsets(image) == [1000, 1000 + 4096 + 9 + 200]
    image.write_bytes(b"hsqs" + b"\x00" * 200)  # 판본과 크기가 맞지 않는 표지
    assert squashfs_offsets(image) == []
    image.write_bytes(b"tiny")
    assert squashfs_offsets(image) == []


@pytest.mark.skipif(
    not (shutil.which("mksquashfs") and shutil.which("unsquashfs") and shutil.which("binwalk")),
    reason="squashfs-tools와 binwalk가 있어야 한다",
)
def test_real_squashfs_image_is_unpacked(tmp_path):
    root = tmp_path / "root"
    (root / "bin").mkdir(parents=True)
    (root / "etc").mkdir()
    (root / "bin" / "vendord").write_bytes(make_elf())
    (root / "etc" / "passwd").write_text("root::0:0::/:/bin/sh\n", encoding="utf-8")
    (root / "bin" / "sh").symlink_to("/bin/vendord")
    image = tmp_path / "rootfs.sqsh"
    made = subprocess.run(
        ["mksquashfs", str(root), str(image), "-quiet", "-noappend"],
        capture_output=True,
        check=False,
    )
    if made.returncode != 0:
        pytest.skip("mksquashfs를 쓸 수 없다")
    firmware = tmp_path / "fw.bin"
    firmware.write_bytes(b"\x00" * 4096 + image.read_bytes())
    with create_project(tmp_path / "projects", "demo") as p:
        add_target(p, firmware)
        summary, _ = run_inventory(p)
        found = scopes(p)
        assert found["fw.bin"] == (Scope.EXCLUDED, CONTAINER_REASON)
        elf = [path for path in found if path.endswith("bin/vendord")]
        assert len(elf) == 1 and any(path.endswith("etc/passwd") for path in found)
        assert summary.symlinks >= 1 and not any(path.endswith("bin/sh") for path in found)
        again, _ = run_inventory(p)
        assert (again.files, again.new_or_changed) == (summary.files, 0)
