"""입력 수용, 펌웨어 풀기, 파일 인벤토리 (EXT-01, EXT-02, EXT-03, EXT-10, EXT-11, NFR-03).

대상 파일은 신뢰하지 않는 데이터로 다룬다. 풀기만 하고 실행하지 않으며, 푸는 도구는
네트워크를 막고 돌린다. 심볼릭 링크는 따라가지 않는다.

펌웨어 안의 APK는 풀지도 검토하지도 않는다. 프로젝트의 `apks/` 폴더에 그대로 꺼내 두어
사용자가 AAA로 따로 분석할 수 있게 한다.
"""

from __future__ import annotations

import json
import mmap
import os
import shutil
import struct
import subprocess
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from fbi.config import Config
from fbi.extract.base import (
    CONTAINER_SEP,
    RAW_DIR,
    ExtractionError,
    FileEntry,
    make_read_only,
    sha256_file,
)
from fbi.extract.filetypes import NON_CODE_TYPES, FileType, detect
from fbi.extract.sandbox import network_block_available, no_network
from fbi.models.records import Scope
from fbi.project import EVIDENCE_DIR, INPUT_DIR, META_TARGETS, Project

HEAD_BYTES = 8192
APKS_DIR = "apks"
APK_INDEX = "index.json"
CONTAINER_REASON = "압축 파일 또는 펌웨어 이미지. 안의 파일을 따로 분류함"
APK_REASON = "APK. 풀지 않고 apks/ 폴더에 꺼내 두었다. AAA로 따로 분석한다"

# 압축 폭탄과 지나친 중첩을 막는 상한.
MAX_DEPTH = 3
MAX_ENTRIES = 300_000
MAX_TOTAL_BYTES = 16 * 1024**3
MAX_RATIO = 2000
MAX_NESTED_IMAGE_BYTES = 1024 * 1024**2

# 안에 파일 시스템이나 다른 이미지가 들어 있을 수 있는 파일의 확장자.
IMAGE_SUFFIXES = {
    ".img", ".bin", ".fw", ".rom", ".trx", ".chk", ".ubi", ".ubifs", ".jffs2", ".cramfs",
    ".fat", ".ext2", ".ext4", ".sfs", ".sqfs", ".squashfs", ".mbn", ".pkg", ".dav",
}  # fmt: skip
# 푼 결과를 두는 폴더의 접미사. 원본 파일 옆에 만든다.
SUFFIX_ZIP = ".d"
SUFFIX_SQUASHFS = ".root"
SUFFIX_IMAGE = ".nested"


@dataclass(frozen=True)
class InventorySummary:
    files: int
    new_or_changed: int
    by_type: dict[str, int]
    apks: int = 0
    symlinks: int = 0


@dataclass
class _Walk:
    found: list[FileEntry] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    apks: list[dict] = field(default_factory=list)
    # 안의 내용을 옆 폴더에 풀어 놓은 파일(이미지, 압축 파일)의 대상 안 경로.
    containers: set[str] = field(default_factory=set)
    symlinks: int = 0
    entries: int = 0
    total: int = 0

    def take(self, size: int) -> None:
        self.entries += 1
        self.total += size
        if self.entries > MAX_ENTRIES:
            raise ExtractionError(f"파일 수가 상한({MAX_ENTRIES})을 넘는다")
        if self.total > MAX_TOTAL_BYTES:
            raise ExtractionError(f"풀린 크기가 상한({MAX_TOTAL_BYTES}바이트)을 넘는다")


# ---------------------------------------------------------------- 입력 수용 (EXT-01)


def add_target(project: Project, source: Path) -> dict:
    """대상 파일을 프로젝트의 input 폴더로 복사하고 해시를 기록한다."""
    source = Path(source)
    if not source.is_file():
        raise ExtractionError(f"파일을 찾을 수 없다: {source}")
    name = source.name
    digest = sha256_file(source)
    targets = project.store.get_meta(META_TARGETS, [])
    for target in targets:
        if target["name"] == name:
            if target["sha256"] == digest:
                return target
            raise ExtractionError(
                f"같은 이름의 다른 파일이 이미 등록되어 있다: {name}. "
                "새 버전의 펌웨어는 새 프로젝트로 만든다."
            )
    destination = project.directory / INPUT_DIR / name
    shutil.copyfile(source, destination)
    make_read_only(destination)
    record = {"name": name, "sha256": digest, "size": destination.stat().st_size}
    with project.store.transaction():
        project.store.set_meta(META_TARGETS, [*targets, record])
        project.store.log_event("target_added", record)
    return record


# ---------------------------------------------------------------- 푸는 도구


def find_tool(name: str, configured: str | None) -> str | None:
    if configured:
        return configured if Path(configured).is_file() else None
    return shutil.which(name)


def _run_tool(command: list[str], timeout: int) -> tuple[int | None, str]:
    """외부 도구를 네트워크를 막고 돌린다. (종료 코드, 출력의 끝부분)을 돌려준다."""
    if network_block_available():
        command = no_network(command)
    try:
        proc = subprocess.run(
            command, capture_output=True, text=True, errors="replace", timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        return None, f"시간 제한({timeout}초)을 넘었다"
    return proc.returncode, (proc.stdout + proc.stderr)[-600:].strip()


def _has_files(directory: Path) -> bool:
    """폴더 아래에 일반 파일이 하나라도 있는지 본다. 심볼릭 링크는 세지 않는다."""
    for current, _folders, names in os.walk(directory, followlinks=False):
        for name in names:
            path = Path(current) / name
            if not path.is_symlink() and path.is_file():
                return True
    return False


def squashfs_offsets(path: Path) -> list[int]:
    """이미지 안에 든 SquashFS(판본 4, 리틀 엔디언)의 시작 위치를 찾는다.

    binwalk가 SquashFS를 풀 도구를 찾지 못해 넘어가는 일이 있어, 표지를 직접 찾아
    `unsquashfs`로 푼다. 머리의 판본과 크기가 맞는 것만 고른다.
    """
    size = path.stat().st_size
    if size < 96:
        return []
    offsets = []
    with open(path, "rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
        position = data.find(b"hsqs")
        while position != -1 and len(offsets) < 16:
            if position + 96 <= size:
                major = struct.unpack_from("<H", data, position + 28)[0]
                used = struct.unpack_from("<Q", data, position + 40)[0]
                if major == 4 and 96 <= used <= size - position:
                    offsets.append(position)
                    position = data.find(b"hsqs", position + used)
                    continue
            position = data.find(b"hsqs", position + 4)
    return offsets


def _open_up(directory: Path) -> None:
    """푼 폴더를 소유자가 읽고 들어갈 수 있게 한다. 권한이 0인 채로 풀리는 항목이 있다."""
    for current, folders, names in os.walk(directory, followlinks=False):
        for name in folders + names:
            path = Path(current) / name
            if path.is_symlink():
                continue
            mode = path.stat().st_mode
            wanted = mode | (0o700 if path.is_dir() else 0o400)
            if wanted != mode:
                os.chmod(path, wanted & 0o7777)


def is_apk(path: Path) -> bool:
    """APK인지 본다. 이름이 아니라 안에 매니페스트가 있는지로 가린다."""
    try:
        with zipfile.ZipFile(path) as zf:
            return "AndroidManifest.xml" in zf.namelist()
    except (zipfile.BadZipFile, OSError):
        return False


def _safe_member_path(name: str) -> PurePosixPath | None:
    """압축 파일 안의 이름을 안전한 상대 경로로 바꾼다. 밖으로 나가는 이름은 버린다."""
    name = name.replace("\\", "/")
    parts = [p for p in PurePosixPath(name).parts if p not in ("", ".")]
    if not parts or name.startswith("/") or ".." in parts:
        return None
    if any(":" in part for part in parts[:1]):
        return None
    return PurePosixPath(*parts)


def _unzip(archive: Path, out_dir: Path, label: str, walk: _Walk) -> bool:
    try:
        zf = zipfile.ZipFile(archive)
    except (zipfile.BadZipFile, OSError) as exc:
        walk.skipped.append(f"{label}: 압축을 풀 수 없다 ({exc})")
        return False
    with zf:
        for info in sorted(zf.infolist(), key=lambda i: i.filename):
            if info.is_dir():
                continue
            member = _safe_member_path(info.filename)
            if member is None:
                walk.skipped.append(f"{label}{CONTAINER_SEP}{info.filename}: 위험한 경로")
                continue
            if info.compress_size and info.file_size / info.compress_size > MAX_RATIO:
                walk.skipped.append(f"{label}{CONTAINER_SEP}{info.filename}: 압축률이 비정상적이다")
                continue
            target = out_dir / member
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                target.chmod(0o644)
            with zf.open(info) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
    return True


def _head_type(path: Path) -> FileType:
    try:
        with open(path, "rb") as handle:
            return detect(handle.read(HEAD_BYTES), path.name)
    except OSError:
        return FileType.UNKNOWN


def _expansion_of(path: Path, file_type: FileType, forced: bool) -> str | None:
    """이 파일을 풀어야 하면 결과 폴더의 접미사를 돌려준다."""
    if file_type is FileType.ZIP:
        return None if is_apk(path) else SUFFIX_ZIP
    if file_type is FileType.SQUASHFS:
        return SUFFIX_SQUASHFS
    if file_type is FileType.ELF:
        return None
    if forced or path.suffix.lower() in IMAGE_SUFFIXES:
        return SUFFIX_IMAGE
    return None


def _is_expansion_dir(path: Path) -> bool:
    for suffix in (SUFFIX_ZIP, SUFFIX_SQUASHFS, SUFFIX_IMAGE):
        if path.name.endswith(suffix) and path.with_name(path.name[: -len(suffix)]).is_file():
            return True
    return False


def expand(root: Path, config: Config, walk: _Walk, forced: set[Path] | None = None) -> None:
    """`root` 아래의 압축 파일과 이미지를 옆 폴더에 푼다. 깊이와 크기에 상한을 둔다.

    결과 폴더가 이미 있으면 다시 풀지 않으므로, 여러 번 실행해도 결과가 같다.
    """
    binwalk = find_tool("binwalk", config.tools.binwalk)
    unsquashfs = find_tool("unsquashfs", config.tools.unsquashfs)
    timeout = config.tools.extraction_timeout_seconds
    forced = forced or set()
    queue: list[tuple[Path, int]] = [(root, 1)]
    while queue:
        directory, depth = queue.pop(0)
        for current, folders, names in os.walk(directory, followlinks=False):
            here = Path(current)
            # 푼 결과 폴더는 깊이를 세며 따로 들어간다.
            folders[:] = sorted(
                n
                for n in folders
                if not (here / n).is_symlink() and not _is_expansion_dir(here / n)
            )
            for name in sorted(names):
                path = here / name
                if path.is_symlink() or not path.is_file():
                    continue
                suffix = _expansion_of(path, _head_type(path), path in forced)
                if suffix is None:
                    continue
                label = path.relative_to(root).as_posix()
                destination = path.with_name(path.name + suffix)
                if destination.is_dir() and _has_files(destination):
                    queue.append((destination, depth + 1))
                    continue
                if depth > MAX_DEPTH:
                    walk.skipped.append(f"{label}: 중첩이 상한({MAX_DEPTH})을 넘어 풀지 않았다")
                    continue
                if path.stat().st_size > MAX_NESTED_IMAGE_BYTES and path not in forced:
                    walk.skipped.append(f"{label}: 크기가 상한을 넘어 풀지 않았다")
                    continue
                if destination.exists():
                    shutil.rmtree(destination)
                ok = False
                if suffix == SUFFIX_ZIP:
                    ok = _unzip(path, destination, label, walk)
                else:
                    use_unsquashfs = suffix == SUFFIX_SQUASHFS and unsquashfs is not None
                    tool = unsquashfs if use_unsquashfs else binwalk
                    if tool is None:
                        wanted = (
                            "unsquashfs 또는 binwalk" if suffix == SUFFIX_SQUASHFS else "binwalk"
                        )
                        raise ExtractionError(
                            f"{wanted}를 찾을 수 없어 {label}을 풀 수 없다. 설치하거나 "
                            "프로젝트 설정의 [tools]에 경로를 적은 뒤 다시 실행한다."
                        )
                    if use_unsquashfs:
                        command = [
                            tool, "-quiet", "-no-progress", "-no-xattrs", "-ignore-errors",
                            "-dest", str(destination), str(path),
                        ]  # fmt: skip
                    else:
                        destination.mkdir()
                        command = [tool, "--extract", "--quiet", "-C", str(destination), str(path)]
                    code, tail = _run_tool(command, timeout)
                    if suffix == SUFFIX_IMAGE and unsquashfs is not None:
                        # binwalk가 풀지 못한 SquashFS를 직접 푼다.
                        for offset in squashfs_offsets(path):
                            inner = destination / f"squashfs-{offset:x}"
                            if any(destination.glob(f"*.extracted/{offset:X}/*-root")):
                                continue
                            _run_tool(
                                [
                                    unsquashfs, "-quiet", "-no-progress", "-no-xattrs",
                                    "-ignore-errors", "-o", str(offset),
                                    "-dest", str(inner), str(path),
                                ],
                                timeout,
                            )  # fmt: skip
                    if destination.is_dir():
                        _open_up(destination)
                    ok = destination.is_dir() and _has_files(destination)
                    if not ok:
                        why = tail or f"종료 코드 {code}"
                        walk.skipped.append(f"{label}: 풀어도 나온 파일이 없다 ({why[-200:]})")
                    elif code:
                        walk.skipped.append(f"{label}: 일부만 풀렸다 (종료 코드 {code})")
                if ok:
                    queue.append((destination, depth + 1))
                elif destination.is_dir():
                    shutil.rmtree(destination, ignore_errors=True)


# ---------------------------------------------------------------- 인벤토리


def _record(path: Path, container_path: str, bundle_path: str, walk: _Walk) -> None:
    file_type = _head_type(path)
    if file_type is FileType.ZIP and is_apk(path):
        file_type = FileType.APK
    size = path.stat().st_size
    walk.take(size)
    mode = path.stat().st_mode & 0o7777
    make_read_only(path)
    entry = FileEntry(
        container_path=container_path,
        bundle_path=bundle_path,
        sha256=sha256_file(path),
        file_type=file_type,
        size=size,
        mode=mode,
    )
    walk.found.append(entry)
    if file_type is FileType.APK:
        walk.apks.append({"entry": entry, "path": path})
    elif any(
        path.with_name(path.name + suffix).is_dir()
        for suffix in (SUFFIX_ZIP, SUFFIX_SQUASHFS, SUFFIX_IMAGE)
    ):
        walk.containers.add(container_path)


def _walk_target(root: Path, target: str, walk: _Walk) -> None:
    bundle_prefix = f"{RAW_DIR}/{target}"
    for current, folders, names in os.walk(root, followlinks=False):
        here = Path(current)
        kept = []
        for name in sorted(folders):
            if (here / name).is_symlink():
                walk.symlinks += 1
            else:
                kept.append(name)
        folders[:] = kept
        for name in sorted(names):
            path = here / name
            if path.is_symlink():
                walk.symlinks += 1
                continue
            if not path.is_file():
                continue
            try:
                relative = path.relative_to(root).as_posix()
                relative.encode("utf-8")
            except (UnicodeEncodeError, ValueError):
                walk.skipped.append(f"{target}: 이름을 읽을 수 없는 파일을 건너뛰었다")
                continue
            if "\\" in relative or ".." in PurePosixPath(relative).parts:
                walk.skipped.append(f"{target}: 다룰 수 없는 이름의 파일을 건너뛰었다")
                continue
            try:
                _record(
                    path,
                    f"{target}{CONTAINER_SEP}{relative}",
                    f"{bundle_prefix}/{relative}",
                    walk,
                )
            except OSError as exc:
                walk.skipped.append(f"{target}{CONTAINER_SEP}{relative}: 읽을 수 없다 ({exc})")


def _baseline_scope(entry: FileEntry) -> tuple[Scope, str] | None:
    """형식만으로 검토 대상이 아님이 분명한 파일의 분류. 나머지는 뒤의 단계가 정한다."""
    if entry.file_type is FileType.APK:
        return Scope.EXCLUDED, APK_REASON
    if entry.file_type in NON_CODE_TYPES:
        return Scope.EXCLUDED, f"코드가 아닌 파일 ({entry.file_type})"
    if entry.file_type in (FileType.ZIP, FileType.SQUASHFS):
        return Scope.EXCLUDED, CONTAINER_REASON
    return None


def export_apks(project: Project, apks: list[dict]) -> int:
    """펌웨어 안의 APK를 프로젝트의 `apks/` 폴더로 복사하고 목록을 쓴다."""
    directory = project.directory / APKS_DIR
    listing = []
    for item in sorted(apks, key=lambda a: a["entry"].container_path):
        entry: FileEntry = item["entry"]
        relative = f"{entry.target}/{entry.inner_path}"
        destination = directory / relative
        if not destination.is_file() or sha256_file(destination) != entry.sha256:
            destination.parent.mkdir(parents=True, exist_ok=True)
            if destination.exists():
                destination.chmod(0o644)
            shutil.copyfile(item["path"], destination)
        listing.append(
            {
                "path": relative,
                "container_path": entry.container_path,
                "sha256": entry.sha256,
                "size": entry.size,
            }
        )
    if listing or directory.is_dir():
        directory.mkdir(exist_ok=True)
        data = json.dumps(listing, ensure_ascii=False, indent=2) + "\n"
        (directory / APK_INDEX).write_text(data, encoding="utf-8")
    return len(listing)


def run_inventory(project: Project) -> tuple[InventorySummary, list[str]]:
    """등록된 대상을 모두 풀어 인벤토리를 만든다. 여러 번 실행해도 결과가 같다."""
    targets = project.store.get_meta(META_TARGETS, [])
    if not targets:
        raise ExtractionError("등록된 대상이 없다. 먼저 대상 파일을 추가한다.")
    evidence = project.directory / EVIDENCE_DIR
    walk = _Walk()
    for target in sorted(targets, key=lambda t: t["name"]):
        source = project.directory / INPUT_DIR / target["name"]
        if sha256_file(source) != target["sha256"]:
            raise ExtractionError(f"대상 파일이 등록한 뒤에 바뀌었다: {target['name']}")
        root = evidence / RAW_DIR / target["name"]
        copy = root / target["name"]
        if not copy.is_file() or sha256_file(copy) != target["sha256"]:
            root.mkdir(parents=True, exist_ok=True)
            if copy.exists():
                copy.chmod(0o644)
            shutil.copyfile(source, copy)
        # 대상 자체는 확장자와 관계없이 이미지로 보고 푼다.
        expand(root, project.config, walk, forced={copy})
        _walk_target(root, target["name"], walk)

    changed = 0
    by_type: dict[str, int] = {}
    with project.store.transaction():
        for entry in walk.found:
            by_type[entry.file_type] = by_type.get(entry.file_type, 0) + 1
            is_new = project.store.record_file(
                entry.container_path,
                entry.sha256,
                entry.file_type,
                entry.bundle_path,
                entry.size,
                entry.mode,
            )
            changed += int(is_new)
            baseline = _baseline_scope(entry)
            if baseline is None and entry.container_path in walk.containers:
                baseline = (Scope.EXCLUDED, CONTAINER_REASON)
            if is_new and baseline is not None:
                project.store.set_file_scope(entry.container_path, *baseline)
        project.store.log_event(
            "inventory",
            {
                "files": len(walk.found),
                "new_or_changed": changed,
                "skipped": len(walk.skipped),
                "apks": len(walk.apks),
                "symlinks": walk.symlinks,
            },
        )
    apks = export_apks(project, walk.apks)
    summary = InventorySummary(
        len(walk.found), changed, dict(sorted(by_type.items())), apks, walk.symlinks
    )
    return summary, walk.skipped


def load_entries(project: Project) -> list[FileEntry]:
    def selected(row) -> bool:
        info = json.loads(row["info"]) if row["info"] else {}
        return (info.get("triage") or {}).get("decision") == "검토"

    return [
        FileEntry(
            container_path=row["container_path"],
            bundle_path=row["bundle_path"],
            sha256=row["sha256"],
            file_type=FileType(row["file_type"]),
            size=row["size"],
            scope=row["scope"],
            mode=row["mode"] or 0,
            selected=selected(row),
        )
        for row in project.store.list_files()
    ]
