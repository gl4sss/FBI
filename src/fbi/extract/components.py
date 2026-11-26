"""파일마다 구성요소 식별 정보를 모은다 (SCP-01, SCP-13).

모두 기계적으로 읽은 사실이다. 여기서 범위를 정하지는 않는다. 참조 해시 대조
(`hashref`)와 범위 선정(`triage`)이 이 정보를 쓴다.
"""

from __future__ import annotations

import fnmatch
import re
from collections import defaultdict
from dataclasses import dataclass
from importlib import resources
from pathlib import Path, PurePosixPath

from fbi.extract.base import FileEntry
from fbi.extract.elf import read_elf
from fbi.extract.filetypes import CONFIG_TYPES, SCRIPT_TYPES, FileType
from fbi.extract.inventory import load_entries
from fbi.project import EVIDENCE_DIR, Project

# 버전 표기를 찾느라 읽는 파일 크기의 상한.
SCAN_MAX_BYTES = 64 * 1024 * 1024
JS_HEAD_BYTES = 4096
REFERENCE_MAX_BYTES = 2 * 1024 * 1024
REFERENCE_LIMIT = 5
# 가져오는 함수 가운데 선정의 근거로 보여 줄 만한 것.
NOTABLE_IMPORTS = (
    "system", "popen", "execve", "execl", "execlp", "execv", "execvp", "fork", "dlopen",
    "socket", "bind", "listen", "accept", "recv", "recvfrom", "recvmsg",
    "strcpy", "strcat", "sprintf", "vsprintf", "gets", "sscanf", "scanf", "memcpy",
    "setuid", "setgid", "chroot", "mount", "ioctl", "mmap",
    "nvram_get", "nvram_set", "nvram_bufget", "nvram_bufset", "getenv",
)  # fmt: skip
_OPKG_DIRS = ("usr/lib/opkg", "var/lib/opkg", "lib/opkg")
_PACKAGE_RECORD_DIRS = ("lib/opkg", "lib/dpkg")
_PACKAGE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]*$")
_VERSION = re.compile(r"^[0-9][A-Za-z0-9+.:~_-]*$")


@dataclass(frozen=True)
class ComponentRule:
    pattern: str
    label: str
    cpe: str | None
    version: re.Pattern[bytes] | None


@dataclass(frozen=True)
class JsRule:
    cdnjs: str
    npm: str
    label: str
    filename: re.Pattern[str] | None
    banner: re.Pattern[str] | None


def _lines(name: str) -> list[list[str]]:
    text = resources.files("fbi.resources.components").joinpath(name).read_text(encoding="utf-8")
    rows = []
    for line in text.splitlines():
        if line.strip() and not line.startswith("#"):
            rows.append([part.strip() for part in line.split("\t")])
    return rows


def component_rules() -> list[ComponentRule]:
    rules = []
    for row in _lines("components.txt"):
        row += [""] * (4 - len(row))
        rules.append(
            ComponentRule(
                row[0],
                row[1],
                None if row[2] in ("", "-") else row[2],
                re.compile(row[3].encode()) if row[3] else None,
            )
        )
    return rules


def js_rules() -> list[JsRule]:
    rules = []
    for row in _lines("js_libs.txt"):
        row += [""] * (5 - len(row))
        rules.append(
            JsRule(
                row[0],
                row[1],
                row[2],
                re.compile(row[3], re.I) if row[3] else None,
                re.compile(row[4]) if row[4] else None,
            )
        )
    return rules


def _first_group(match: re.Match) -> str | None:
    for group in match.groups():
        if group:
            return group.decode() if isinstance(group, bytes) else group
    return None


def identify_native(name: str, data: bytes, rules: list[ComponentRule]) -> dict | None:
    """파일 이름이 알려진 구성요소의 것이면 이름과, 본문에 남은 버전 표기를 돌려준다."""
    for rule in rules:
        if not fnmatch.fnmatchcase(name, rule.pattern):
            continue
        found = {"name": rule.label, "evidence": f"파일 이름이 `{rule.pattern}`에 해당한다"}
        if rule.cpe:
            found["cpe"] = rule.cpe
        if rule.version is not None:
            match = rule.version.search(data)
            version = _first_group(match) if match else None
            if version:
                found["version"] = version
                found["evidence"] += (
                    f". 본문에 버전 표기 `{match.group(0).decode(errors='replace').strip()}`가 있다"
                )
        return found
    return None


def identify_js(name: str, head: str, rules: list[JsRule]) -> dict | None:
    for rule in rules:
        by_name = rule.filename.match(name) if rule.filename else None
        by_banner = rule.banner.search(head) if rule.banner else None
        if not by_name and not by_banner:
            continue
        # 머리 주석의 버전이 파일 이름의 버전보다 믿을 만하다.
        version = (_first_group(by_banner) if by_banner else None) or (
            _first_group(by_name) if by_name else None
        )
        if not version:
            continue
        basis = "머리 주석" if by_banner else "파일 이름"
        return {
            "name": rule.label,
            "version": version,
            "npm": rule.npm,
            "cdnjs": rule.cdnjs,
            "evidence": f"{basis}의 버전 표기",
        }
    return None


# ---------------------------------------------------------------- 패키지 관리자의 기록


def _stanzas(text: str) -> list[dict[str, str]]:
    items = []
    for block in re.split(r"\n\s*\n", text):
        fields = {}
        for line in block.splitlines():
            if line[:1] in " \t" or ":" not in line:
                continue
            key, _, value = line.partition(":")
            fields[key.strip()] = value.strip()
        if fields:
            items.append(fields)
    return items


def read_release(text: str) -> dict[str, str]:
    """`etc/openwrt_release`의 `KEY='value'` 줄을 읽는다."""
    values = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip()] = value.strip().strip("'\"")
    return values


@dataclass(frozen=True)
class RootFs:
    """펌웨어 안의 루트 파일 시스템 하나. opkg의 기록이 있는 곳을 루트로 본다."""

    prefix: str  # 대상 안 경로의 접두사. `/`로 끝난다.
    release: dict[str, str]
    packages: dict[str, str]  # 패키지 이름 → 버전
    owners: dict[str, str]  # 루트 기준 경로 → 패키지 이름


def find_rootfs(project: Project, entries: list[FileEntry]) -> list[RootFs]:
    evidence = project.directory / EVIDENCE_DIR
    by_path = {entry.container_path: entry for entry in entries}
    roots = []
    for entry in entries:
        for opkg_dir in _OPKG_DIRS:
            if not entry.container_path.endswith(f"/{opkg_dir}/status"):
                continue
            prefix = entry.container_path[: -len(f"{opkg_dir}/status")]
            status = (evidence / entry.bundle_path).read_text("utf-8", "replace")
            packages = {}
            for stanza in _stanzas(status):
                name, version = stanza.get("Package", ""), stanza.get("Version", "")
                if _PACKAGE_NAME.match(name) and _VERSION.match(version):
                    packages[name] = version
            owners = {}
            for name in packages:
                listing = by_path.get(f"{prefix}{opkg_dir}/info/{name}.list")
                if listing is None:
                    continue
                text = (evidence / listing.bundle_path).read_text("utf-8", "replace")
                for line in text.splitlines():
                    path = line.strip().lstrip("/")
                    if path:
                        owners[path] = name
            release_entry = by_path.get(f"{prefix}etc/openwrt_release")
            release = (
                read_release((evidence / release_entry.bundle_path).read_text("utf-8", "replace"))
                if release_entry
                else {}
            )
            roots.append(RootFs(prefix, release, packages, owners))
            # `usr/lib/opkg`는 `lib/opkg`로도 끝난다. 먼저 맞은 긴 쪽만 루트로 본다.
            break
    return sorted(roots, key=lambda r: r.prefix)


# ---------------------------------------------------------------- 참조 (누가 이 파일을 가리키는가)


def find_references(project: Project, entries: list[FileEntry]) -> dict[str, list[str]]:
    """실행 파일과 스크립트의 이름이 다른 텍스트 파일에 나오는 곳. 선정의 길잡이로만 쓴다."""
    evidence = project.directory / EVIDENCE_DIR
    wanted: dict[str, list[str]] = defaultdict(list)
    for entry in entries:
        if entry.file_type is FileType.ELF or entry.file_type in SCRIPT_TYPES:
            name = PurePosixPath(entry.inner_path).name
            if len(name) >= 4 and ".so" not in name:
                wanted[name].append(entry.container_path)
    if not wanted:
        return {}
    pattern = re.compile(
        rb"(?<![\w.-])(" + b"|".join(re.escape(n.encode()) for n in sorted(wanted)) + rb")(?![\w-])"
    )
    found: dict[str, set[str]] = defaultdict(set)
    for entry in entries:
        text_like = entry.file_type in SCRIPT_TYPES or entry.file_type in CONFIG_TYPES
        if not text_like or entry.size > REFERENCE_MAX_BYTES:
            continue
        # 패키지 관리자의 파일 목록은 설치된 모든 파일을 적으므로 참조로 세지 않는다.
        if any(f"/{part}/" in f"/{entry.inner_path}" for part in _PACKAGE_RECORD_DIRS):
            continue
        data = (evidence / entry.bundle_path).read_bytes()
        own = PurePosixPath(entry.inner_path).name
        for name in {m.decode() for m in pattern.findall(data)}:
            if name != own:
                found[name].add(entry.inner_path)
    result = {}
    for name, paths in wanted.items():
        refs = sorted(found.get(name, ()))
        if refs:
            for path in paths:
                result[path] = refs
    return result


# ---------------------------------------------------------------- 모으기


def collect(project: Project) -> dict[str, dict]:
    """아직 분류되지 않은 파일의 식별 정보를 모아 저장소에 적는다."""
    store = project.store
    evidence = project.directory / EVIDENCE_DIR
    entries = load_entries(project)
    native_rules = component_rules()
    script_rules = js_rules()
    roots = find_rootfs(project, entries)
    references = find_references(project, entries)
    existing = store.file_infos()
    infos: dict[str, dict] = {}
    for entry in entries:
        old = existing.get(entry.container_path, {})
        info: dict = {key: old[key] for key in ("hash", "triage") if key in old}
        path: Path = evidence / entry.bundle_path
        name = PurePosixPath(entry.inner_path).name
        if entry.file_type is FileType.ELF:
            elf = read_elf(path)
            if elf is not None:
                notable = [n for n in NOTABLE_IMPORTS if n in elf.imported_functions]
                info["elf"] = {
                    "arch": elf.arch,
                    "type": elf.elf_type,
                    "stripped": elf.stripped,
                    "needed": list(elf.needed),
                    "exported": len(elf.exported_functions),
                    "imported": len(elf.imported_functions),
                    "notable_imports": notable,
                }
            data = path.read_bytes() if entry.size <= SCAN_MAX_BYTES else b""
            component = identify_native(name, data, native_rules)
            if component:
                info["component"] = component
        elif entry.file_type is FileType.JAVASCRIPT:
            with open(path, "rb") as handle:
                head = handle.read(JS_HEAD_BYTES).decode("utf-8", "replace")
            component = identify_js(name, head, script_rules)
            if component:
                info["component"] = component
        if entry.mode & 0o6000:
            info["setuid"] = True
        for root in roots:
            if not entry.container_path.startswith(root.prefix):
                continue
            owner = root.owners.get(entry.container_path[len(root.prefix) :])
            if owner:
                info["package"] = {
                    "manager": "opkg",
                    "name": owner,
                    "version": root.packages[owner],
                }
            break
        refs = references.get(entry.container_path)
        if refs:
            info["referenced_by"] = refs[:REFERENCE_LIMIT]
            info["reference_count"] = len(refs)
        if info:
            infos[entry.container_path] = info
    with store.transaction():
        for container_path, info in infos.items():
            if existing.get(container_path) != info:
                store.set_file_info(container_path, info)
    return infos
