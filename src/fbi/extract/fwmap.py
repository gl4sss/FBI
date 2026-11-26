"""펌웨어 지도 (EXT-17).

추출 단계에서 기계적으로 만드는 펌웨어의 구조 요약이다. 검토와 취약점 키우기의 프롬프트에
참고 자료로 들어간다 (REV-24). 같은 입력에서는 항상 같은 지도가 나온다.

비밀번호 해시 같은 비밀값은 싣지 않는다. 계정은 이름과 상태만 적는다.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import PurePosixPath

from fbi.extract.base import EXTRACTED_DIR, write_artifact
from fbi.extract.components import find_rootfs
from fbi.extract.filetypes import FileType
from fbi.extract.inventory import APKS_DIR, load_entries
from fbi.models.records import Scope
from fbi.project import EVIDENCE_DIR, Project

FIRMWARE_MAP_JSON = f"{EXTRACTED_DIR}/firmware-map.json"
LIST_LIMIT = 80

_STARTUP = re.compile(
    r"(^|/)(etc/(init\.d|rc\.d|rc\d?\.d|init|systemd/system)/|etc/(inittab|rc\.local|rcS)$|"
    r"etc/crontabs?/|usr/lib/systemd/system/|lib/systemd/system/)"
)
_WEB_DIRS = ("www", "web", "htdocs", "html", "webroot", "cgi-bin")
_LISTEN = {"bind", "listen", "accept"}
_RECEIVE = {"recv", "recvfrom", "recvmsg"}


def _accounts(text: str, shadow: dict[str, str]) -> list[dict]:
    rows = []
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) < 7 or line.startswith("#"):
            continue
        name, field = parts[0], parts[1]
        if field in ("x", "*x*") and name in shadow:
            field = shadow[name]
        if field == "":
            state = "비밀번호 없음"
        elif field in ("x", "*", "!", "!!", "*x*") or field.startswith(("!", "*")):
            state = "잠김 또는 다른 곳에 저장"
        else:
            state = "비밀번호 해시 있음"
        rows.append({"name": name, "uid": parts[2], "shell": parts[6].strip(), "password": state})
    return rows


def build_firmware_map(project: Project) -> dict:
    store = project.store
    evidence = project.directory / EVIDENCE_DIR
    entries = load_entries(project)
    infos = store.file_infos()

    architectures: Counter = Counter()
    listeners, setuid, startup, components = [], [], [], []
    web: Counter = Counter()
    selected = []
    by_scope: Counter = Counter()
    passwd: dict[str, str] = {}
    shadow: dict[str, dict[str, str]] = {}
    for entry in entries:
        info = infos.get(entry.container_path, {})
        inner = entry.inner_path
        reason = store.scalar(
            "SELECT reason FROM files WHERE container_path = ?", [entry.container_path]
        )
        if entry.scope is None:
            key = "미분류"
        elif entry.scope == Scope.IN_SCOPE:
            key = str(entry.scope)
        else:
            label = (reason or "").split(":", 1)[0].split(".", 1)[0].split(" (", 1)[0]
            key = f"{entry.scope} / {label}"
        by_scope[key] += 1
        elf = info.get("elf")
        if elf:
            architectures[elf["arch"]] += 1
            imports = set(elf.get("notable_imports", ()))
            if entry.scope == Scope.IN_SCOPE and _LISTEN & imports and _RECEIVE & imports:
                listeners.append(inner)
        if info.get("setuid"):
            setuid.append(inner)
        if _STARTUP.search(inner) and entry.file_type is not FileType.ELF:
            startup.append(inner)
        parts = PurePosixPath(inner).parts
        for index, part in enumerate(parts[:-1]):
            if part in _WEB_DIRS:
                web["/".join(parts[: index + 1])] += 1
                break
        component = info.get("component")
        if component:
            components.append(
                {
                    "name": component["name"],
                    "version": component.get("version"),
                    "path": inner,
                    "hash": (info.get("hash") or {}).get("status"),
                    "scope": entry.scope,
                }
            )
        if entry.scope == Scope.IN_SCOPE:
            item = {"path": inner, "type": str(entry.file_type)}
            triage = info.get("triage") or {}
            if triage.get("category"):
                item["category"] = triage["category"]
            if elf:
                item["arch"] = elf["arch"]
                if elf.get("needed"):
                    item["needed"] = elf["needed"]
            if info.get("referenced_by"):
                item["referenced_by"] = info["referenced_by"]
            selected.append(item)
        if inner.endswith("etc/passwd"):
            passwd[inner[: -len("etc/passwd")]] = (evidence / entry.bundle_path).read_text(
                "utf-8", "replace"
            )
        elif inner.endswith("etc/shadow"):
            fields = {}
            text = (evidence / entry.bundle_path).read_text("utf-8", "replace")
            for line in text.splitlines():
                parts2 = line.split(":")
                if len(parts2) > 1:
                    fields[parts2[0]] = parts2[1]
            shadow[inner[: -len("etc/shadow")]] = fields

    unit_counts: Counter = Counter()
    for row in store.query("SELECT scope, code_kind, COUNT(*) AS n FROM units GROUP BY 1, 2"):
        unit_counts[f"{row['scope']} / {row['code_kind']}"] = row["n"]

    apks = sum(1 for e in entries if e.file_type is FileType.APK)
    firmware_map = {
        "targets": store.get_meta("targets", []),
        "root_filesystems": [
            {
                "path": root.prefix.split("!/", 1)[-1],
                "release": root.release,
                "packages": len(root.packages),
            }
            for root in find_rootfs(project, entries)
        ],
        "architectures": dict(sorted(architectures.items())),
        "files_by_scope": dict(sorted(by_scope.items())),
        "unit_counts": dict(sorted(unit_counts.items())),
        "review_targets": sorted(selected, key=lambda item: item["path"])[: LIST_LIMIT * 3],
        "review_target_total": len(selected),
        "network_listeners": sorted(listeners)[:LIST_LIMIT],
        "startup_files": sorted(startup)[:LIST_LIMIT],
        "web_directories": [
            {"path": path, "files": count} for path, count in sorted(web.items())[:LIST_LIMIT]
        ],
        "setuid_files": sorted(setuid)[:LIST_LIMIT],
        "accounts": [
            {"root": root, "accounts": _accounts(text, shadow.get(root, {}))}
            for root, text in sorted(passwd.items())
        ],
        "public_components": sorted(components, key=lambda item: (item["name"], item["path"]))[
            : LIST_LIMIT * 2
        ],
        "apks": {"count": apks, "directory": APKS_DIR if apks else None},
    }
    data = json.dumps(firmware_map, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    write_artifact(evidence / FIRMWARE_MAP_JSON, data.encode())
    digest = hashlib.sha256(data.encode()).hexdigest()
    store.record_artifact(FIRMWARE_MAP_JSON, digest, "fbi", "firmware-map")
    return firmware_map
