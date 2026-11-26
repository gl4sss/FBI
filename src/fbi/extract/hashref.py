"""공개 배포판과의 참조 해시 대조.

공개 구성요소를 그대로 넣었는지를 파일의 해시로 확인한다. 일치하면 검토에서 빼고 알려진
취약점 대조에만 쓴다. 일치하지 않거나 참조가 없으면 아무것도 정하지 않고, 그 사실을
근거로 붙여 범위 선정에 넘긴다.

벤더가 자체 툴체인으로 다시 컴파일한 바이너리는 고치지 않았어도 어느 참조와도 일치하지
않는다. 따라서 불일치는 수정의 증거가 아니다.

참조는 세 곳에서 얻는다.
- 사용자가 준 로컬 해시 목록 (`tools.hash_lists`)
- OpenWrt 패키지 피드: 펌웨어에 opkg의 기록과 `etc/openwrt_release`가 있을 때
- cdnjs: 이름과 버전이 식별된 자바스크립트 라이브러리

바깥에 보내는 것은 배포판의 판본, 아키텍처, 패키지와 라이브러리의 이름과 버전뿐이다.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import re
import tarfile
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from fbi.extract.components import RootFs, find_rootfs
from fbi.extract.filetypes import FileType
from fbi.extract.inventory import load_entries
from fbi.extract.net import CDNJS_HOST, OPENWRT_HOST, http_get
from fbi.models.records import Scope
from fbi.project import EVIDENCE_DIR, Project

STATUS_MATCH = "일치"
STATUS_MISMATCH = "불일치"
STATUS_NONE = "참조 없음"
REASON_PREFIX = "서드파티: 공개 배포판과 해시가 일치한다"

OPENWRT_FEEDS = ("base", "luci", "packages", "routing", "telephony")
CACHE_SUBDIR = "hashref"
MAX_PACKAGE_BYTES = 48 * 1024 * 1024
MAX_MEMBER_BYTES = 256 * 1024 * 1024

Fetch = Callable[[str], bytes]

_SHA256_LINE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")
_SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~-]*$")
_RELEASE = re.compile(r"^\d+\.\d+(?:\.\d+)?(?:-rc\d+)?$")


@dataclass
class HashSummary:
    checked: int = 0
    matched: int = 0
    mismatched: int = 0
    sources: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------- 로컬 목록


def load_hash_lists(paths: tuple[str, ...], base: Path) -> dict[str, str]:
    """`sha256sum`의 출력 형식(`<해시>  <이름>`)으로 된 파일들을 읽는다."""
    known: dict[str, str] = {}
    for raw in paths:
        path = Path(raw) if Path(raw).is_absolute() else base / raw
        if not path.is_file():
            continue
        for line in path.read_text("utf-8", "replace").splitlines():
            match = _SHA256_LINE.match(line.strip())
            if match:
                known.setdefault(match.group(1).lower(), f"{match.group(2).strip()} ({path.name})")
    return known


# ---------------------------------------------------------------- OpenWrt 패키지 피드


def parse_package_index(text: str) -> dict[tuple[str, str], tuple[str, str]]:
    """`Packages` 파일을 (이름, 버전) → (파일 이름, SHA-256)으로 읽는다."""
    index = {}
    for block in re.split(r"\n\s*\n", text):
        fields = {}
        for line in block.splitlines():
            if line[:1] in " \t" or ":" not in line:
                continue
            key, _, value = line.partition(":")
            fields[key.strip()] = value.strip()
        name, version = fields.get("Package"), fields.get("Version")
        filename, digest = fields.get("Filename"), fields.get("SHA256sum")
        if name and version and filename and digest and _SEGMENT.match(filename):
            index[(name, version)] = (filename, digest.lower())
    return index


def ipk_file_hashes(data: bytes) -> dict[str, str]:
    """패키지 파일(ipk) 안의 설치 파일마다 SHA-256을 구한다. 풀어서 쓰지는 않는다."""
    hashes: dict[str, str] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as outer:
        member = next((m for m in outer.getmembers() if m.name.lstrip("./") == "data.tar.gz"), None)
        if member is None or member.size > MAX_MEMBER_BYTES:
            return hashes
        inner_bytes = outer.extractfile(member).read()
    with tarfile.open(fileobj=io.BytesIO(inner_bytes), mode="r:*") as inner:
        total = 0
        for item in inner:
            if not item.isfile():
                continue
            total += item.size
            if total > MAX_MEMBER_BYTES:
                break
            handle = inner.extractfile(item)
            if handle is not None:
                hashes[item.name.lstrip("./")] = hashlib.sha256(handle.read()).hexdigest()
    return hashes


def openwrt_feed_urls(release: dict[str, str]) -> tuple[str, list[str]] | None:
    """판본 표기에서 패키지 피드의 주소를 만든다. 표기가 정식 판본이 아니면 None."""
    version = release.get("DISTRIB_RELEASE", "")
    arch = release.get("DISTRIB_ARCH", "")
    target = release.get("DISTRIB_TARGET", "")
    if release.get("DISTRIB_ID", "OpenWrt") != "OpenWrt" or not _RELEASE.match(version):
        return None
    if not _SEGMENT.match(arch):
        return None
    base = f"https://{OPENWRT_HOST}/releases/{version}"
    feeds = [f"{base}/packages/{arch}/{feed}" for feed in OPENWRT_FEEDS]
    parts = target.split("/")
    if len(parts) == 2 and all(_SEGMENT.match(part) for part in parts):
        feeds.insert(0, f"{base}/targets/{target}/packages")
    return f"OpenWrt {version} ({arch})", feeds


class _Cache:
    def __init__(self, directory: Path) -> None:
        self.directory = directory

    def get(self, key: str):
        path = self.directory / f"{hashlib.sha256(key.encode()).hexdigest()[:24]}.json"
        if path.is_file():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except ValueError:
                return None
        return None

    def put(self, key: str, value) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.directory / f"{hashlib.sha256(key.encode()).hexdigest()[:24]}.json"
        path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")


def _text(data: bytes) -> str:
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    return data.decode("utf-8", "replace")


def openwrt_reference(
    root: RootFs, wanted: set[str], fetch: Fetch, cache: _Cache, summary: HashSummary
) -> dict[str, tuple[str, str]]:
    """루트 기준 경로 → (참조 해시, 출처). `wanted`의 패키지만 내려받는다."""
    urls = openwrt_feed_urls(root.release)
    if urls is None:
        return {}
    label, feeds = urls
    index: dict[tuple[str, str], tuple[str, str, str]] = {}
    reachable = 0
    for feed in feeds:
        cached = cache.get(f"index:{feed}")
        if cached is None:
            try:
                cached = [
                    [name, version, filename, digest]
                    for (name, version), (filename, digest) in parse_package_index(
                        _text(fetch(f"{feed}/Packages"))
                    ).items()
                ]
            except (OSError, ValueError) as exc:
                summary.errors.append(f"{feed}/Packages: {type(exc).__name__}: {exc}")
                continue
            cache.put(f"index:{feed}", cached)
        reachable += 1
        for name, version, filename, digest in cached:
            index.setdefault((name, version), (feed, filename, digest))
    if not reachable:
        return {}
    summary.sources.append(label)
    reference: dict[str, tuple[str, str]] = {}
    for name in sorted(wanted):
        version = root.packages.get(name)
        hit = index.get((name, version))
        if hit is None:
            continue
        feed, filename, digest = hit
        hashes = cache.get(f"ipk:{digest}")
        if hashes is None:
            try:
                data = fetch(f"{feed}/{filename}")
                if len(data) > MAX_PACKAGE_BYTES:
                    raise ValueError("패키지가 너무 크다")
                if hashlib.sha256(data).hexdigest() != digest:
                    raise ValueError("패키지의 해시가 목록과 다르다")
                hashes = ipk_file_hashes(data)
            except (OSError, ValueError, tarfile.TarError, EOFError) as exc:
                summary.errors.append(f"{filename}: {type(exc).__name__}: {exc}")
                continue
            cache.put(f"ipk:{digest}", hashes)
        for path, file_hash in hashes.items():
            reference[path] = (file_hash, f"{label}의 패키지 {name} {version}")
    return reference


# ---------------------------------------------------------------- cdnjs


def cdnjs_reference(name: str, version: str, fetch: Fetch, cache: _Cache) -> list[str] | None:
    """라이브러리의 한 버전에 든 파일들의 SRI 값(`sha512-...`). 그런 버전이 없으면 None."""
    if not (_SEGMENT.match(name) and _SEGMENT.match(version)):
        return None
    key = f"cdnjs:{name}@{version}"
    cached = cache.get(key)
    if cached is None:
        url = f"https://{CDNJS_HOST}/libraries/{name}/{version}?fields=sri"
        cached = sorted(set((json.loads(fetch(url).decode("utf-8")).get("sri") or {}).values()))
        cache.put(key, cached)
    return cached


def sri_sha512(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


# ---------------------------------------------------------------- 실행


def run_hash_check(project: Project, fetch: Fetch | None = None) -> HashSummary:
    """아직 분류되지 않은 파일을 참조 해시와 대조한다. 일치한 파일만 제외한다."""
    store = project.store
    tools = project.config.tools
    fetch = fetch or http_get
    online = tools.hash_lookup == "online"
    evidence = project.directory / EVIDENCE_DIR
    cache = _Cache(project.directory / ".cache" / CACHE_SUBDIR)
    summary = HashSummary()
    entries = [e for e in load_entries(project) if e.scope is None]
    infos = store.file_infos()
    results: dict[str, dict] = {}

    local = load_hash_lists(tools.hash_lists, project.directory)
    if local:
        summary.sources.append("로컬 해시 목록")
    for entry in entries:
        label = local.get(entry.sha256)
        if label:
            results[entry.container_path] = {
                "status": STATUS_MATCH,
                "source": f"로컬 해시 목록의 {label}",
            }

    if online:
        for root in find_rootfs(project, load_entries(project)):
            owned = defaultdict(list)
            for entry in entries:
                if entry.container_path in results or not entry.container_path.startswith(
                    root.prefix
                ):
                    continue
                relative = entry.container_path[len(root.prefix) :]
                owner = root.owners.get(relative)
                if owner:
                    owned[owner].append((relative, entry))
            if not owned:
                continue
            reference = openwrt_reference(root, set(owned), fetch, cache, summary)
            for files in owned.values():
                for relative, entry in files:
                    hit = reference.get(relative)
                    if hit is None:
                        continue
                    status = STATUS_MATCH if hit[0] == entry.sha256 else STATUS_MISMATCH
                    results[entry.container_path] = {"status": status, "source": hit[1]}

        for entry in entries:
            component = infos.get(entry.container_path, {}).get("component", {})
            if entry.container_path in results or entry.file_type is not FileType.JAVASCRIPT:
                continue
            if not component.get("cdnjs") or not component.get("version"):
                continue
            source = f"cdnjs의 {component['cdnjs']} {component['version']}"
            try:
                reference = cdnjs_reference(component["cdnjs"], component["version"], fetch, cache)
            except (OSError, ValueError) as exc:
                summary.errors.append(f"{source}: {type(exc).__name__}: {exc}")
                continue
            if not reference:
                continue
            if "cdnjs" not in summary.sources:
                summary.sources.append("cdnjs")
            digest = sri_sha512((evidence / entry.bundle_path).read_bytes())
            status = STATUS_MATCH if digest in reference else STATUS_MISMATCH
            results[entry.container_path] = {"status": status, "source": source}

    with store.transaction():
        for entry in entries:
            result = results.get(entry.container_path, {"status": STATUS_NONE})
            summary.checked += 1
            info = dict(infos.get(entry.container_path, {}))
            if info.get("hash") != result:
                info["hash"] = result
                store.set_file_info(entry.container_path, info)
            if result["status"] == STATUS_MATCH:
                summary.matched += 1
                store.set_file_scope(
                    entry.container_path, Scope.EXCLUDED, f"{REASON_PREFIX} ({result['source']})"
                )
            elif result["status"] == STATUS_MISMATCH:
                summary.mismatched += 1
        store.log_event(
            "hash_check",
            {
                "checked": summary.checked,
                "matched": summary.matched,
                "mismatched": summary.mismatched,
                "sources": summary.sources,
                "errors": len(summary.errors),
            },
        )
    return summary
