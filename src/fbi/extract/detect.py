"""남은 파일의 처리: 복원이 필요한 형식, 풀지 못한 덩어리, 자료 파일 (EXT-03, EXT-09).

검토할 수 있는 유형(ELF, 스크립트, 설정)이 아니어서 범위 선정의 후보가 되지 못한 파일을
다룬다. 시스템이 스스로 읽을 수 있는 형태로 만들지 못하는 것은 사용자에게 자료를 요청하고,
코드가 아닌 것으로 보이는 파일은 한 번의 판단 요청으로 제외 여부를 묻는다. 어느 쪽이든
사용자가 정하기 전에는 분류하지 않은 채로 둔다.
"""

from __future__ import annotations

import hashlib
import math
from collections import Counter

from fbi.extract.base import ExtractContext, ExtractionResult, FileEntry, RequestDraft
from fbi.extract.filetypes import REVIEWABLE_TYPES, FileType
from fbi.models.records import ExclusionReason, RequestType, Scope
from fbi.userreq.requests import OPTION_EXEMPT, OPTION_SUPPLIED

OPTION_EXCLUDE_DATA = "자료로 보고 제외"
OPTION_REVIEW_MYSELF = "직접 검토하겠음"

# 코드가 들어 있는 형식. 묶어서 제외하는 대상에 절대 넣지 않는다.
CODE_TYPES = frozenset({FileType.DEX, FileType.ELF, FileType.JAVA_CLASS} | REVIEWABLE_TYPES)

# 사용자가 읽을 수 있는 형태로 복원해 공급해야 하는 형식.
RESTORABLE = {
    FileType.DEX: (
        "APK 밖에 따로 놓인 DEX",
        "디컴파일한 소스. 또는 해당 앱을 AAA로 따로 분석한다",
    ),
    FileType.JAVA_CLASS: (
        "Java 클래스",
        "디컴파일한 소스",
    ),
}

ENTROPY_SAMPLE_BYTES = 256 * 1024
HIGH_ENTROPY = 7.9


def entropy(data: bytes) -> float:
    """바이트 분포의 엔트로피(0 ~ 8). 암호화되거나 압축된 내용은 8에 가깝다."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum(n / total * math.log2(n / total) for n in counts.values())


def _digest(entries: list[FileEntry]) -> str:
    text = "\n".join(f"{e.container_path}:{e.sha256}" for e in entries)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


class LeftoverExtractor:
    """다른 추출기가 모두 끝난 뒤에 돈다."""

    name = "leftover"

    def select(self, files: list[FileEntry]) -> list[FileEntry]:
        return [f for f in files if f.scope is None and f.file_type not in REVIEWABLE_TYPES]

    def run(self, ctx: ExtractContext, files: list[FileEntry]) -> ExtractionResult:
        result = ExtractionResult()
        remaining = sorted(files, key=lambda f: f.container_path)
        remaining = self._restorable(ctx, remaining, result)
        remaining = self._opaque(ctx, remaining, result)
        self._data_files(ctx, remaining, result)
        return result

    # ------------------------------------------------------------ 복원이 필요한 형식

    def _restorable(
        self, ctx: ExtractContext, files: list[FileEntry], result: ExtractionResult
    ) -> list[FileEntry]:
        rest = []
        by_type: dict[FileType, list[FileEntry]] = {}
        for entry in files:
            if entry.file_type in RESTORABLE:
                by_type.setdefault(entry.file_type, []).append(entry)
            else:
                rest.append(entry)
        for file_type, entries in sorted(by_type.items()):
            label, wanted = RESTORABLE[file_type]
            key = f"restore:{file_type}:{_digest(entries)}"
            if ctx.decisions.get(key) == OPTION_EXEMPT:
                for entry in entries:
                    result.file_scopes[entry.container_path] = (
                        Scope.EXCLUDED,
                        f"{ExclusionReason.EXEMPTED}: {label}를 복원하지 않고 두기로 사용자가 정함",
                    )
                continue
            if ctx.decisions.get(key) == OPTION_SUPPLIED:
                for entry in entries:
                    result.file_scopes[entry.container_path] = (
                        Scope.EXCLUDED,
                        f"{label}. 사용자가 복원한 자료를 따로 공급함",
                    )
                continue
            total_mb = sum(e.size for e in entries) / 1_048_576
            examples = ", ".join(e.inner_path for e in entries[:5])
            result.requests.append(
                RequestDraft(
                    type=RequestType.MATERIAL,
                    reason=(
                        f"{label} 파일이 {len(entries)}개({total_mb:.1f}MB) 있다. FBI는 이 형식을 "
                        f"읽을 수 있는 코드로 바꾸지 못한다. 예: {examples}"
                    ),
                    todo=(
                        f"{wanted}을 `fbi add <프로젝트> <파일>`로 넣은 뒤 `{OPTION_SUPPLIED}`을 "
                        "고르고 추출을 다시 실행한다. "
                        f"검토하지 않으려면 `{OPTION_EXEMPT}`를 고른다."
                    ),
                    options=[OPTION_SUPPLIED, OPTION_EXEMPT],
                    dedupe_key=key,
                )
            )
        return rest

    # ------------------------------------------------------------ 풀지 못한 덩어리 (EXT-09)

    def _opaque(
        self, ctx: ExtractContext, files: list[FileEntry], result: ExtractionResult
    ) -> list[FileEntry]:
        """암호화되었거나 알 수 없는 방식으로 압축된 것으로 보이는 큰 덩어리."""
        rest = []
        hidden = []
        for entry in files:
            if entry.file_type is FileType.UNKNOWN and self._high_entropy(ctx, entry):
                hidden.append(entry)
            else:
                rest.append(entry)
        if not hidden:
            return rest
        key = f"opaque:{_digest(hidden)}"
        answer = ctx.decisions.get(key)
        for entry in hidden:
            if answer == OPTION_EXEMPT:
                scope = (
                    Scope.EXCLUDED,
                    f"{ExclusionReason.EXEMPTED}: 풀지 못한 덩어리를 두기로 사용자가 정함",
                )
            else:
                scope = (
                    Scope.UNOBTAINED,
                    "암호화되었거나 알 수 없는 방식으로 압축된 것으로 보인다. 정적으로 풀지 못했다",
                )
            result.file_scopes[entry.container_path] = scope
        if answer in (OPTION_EXEMPT, OPTION_SUPPLIED):
            return rest
        total_mb = sum(e.size for e in hidden) / 1_048_576
        examples = ", ".join(e.inner_path for e in hidden[:5])
        result.requests.append(
            RequestDraft(
                type=RequestType.MATERIAL,
                reason=(
                    f"내용을 읽을 수 없는 덩어리가 {len(hidden)}개({total_mb:.1f}MB) 있다. "
                    "암호화된 펌웨어이거나 풀 도구가 없는 형식일 수 있다. 그 안에 코드가 "
                    f"있더라도 지금은 검토할 수 없다. 예: {examples}"
                ),
                todo=(
                    "복호화했거나 직접 푼 파일을 `fbi add <프로젝트> <파일>`로 넣은 뒤 "
                    f"`{OPTION_SUPPLIED}`을 고르고 추출을 다시 실행한다. "
                    f"검토하지 않으려면 `{OPTION_EXEMPT}`를 고른다."
                ),
                options=[OPTION_SUPPLIED, OPTION_EXEMPT],
                dedupe_key=key,
            )
        )
        return rest

    def _high_entropy(self, ctx: ExtractContext, entry: FileEntry) -> bool:
        if entry.size < 1_048_576:
            return False
        with open(ctx.local(entry.bundle_path), "rb") as handle:
            return entropy(handle.read(ENTROPY_SAMPLE_BYTES)) >= HIGH_ENTROPY

    # ------------------------------------------------------------ 자료 파일 (EXT-03)

    def _data_files(
        self, ctx: ExtractContext, files: list[FileEntry], result: ExtractionResult
    ) -> None:
        candidates = [f for f in files if f.file_type not in CODE_TYPES]
        if not candidates:
            return
        key = f"data-files:{_digest(candidates)}"
        answer = ctx.decisions.get(key)
        if answer == OPTION_EXCLUDE_DATA:
            for entry in candidates:
                result.file_scopes[entry.container_path] = (
                    Scope.EXCLUDED,
                    "코드가 아닌 자료로 보고 제외함 (사용자 확인)",
                )
            return
        groups: Counter = Counter()
        sizes: Counter = Counter()
        for entry in candidates:
            parts = entry.inner_path.split("/")
            if len(parts) > 2:
                folder = "/".join(parts[:2])
            else:
                folder = parts[0] if len(parts) > 1 else "."
            group = f"{folder} ({entry.file_type})"
            groups[group] += 1
            sizes[group] += entry.size
        table = "\n".join(
            f"  {group}: {count}개, {sizes[group] / 1_048_576:.1f}MB"
            for group, count in groups.most_common(20)
        )
        more = f"\n  (그 밖의 묶음 {len(groups) - 20}개)" if len(groups) > 20 else ""
        total_mb = sum(e.size for e in candidates) / 1_048_576
        result.requests.append(
            RequestDraft(
                type=RequestType.DECISION,
                reason=(
                    f"유형으로는 코드인지 알 수 없는 파일이 {len(candidates)}개({total_mb:.1f}MB) "
                    f"남아 있다. 폴더와 유형별로 묶으면 다음과 같다.\n{table}{more}"
                ),
                todo=(
                    f"코드가 아닌 자료로 보고 모두 제외하려면 `{OPTION_EXCLUDE_DATA}`를 고른다. "
                    f"일부를 따로 다루려면 `{OPTION_REVIEW_MYSELF}`을 고른다."
                ),
                options=[OPTION_EXCLUDE_DATA, OPTION_REVIEW_MYSELF],
                dedupe_key=key,
            )
        )
        result.notes.append(f"유형을 알 수 없는 파일 {len(candidates)}개에 대해 판단을 요청함")
