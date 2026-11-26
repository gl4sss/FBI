"""프로젝트 설정 로더와 기본값.

요구 명세서에 적힌 기본값은 모두 이 파일에만 둔다 (구현 계획 4장 규칙 8).
"""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

CONFIG_FILENAME = "fbi.toml"

# DSH-14: 대시보드는 이 기기의 로컬 주소에서만 연다. 설정으로 바꿀 수 없다.
DASHBOARD_HOST = "127.0.0.1"


# 워커의 웹 검색 방식 (WRK-06). `cached`는 LLM 제공자가 관리하는 색인만 조회한다.
WEB_SEARCH_OFF = "disabled"
WEB_SEARCH_CACHED = "cached"


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class WorkerConfig(_Section):
    """WRK-09, WRK-10."""

    model: str = "gpt-6-sol"
    # 단계마다 따로 정하지 않았을 때 쓰는 추론 강도. 보고서 작성과 점검용 호출이 이 값을 쓴다.
    reasoning_effort: str = "high"
    # 계정이 가입한 Cyber access program의 이름. 적었을 때만 Codex CLI에 넘긴다.
    cyber_access_program: str | None = None
    concurrency: int = Field(default=4, ge=1)
    timeout_seconds: int = Field(default=1800, ge=30)
    # OPS-05: 사용량 한도나 일시적 오류일 때의 재시도.
    transient_retries: int = Field(default=5, ge=0)
    retry_delay_seconds: int = Field(default=60, ge=0)
    retry_delay_max_seconds: int = Field(default=900, ge=0)


class ReviewConfig(_Section):
    """REV-04, REV-05, REV-14, REV-15, REV-20, REV-22, REV-25."""

    # WRK-09: 이 단계의 추론 강도. 읽고 적는 일이어서 낮게 둔다. 비우면 worker의 값을 쓴다.
    reasoning_effort: str | None = "medium"
    chunk_max_lines: int = Field(default=400, ge=1)
    chunk_max_chars: int = Field(default=24_000, ge=1)
    reference_max_chars: int = Field(default=8_000, ge=0)
    split_overlap_lines: int = Field(default=20, ge=0)
    max_attempts: int = Field(default=3, ge=1)
    call_miss_threshold: float = Field(default=0.20, ge=0, le=1)
    pilot_ratio: float = Field(default=0.01, gt=0, le=1)
    recheck_ratio: float = Field(default=0.05, ge=0, le=1)
    miss_rate_threshold: float = Field(default=0.10, ge=0, le=1)


class EscalateConfig(_Section):
    """ESC-09, ESC-18."""

    # WRK-09: 이 단계의 추론 강도. 고리를 따라가며 성립을 판단하는 일이어서 높게 둔다.
    reasoning_effort: str | None = "xhigh"
    max_rounds: int = Field(default=3, ge=1)
    bundle_max_findings: int = Field(default=30, ge=1)
    # 프롬프트 하나에 싣는 연결 후보와, 빠진 고리 하나에 찾아볼 검토 단위의 상한.
    candidates_max: int = Field(default=60, ge=1)
    missing_units_max: int = Field(default=20, ge=1)
    # 탐색 라운드 하나에서 만드는 영향 확대 작업과 빠진 고리 탐색 작업의 상한.
    # 등급이 높은 체인부터 고르고, 넘는 것은 하지 않고 이력에 남긴다.
    escalate_max_per_round: int = Field(default=12, ge=0)
    missing_max_per_round: int = Field(default=12, ge=0)
    # WRK-06: 이 단계의 워커만 웹 검색을 쓴다. `cached`는 OpenAI가 관리하는 색인만 보고
    # 바깥의 웹에 접속하지 않으므로, 펌웨어에서 나온 주소로 요청이 나가지 않는다.
    # 바깥에 접속하는 방식(`live`, `indexed`)은 고를 수 없게 둔다 (P-8, NFR-07).
    web_search: Literal["disabled", "cached"] = "cached"


class ReportConfig(_Section):
    """RPT-02."""

    # WRK-09: 이 단계의 추론 강도. 비우면 worker의 값을 쓴다.
    reasoning_effort: str | None = None
    # `유력` 등급의 체인도 따로 취약점 보고서를 쓸지.
    include_likely: bool = False
    # RPT-11: 보고서를 쓰기 전에 같은 취약점을 다루는 체인을 워커가 묶게 할지.
    group_chains: bool = True
    # 종합 보고서의 자료에 레코드를 통째로 싣는, 단독 평가가 높은 부실 코드의 상한.
    notable_findings_max: int = Field(default=40, ge=0)
    # 종합 보고서의 자료에 통째로 싣는 체인의 상한. 성립한 것과 성립하지 못한 것에 따로 적용한다.
    # 전체는 기계적으로 만든 체인 목록에 있다.
    notable_chains_max: int = Field(default=20, ge=0)
    # 새 세션 질의 점검(AC-04)에서 물어볼 발견의 수.
    query_check_count: int = Field(default=3, ge=1)


class TriageConfig(_Section):
    """S1의 범위 선정. 해시로 가려내지 못한 파일을 워커가 검토 대상과 제외로 나눈다."""

    # 목록을 보고 고르는 일이어서 낮게 둔다. 비우면 worker의 값을 쓴다.
    reasoning_effort: str | None = "medium"
    # 선정 작업 하나에 싣는 파일의 수.
    batch_size: int = Field(default=150, ge=1)
    max_attempts: int = Field(default=3, ge=1)


class ScopeConfig(_Section):
    """SCP-07, SCP-08: 사용자가 분류를 재정의하는 패턴. 펌웨어 안의 경로에 견준다."""

    # 선정 결과와 관계없이 항상 검토하는 파일.
    own_files: tuple[str, ...] = ()
    # 공개 구성요소로 보고 항상 제외하는 파일. 알려진 취약점 대조에는 쓴다.
    third_party_files: tuple[str, ...] = ()
    # 코드가 아니거나 볼 필요가 없어 항상 제외하는 파일.
    exclude_files: tuple[str, ...] = ()


class ToolsConfig(_Section):
    """REQ-07의 상시 선호와 외부 도구의 위치."""

    binwalk: str | None = None
    unsquashfs: str | None = None
    extraction_timeout_seconds: int = Field(default=1800, ge=30)
    # 네이티브 디컴파일에 쓸 도구의 우선순위. 앞의 것이 처리하지 못한 아키텍처만 다음으로 넘긴다.
    native_backends: tuple[Literal["ida", "ghidra", "objdump"], ...] = ("ida", "ghidra", "objdump")
    # 앞 순위의 도구가 못 쓰일 때 다음 도구로 넘어가기 전에 물을지(`ask`), 묻지 않을지(`fallback`).
    when_backend_unavailable: Literal["ask", "fallback"] = "ask"
    ida_dir: str | None = None
    ghidra_headless: str | None = None
    objdump: str | None = None
    native_timeout_seconds: int = Field(default=7200, ge=60)
    # 공개 배포판과 대조할 참조 해시 목록(`<sha256>  <이름>` 형식의 로컬 파일).
    hash_lists: tuple[str, ...] = ()
    # 로컬 목록에 없을 때 공개 저장소에 이름과 버전만 보내 물을지(`online`), 묻지 않을지(`local`).
    hash_lookup: Literal["online", "local"] = "online"
    vuln_data: str | None = None
    # SCP-10: 로컬 파일이 없을 때 공개 취약점 데이터베이스에 물을지(`online`).
    vuln_lookup: Literal["online", "local"] = "online"


class LimitsConfig(_Section):
    """NFR-04."""

    token_budget: int | None = Field(default=None, ge=1)


class DashboardConfig(_Section):
    port: int = Field(default=8765, ge=1, le=65535)


# 단계 → 그 단계의 설정이 든 절.
STAGE_SECTIONS = {"S1": "triage", "S2": "review", "S3": "escalate", "S4": "report"}


class Config(_Section):
    worker: WorkerConfig = WorkerConfig()
    triage: TriageConfig = TriageConfig()
    review: ReviewConfig = ReviewConfig()
    escalate: EscalateConfig = EscalateConfig()
    report: ReportConfig = ReportConfig()
    scope: ScopeConfig = ScopeConfig()
    tools: ToolsConfig = ToolsConfig()
    limits: LimitsConfig = LimitsConfig()
    dashboard: DashboardConfig = DashboardConfig()

    def reasoning_effort_for(self, stage: str | None) -> str:
        """WRK-09: 단계(`S1`~`S4`)의 워커가 쓸 추론 강도."""
        section = STAGE_SECTIONS.get(stage or "")
        chosen = getattr(self, section).reasoning_effort if section else None
        return chosen or self.worker.reasoning_effort

    def reasoning_efforts(self) -> dict[str, str]:
        return {stage: self.reasoning_effort_for(stage) for stage in STAGE_SECTIONS}


class ConfigError(ValueError):
    """설정 파일을 읽을 수 없거나 값이 잘못되었다."""


def load_config(project_dir: Path) -> Config:
    """프로젝트 디렉터리의 설정 파일을 읽는다. 파일이 없으면 기본값을 쓴다."""
    path = Path(project_dir) / CONFIG_FILENAME
    if not path.exists():
        return Config()
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path.name}의 형식이 잘못되었다: {exc}") from exc
    try:
        return Config.model_validate(raw)
    except ValueError as exc:
        raise ConfigError(f"{path.name}의 값이 잘못되었다: {exc}") from exc


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, str):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    raise TypeError(f"TOML로 쓸 수 없는 값: {value!r}")


def default_config_toml() -> str:
    """기본값을 담은 설정 파일 본문. 새 프로젝트를 만들 때 쓴다."""
    lines = ["# FBI 프로젝트 설정. 값을 바꾸면 다음 실행부터 반영된다.", ""]
    for section, values in Config().model_dump().items():
        lines.append(f"[{section}]")
        for key, value in values.items():
            if value is None:
                lines.append(f"# {key} = (설정하지 않음)")
            else:
                lines.append(f"{key} = {_toml_value(value)}")
        lines.append("")
    return "\n".join(lines)
