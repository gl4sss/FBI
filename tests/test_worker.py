"""T2-01 워커 실행기 (WRK-01, WRK-04, WRK-06, WRK-08 ~ WRK-10, OPS-05)."""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from fbi.config import Config, EscalateConfig, WorkerConfig
from fbi.worker.codex import (
    CodexRunner,
    CompletedCommand,
    build_command,
    codex_config_sha256,
    inherited_mcp_servers,
    is_transient,
    parse_events,
)

SCHEMA = {"type": "object", "properties": {"ok": {"type": "boolean"}}}
OK_EVENTS = "\n".join(
    [
        '{"type":"thread.started","thread_id":"thread-1"}',
        '{"type":"turn.started"}',
        '{"type":"item.completed","item":{"type":"agent_message","text":"{}"}}',
        '{"type":"turn.completed","usage":{"input_tokens":1600,"cached_input_tokens":10,'
        '"output_tokens":90,"reasoning_output_tokens":30}}',
    ]
)


def failed_events(message: str) -> str:
    return "\n".join(
        [
            '{"type":"thread.started","thread_id":"thread-2"}',
            json.dumps({"type": "error", "message": message}),
            json.dumps({"type": "turn.failed", "error": {"message": message}}),
        ]
    )


class FakeCodex:
    """명령과 프롬프트를 기록하고, 정해 둔 결과를 차례로 낸다."""

    def __init__(self, results) -> None:
        self.results = list(results)
        self.commands: list[list[str]] = []
        self.prompts: list[str] = []
        self.cwds = []

    def __call__(self, command, prompt, cwd, timeout) -> CompletedCommand:
        self.commands.append(command)
        self.prompts.append(prompt)
        self.cwds.append((cwd, sorted(p.name for p in cwd.iterdir())))
        result = self.results.pop(0)
        if result.returncode == 0 and not result.timed_out:
            output = command[command.index("-o") + 1]
            with open(output, "w", encoding="utf-8") as handle:
                handle.write('{"ok": true}')
        return result


def runner(results, **worker) -> tuple[CodexRunner, FakeCodex, list[float]]:
    fake = FakeCodex(results)
    sleeps: list[float] = []
    config = Config(worker=WorkerConfig(**worker))
    return (
        CodexRunner(config, run=fake, sleep=sleeps.append, mcp_servers=["ida-pro-mcp"]),
        fake,
        sleeps,
    )


def test_command_follows_the_verified_form(tmp_path):
    """WRK-06, WRK-09: 쓰기와 네트워크를 막고, 웹 검색과 외부 커넥터와 MCP 서버를 끈다."""
    servers = ["burp", "node_repl"]
    command = build_command(Config(), tmp_path / "s.json", tmp_path / "o.json", servers)
    assert command[:3] == ["codex", "exec", "-"]  # 비대화형, 프롬프트는 표준 입력
    assert command[command.index("-m") + 1] == "gpt-6-sol"
    assert 'model_reasoning_effort="high"' in command
    assert "--cyber-access-program" not in command  # 설정에 적었을 때만 넘긴다
    joined = Config(worker={"cyber_access_program": "example_program"})
    command = build_command(joined, tmp_path / "s.json", tmp_path / "o.json", servers)
    assert command[command.index("--cyber-access-program") + 1] == "example_program"
    command = build_command(Config(), tmp_path / "s.json", tmp_path / "o.json", servers)
    assert command[command.index("-s") + 1] == "read-only"
    assert 'web_search="disabled"' in command
    for feature in ("plugins", "apps", "image_generation"):
        assert command[command.index(feature) - 1] == "--disable"
    assert "mcp_servers.burp.enabled=false" in command
    assert "mcp_servers.node_repl.enabled=false" in command
    assert command[command.index("--output-schema") + 1] == str(tmp_path / "s.json")
    assert "--json" in command
    assert not any("dangerously" in part for part in command)


def test_web_search_is_on_only_when_asked_and_never_reaches_outside(tmp_path):
    """WRK-06 (명세 v1.2): 취약점 키우기 단계만 색인 검색을 켠다. 바깥 접속 방식은 받지 않는다."""
    args = (Config(), tmp_path / "s.json", tmp_path / "o.json", [])
    assert 'web_search="disabled"' in build_command(*args)
    command = build_command(*args, web_search=Config().escalate.web_search)
    assert 'web_search="cached"' in command and 'web_search="disabled"' not in command
    assert command[command.index("-s") + 1] == "read-only"
    for mode in ("live", "indexed"):
        with pytest.raises(ValueError):
            build_command(*args, web_search=mode)
        with pytest.raises(ValidationError):
            EscalateConfig(web_search=mode)


def test_runner_passes_the_web_search_mode():
    codex, fake, _ = runner([CompletedCommand(0, OK_EVENTS, "")] * 2)
    codex.call("p", SCHEMA)
    codex.call("p", SCHEMA, web_search="cached")
    assert 'web_search="disabled"' in fake.commands[0]
    assert 'web_search="cached"' in fake.commands[1]


def test_each_stage_uses_its_own_reasoning_effort():
    """WRK-09: 코드 검토는 낮게, 취약점 키우기는 높게 쓴다. 정하지 않은 단계는 기본값이다."""
    codex, fake, _ = runner([CompletedCommand(0, OK_EVENTS, "")] * 4)
    codex.call("p", SCHEMA)
    for stage in ("S2", "S3", "S4"):
        codex.for_stage(stage).call("p", SCHEMA)
    efforts = [
        next(part for part in command if part.startswith("model_reasoning_effort="))
        for command in fake.commands
    ]
    assert efforts == [
        'model_reasoning_effort="high"',
        'model_reasoning_effort="medium"',
        'model_reasoning_effort="xhigh"',
        'model_reasoning_effort="high"',
    ]


def test_stage_effort_can_be_changed_or_left_to_the_default():
    config = Config(
        worker={"reasoning_effort": "low"},
        review={"reasoning_effort": None},
        escalate={"reasoning_effort": "high"},
    )
    assert config.reasoning_efforts() == {"S1": "medium", "S2": "low", "S3": "high", "S4": "low"}


def test_model_settings_come_from_the_config(tmp_path):
    """AC-13."""
    config = Config(worker=WorkerConfig(model="other", reasoning_effort="low"))
    command = build_command(config, tmp_path / "s", tmp_path / "o", [])
    assert command[command.index("-m") + 1] == "other"
    assert 'model_reasoning_effort="low"' in command


def test_inherited_mcp_servers_are_read_from_the_codex_config(tmp_path):
    (tmp_path / "config.toml").write_text(
        'model = "x"\n[mcp_servers.burp]\nurl = "http://x"\n[mcp_servers.ida-pro-mcp]\nurl = "y"\n'
    )
    assert inherited_mcp_servers(tmp_path) == ["burp", "ida-pro-mcp", "node_repl"]
    assert inherited_mcp_servers(tmp_path / "missing") == ["node_repl"]
    assert len(codex_config_sha256(tmp_path)) == 64  # OPS-04
    assert codex_config_sha256(tmp_path / "missing") is None


def test_events_give_session_usage_and_tool_use():
    session, usage, tools, failure = parse_events(
        OK_EVENTS + '\n{"type":"item.completed","item":{"type":"command_execution"}}\nnot json'
    )
    assert session == "thread-1"
    assert (usage.input_tokens, usage.output_tokens) == (1600, 90)
    assert usage.reasoning_output_tokens == 30
    assert tools == 1 and failure is None


def test_successful_call_returns_the_structured_answer():
    codex, fake, _ = runner([CompletedCommand(0, OK_EVENTS, "MCP 연결 오류 같은 잡음")])
    result = codex.call("프롬프트", SCHEMA)
    assert result.ok and result.output == {"ok": True}
    assert result.session_id == "thread-1" and result.usage.input_tokens == 1600
    assert fake.prompts == ["프롬프트"]
    cwd, entries = fake.cwds[0]
    assert entries == []  # 빈 작업 디렉터리에서 실행한다 (WRK-06)
    assert not cwd.exists()  # 호출이 끝나면 남기지 않는다


def test_failure_is_read_from_the_events_not_from_stderr():
    message = "The 'x' model is not supported when using Codex with a ChatGPT account."
    codex, fake, sleeps = runner([CompletedCommand(1, failed_events(message), "")])
    result = codex.call("p", SCHEMA)
    assert not result.ok and result.error == message
    assert not result.transient and sleeps == [] and len(fake.commands) == 1


def test_transient_failure_is_retried_with_growing_delays():
    """OPS-05."""
    limit = CompletedCommand(1, failed_events("You've hit your usage limit. Try again later."), "")
    codex, fake, sleeps = runner(
        [limit, limit, CompletedCommand(0, OK_EVENTS, "")],
        retry_delay_seconds=10,
        retry_delay_max_seconds=15,
    )
    result = codex.call("p", SCHEMA)
    assert result.ok and result.attempts == 3
    assert sleeps == [10, 15]
    assert len(fake.commands) == 3


def test_retries_stop_after_the_configured_number():
    limit = CompletedCommand(1, failed_events("rate limit exceeded"), "")
    codex, fake, sleeps = runner([limit] * 3, transient_retries=2, retry_delay_seconds=1)
    result = codex.call("p", SCHEMA)
    assert not result.ok and result.transient and result.attempts == 3
    assert len(sleeps) == 2


def test_timeout_counts_as_transient():
    codex, _, sleeps = runner(
        [CompletedCommand(-1, "", "", timed_out=True), CompletedCommand(0, OK_EVENTS, "")],
        retry_delay_seconds=1,
    )
    assert codex.call("p", SCHEMA).ok and sleeps == [1]


def test_transient_messages_are_recognized():
    assert is_transient("Rate limit reached")
    assert is_transient("stream disconnected before completion")
    assert not is_transient("invalid_access_program")
