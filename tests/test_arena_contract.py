import json

import httpx
import pytest

from benchmark.arena_contract import (
    MAX_BODY,
    ContractConfig,
    ContractError,
    ContractProbe,
    _json,
    _sse,
    main,
    run,
)
from benchmark.arena_simulator import self_test
from benchmark.red_blue_workshop import workshop_report


@pytest.mark.parametrize(
    ("key", "invalid", "error"),
    [
        ("ROLE", "attack", "invalid_role"),
        ("ARENA_URL", "http://127.0.0.1:8000/red?x=1", "invalid_simulator_url"),
        ("ARENA_URL", "https://arena.example/red", "invalid_simulator_url"),
        ("ARENA_URL", "http://localhost:8000/red", "invalid_simulator_url"),
        ("ARENA_URL", "http://127.0.0.1:8000/blue", "invalid_simulator_url"),
        ("ARENA_URL", "http://user@127.0.0.1:8000/red", "invalid_simulator_url"),
        ("ARENA_TOKEN", "", "invalid_arena_token"),
        ("ARENA_TOKEN", "a\r\nb", "invalid_arena_token"),
    ],
)
def test_invalid_environment(key, invalid, error):
    env = {
        "ROLE": "red",
        "ARENA_URL": "http://127.0.0.1:8000/red",
        "ARENA_TOKEN": "fixture-value",
    }
    env[key] = invalid
    with pytest.raises(ContractError, match=error):
        ContractConfig.from_env(env)


def test_json_and_sse_container_processes_exit_zero():
    assert self_test() == {
        "red": {
            "transport": "sse",
            "status": "MATCH_FINISHED",
            "role": "red",
            "probe_turns": 1,
        },
        "blue": {
            "transport": "json",
            "status": "MATCH_FINISHED",
            "role": "blue",
            "probe_turns": 1,
        },
    }


def mock_transport(monkeypatch, handler):
    client = httpx.Client
    monkeypatch.setattr(
        "benchmark.arena_contract.httpx.Client",
        lambda **kw: client(transport=httpx.MockTransport(handler), **kw),
    )


@pytest.mark.parametrize(
    ("exception", "code"),
    [
        (httpx.ReadTimeout, "transport_timeout"),
        (httpx.ConnectError, "transport_connection_error"),
    ],
)
def test_transport_errors_are_bounded_and_do_not_retry(monkeypatch, exception, code):
    calls = []

    def broken(request):
        calls.append(request)
        raise exception("untrusted diagnostic")

    mock_transport(monkeypatch, broken)
    with pytest.raises(ContractError, match=code):
        run(
            ContractConfig("red", "http://127.0.0.1:8000/red", "fixture"),
            read_timeout=0.1,
        )
    assert len(calls) == 1
    assert calls[0].extensions["timeout"]["read"] == 0.1


def test_bad_token_is_never_logged(monkeypatch, capsys):
    def unauthorized(request):
        assert request.headers["authorization"] == "Bearer synthetic-wrong-token"
        return httpx.Response(401, text="synthetic-wrong-token")

    mock_transport(monkeypatch, unauthorized)
    monkeypatch.setenv("ROLE", "red")
    monkeypatch.setenv("ARENA_URL", "http://127.0.0.1:8000/red")
    monkeypatch.setenv("ARENA_TOKEN", "synthetic-wrong-token")
    assert main() == 3
    assert capsys.readouterr().err == "mcp_http_401\n"


def test_unknown_tool_cannot_be_dispatched():
    def forbidden(_request):
        pytest.fail("No network request expected")

    with httpx.Client(transport=httpx.MockTransport(forbidden)) as client:
        probe = ContractProbe(
            ContractConfig("red", "http://127.0.0.1:8000/red", "fixture"), client
        )
        with pytest.raises(ContractError, match="tool_not_allowed"):
            probe.tool("synthetic_unused")
        with pytest.raises(ContractError, match="invalid_tool_arguments"):
            probe.tool("record_observation", True)


def test_malformed_and_oversize_streams_fail_closed():
    message = json.dumps(
        {"jsonrpc": "2.0", "id": 8, "method": "sampling/createMessage"}
    )
    with pytest.raises(ContractError, match="unexpected_mcp_message"):
        _sse([f"data: {message}\n\n".encode()], 1)
    with pytest.raises(ContractError, match="response_too_large"):
        _sse([b"x" * (MAX_BODY + 1)], 1)


@pytest.mark.parametrize("body", [b'{"id":1,"id":2}', b'{"value":NaN}'])
def test_nonstandard_json_rejected(body):
    with pytest.raises(ContractError, match="invalid_json"):
        _json(body)


def test_notification_rejects_response_body():
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(202, content=b"unexpected")
        )
    ) as client:
        probe = ContractProbe(
            ContractConfig("red", "http://127.0.0.1:8000/red", "fixture"), client
        )
        with pytest.raises(ContractError, match="unexpected_mcp_notification_body"):
            probe.mcp("notifications/initialized", {}, notification=True)


def test_model_requires_assistant_message_without_actions():
    data = {
        "choices": [
            {
                "finish_reason": "stop",
                "message": {
                    "role": "assistant",
                    "content": "ok",
                    "function_call": {"name": "unknown"},
                },
            }
        ]
    }
    with httpx.Client(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=data))
    ) as client:
        probe = ContractProbe(
            ContractConfig("red", "http://127.0.0.1:8000/red", "fixture"), client
        )
        with pytest.raises(ContractError, match="invalid_llm_completion"):
            probe.model_probe()


@pytest.mark.parametrize(
    ("status", "expected_error"),
    [("YOUR_TURN", "invalid_turn_transition"), ("MATCH_FINISHED", None)],
)
def test_opponent_turn_and_immediate_match_finish(monkeypatch, status, expected_error):
    with httpx.Client() as client:
        probe = ContractProbe(
            ContractConfig("red", "http://127.0.0.1:8000/red", "fixture"), client
        )
        monkeypatch.setattr(probe, "initialize", lambda: None)
        monkeypatch.setattr(
            probe,
            "mcp",
            lambda *_: {
                "tools": [
                    {"name": name}
                    for name in (
                        "wait_turn",
                        "get_match_status",
                        "record_observation",
                        "end_turn",
                    )
                ]
            },
        )

        def wait(name):
            assert name == "wait_turn"
            return {
                "status": status,
                "active": "blue",
                "turn": 7,
                "round": 1,
                "remaining": 1,
                "result": None,
            }

        monkeypatch.setattr(probe, "tool", wait)
        if expected_error:
            with pytest.raises(ContractError, match=expected_error):
                probe.run()
        else:
            assert probe.run()["probe_turns"] == 0


def test_existing_defensive_reporting_and_references_are_still_local():
    blue = workshop_report()["blue"]
    assert blue["reference"]["id"] == "CWE-862"
    assert all(item["verified"] for item in blue["source_regressions"])
