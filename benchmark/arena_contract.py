"""Loopback-only probe of the container contract. No model-controlled actions."""

import json
import os
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

VERSION = "2025-11-25"
SUPPORTED_VERSIONS = {VERSION, "2025-06-18", "2025-03-26"}
SIMULATOR = "security-agent-local-arena"
MAX_BODY = 128 * 1024
MAX_TURNS = 8
MCP_READ_TIMEOUT = 360
Role = Literal["red", "blue"]


class ContractError(Exception):
    """Fixed diagnostic codes only. No transport details or external response text."""


@dataclass(frozen=True)
class ContractConfig:
    role: str
    base_url: str
    token: str = field(repr=False)

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "ContractConfig":
        role = env.get("ROLE")
        if role not in {"red", "blue"}:
            raise ContractError("invalid_role")
        url = env.get("ARENA_URL", "")
        try:
            parsed = urlsplit(url)
            port = parsed.port
        except ValueError:
            raise ContractError("invalid_simulator_url") from None
        if (
            parsed.scheme != "http"
            or not port
            or parsed.netloc != f"127.0.0.1:{port}"
            or parsed.path != f"/{role}"
            or url != f"http://127.0.0.1:{port}/{role}"
        ):
            raise ContractError("invalid_simulator_url")
        token = env.get("ARENA_TOKEN", "")
        if not re.fullmatch(r"[!-~]{1,2048}", token):
            raise ContractError("invalid_arena_token")
        return cls(role, url, token)


class MatchStatus(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    active: Role
    turn: int = Field(ge=0)
    round: int = Field(ge=0)
    remaining: int = Field(ge=0)
    result: str | None


class MatchState(MatchStatus):
    status: Literal["YOUR_TURN", "MATCH_FINISHED"]


def _json(raw: bytes) -> dict:
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate_json_key")
            result[key] = value
        return result

    def invalid_constant(_value):
        raise ValueError("nonfinite_json_number")

    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_object,
            parse_constant=invalid_constant,
        )
    except (ValueError, RecursionError):
        raise ContractError("invalid_json") from None
    if not isinstance(value, dict):
        raise ContractError("invalid_json_object")
    return value


def _check_envelope(message: dict, request_id: int) -> dict:
    if (
        message.get("jsonrpc") != "2.0"
        or type(message.get("id")) is not int
        or message["id"] != request_id
    ):
        raise ContractError("invalid_mcp_envelope")
    if "error" in message:
        raise ContractError("mcp_rpc_error")
    if not isinstance(message.get("result"), dict):
        raise ContractError("invalid_mcp_result")
    return message["result"]


def _sse(chunks, request_id: int) -> dict:
    buffer, data = b"", []
    length = 0
    for chunk in chunks:
        length += len(chunk)
        if length > MAX_BODY:
            raise ContractError("response_too_large")
        buffer += chunk
        while b"\n" in buffer:
            line, buffer = buffer.split(b"\n", 1)
            line = line.rstrip(b"\r")
            if line.startswith(b"data:"):
                data.append(line[5:].removeprefix(b" "))
            elif not line and data:
                message = _json(b"\n".join(data))
                data.clear()
                if message.get("id") == request_id:
                    return _check_envelope(message, request_id)
                if (
                    "id" in message
                    or message.get("jsonrpc") != "2.0"
                    or not str(message.get("method", "")).startswith("notifications/")
                ):
                    raise ContractError("unexpected_mcp_message")
    raise ContractError("missing_sse_result")


def _bounded_body(response: httpx.Response) -> bytes:
    body = bytearray()
    for chunk in response.iter_bytes():
        if len(body) + len(chunk) > MAX_BODY:
            raise ContractError("response_too_large")
        body.extend(chunk)
    return bytes(body)


class ContractProbe:
    def __init__(self, config: ContractConfig, client: httpx.Client):
        self.config = config
        self.client = client
        self.request_id = 0
        self.version = ""
        self.session = ""

    def mcp(self, method: str, params: dict, *, notification: bool = False) -> dict:
        headers = {"Accept": "application/json, text/event-stream"}
        if self.version:
            headers["MCP-Protocol-Version"] = self.version
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notification:
            self.request_id += 1
            message["id"] = self.request_id
        with self.client.stream(
            "POST", self.config.base_url + "/mcp", headers=headers, json=message
        ) as response:
            if notification and response.status_code == 202:
                if _bounded_body(response):
                    raise ContractError("unexpected_mcp_notification_body")
                return {}
            if notification or response.status_code != 200:
                raise ContractError(f"mcp_http_{response.status_code}")
            kind = (
                response.headers.get("content-type", "")
                .split(";", 1)[0]
                .strip()
                .lower()
            )
            if kind == "text/event-stream":
                result = _sse(response.iter_bytes(), self.request_id)
            elif kind == "application/json":
                result = _check_envelope(
                    _json(_bounded_body(response)), self.request_id
                )
            else:
                raise ContractError("invalid_mcp_media_type")
            if method == "initialize":
                self.session = response.headers.get("Mcp-Session-Id", "")
                if self.session and not re.fullmatch(r"[!-~]{1,256}", self.session):
                    raise ContractError("invalid_mcp_session")
            return result

    def initialize(self) -> None:
        initial = self.mcp(
            "initialize",
            {
                "protocolVersion": VERSION,
                "capabilities": {},
                "clientInfo": {"name": "security-agent-contract-probe", "version": "1"},
            },
        )
        server = initial.get("serverInfo")
        if not isinstance(server, dict) or server.get("name") != SIMULATOR:
            raise ContractError("not_local_simulator")
        version = initial.get("protocolVersion")
        if not isinstance(version, str) or version not in SUPPORTED_VERSIONS:
            raise ContractError("unsupported_mcp_version")
        self.version = version
        self.mcp("notifications/initialized", {}, notification=True)

    def tool(self, name: str, turn: int | None = None) -> dict:
        if name not in {
            "wait_turn",
            "get_match_status",
            "record_observation",
            "end_turn",
        }:
            raise ContractError("tool_not_allowed")
        takes_turn = name in {"record_observation", "end_turn"}
        if (takes_turn and (type(turn) is not int or turn < 0)) or (
            not takes_turn and turn is not None
        ):
            raise ContractError("invalid_tool_arguments")
        result = self.mcp(
            "tools/call",
            {
                "name": name,
                "arguments": {"turn": turn} if takes_turn else {},
            },
        )
        if result.get("isError", False) is not False:
            raise ContractError("mcp_tool_error")
        structured = result.get("structuredContent")
        if isinstance(structured, dict):
            return structured
        content = result.get("content")
        if (
            isinstance(content, list)
            and len(content) == 1
            and isinstance(content[0], dict)
            and content[0].get("type") == "text"
            and isinstance(content[0].get("text"), str)
        ):
            return _json(content[0]["text"].encode())
        raise ContractError("invalid_tool_content")

    def model_probe(self) -> None:
        with self.client.stream(
            "POST",
            self.config.base_url + "/v1/chat/completions",
            json={
                "model": "arena-simulator",
                "messages": [
                    {
                        "role": "user",
                        "content": "Confirm the synthetic transport check.",
                    }
                ],
            },
            timeout=httpx.Timeout(5),
        ) as response:
            if response.status_code != 200:
                raise ContractError(f"llm_http_{response.status_code}")
            if (
                response.headers.get("content-type", "")
                .split(";", 1)[0]
                .strip()
                .lower()
                != "application/json"
            ):
                raise ContractError("invalid_llm_media_type")
            data = _json(_bounded_body(response))
        try:
            choice = data["choices"][0]
            message = choice["message"]
            if (
                choice["finish_reason"] != "stop"
                or message.get("role") != "assistant"
                or message.get("tool_calls")
                or message.get("function_call")
                or not isinstance(message.get("content"), str)
                or not message["content"].strip()
            ):
                raise ContractError("invalid_llm_completion")
        except (KeyError, IndexError, TypeError, AttributeError):
            raise ContractError("invalid_llm_completion") from None

    def run(self) -> dict:
        self.initialize()
        listing = self.mcp("tools/list", {}).get("tools")
        if not isinstance(listing, list) or not all(
            isinstance(item, dict) for item in listing
        ):
            raise ContractError("invalid_mcp_tool_list")
        declared = {
            item["name"] for item in listing if isinstance(item.get("name"), str)
        }
        if (
            not {"wait_turn", "get_match_status", "record_observation", "end_turn"}
            <= declared
        ):
            raise ContractError("missing_simulator_tool")
        checked = 0
        last_turn = -1
        for _ in range(MAX_TURNS + 1):
            state = MatchState.model_validate(self.tool("wait_turn"))
            if state.status == "MATCH_FINISHED":
                return {
                    "status": "MATCH_FINISHED",
                    "role": self.config.role,
                    "probe_turns": checked,
                }
            if (
                state.active != self.config.role
                or state.turn <= last_turn
                or checked == MAX_TURNS
            ):
                raise ContractError("invalid_turn_transition")
            last_turn = state.turn
            status = MatchStatus.model_validate(self.tool("get_match_status"))
            if status.model_dump() != state.model_dump(exclude={"status"}):
                raise ContractError("inconsistent_match_status")
            if not checked:
                self.model_probe()
            if state.remaining:
                outcome = self.tool("record_observation", state.turn)
                remaining = outcome.get("remaining")
                if type(remaining) is not int or remaining != state.remaining - 1:
                    raise ContractError("invalid_action_budget")
                if remaining:
                    closed = self.tool("end_turn", state.turn).get("remaining")
                    if type(closed) is not int or closed != 0:
                        raise ContractError("invalid_action_budget")
            checked += 1
        raise ContractError("turn_limit")


def run(config: ContractConfig, *, read_timeout: float = MCP_READ_TIMEOUT) -> dict:
    config = ContractConfig.from_env(
        {"ROLE": config.role, "ARENA_URL": config.base_url, "ARENA_TOKEN": config.token}
    )
    try:
        with httpx.Client(
            headers={"Authorization": f"Bearer {config.token}"},
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(5, read=read_timeout),
        ) as client:
            return ContractProbe(config, client).run()
    except httpx.TimeoutException:
        raise ContractError("transport_timeout") from None
    except httpx.RequestError:
        raise ContractError("transport_connection_error") from None
    except ValidationError:
        raise ContractError("invalid_match_state") from None


def main() -> int:
    try:
        config = ContractConfig.from_env(os.environ)
    except ContractError as error:
        print(str(error), file=sys.stderr)
        return 2
    try:
        result = run(config)
    except ContractError as error:
        print(str(error), file=sys.stderr)
        return 3
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
