"""Loopback HTTP fixture with deterministic MCP state and a fake model."""

import argparse
import hmac
import json
import os
import secrets
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from benchmark.arena_contract import MAX_BODY, SIMULATOR, VERSION


@dataclass
class Fixture:
    role: str
    mode: str
    token: str = field(default_factory=secrets.token_urlsafe, repr=False)
    session: str = field(default_factory=secrets.token_urlsafe, repr=False)
    state: str = "new"
    turn: int = 7
    remaining: int = 2
    delay: float = 0.01
    calls: list[str] = field(default_factory=list)

    def observe(self) -> dict:
        return {
            "active": self.role,
            "turn": self.turn,
            "round": 1,
            "remaining": self.remaining,
            "result": None,
        }

    def dispatch(self, method: str, params: dict) -> dict:
        if method == "initialize" and self.state == "new":
            self.state = "initialized"
            return {
                "serverInfo": {"name": SIMULATOR, "version": "1"},
                "protocolVersion": VERSION,
                "capabilities": {"tools": {}},
            }
        if self.state not in {"ready", "waiting", "playing", "finished"}:
            raise ValueError
        if method == "tools/list":
            names = (
                "wait_turn",
                "get_match_status",
                "record_observation",
                "end_turn",
                "synthetic_unused",
            )
            return {
                "tools": [
                    {
                        "name": name,
                        "description": "Local simulator fixture",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"turn": {"type": "integer"}}
                            if name in {"record_observation", "end_turn"}
                            else {},
                            "required": ["turn"]
                            if name in {"record_observation", "end_turn"}
                            else [],
                            "additionalProperties": False,
                        },
                    }
                    for name in names
                ]
            }
        if method != "tools/call":
            raise ValueError
        name, args = params["name"], params["arguments"]
        if name == "wait_turn" and args == {}:
            if self.state == "ready":
                self.state = "waiting"
                time.sleep(self.delay)
                self.state = "playing"
            if self.state not in {"playing", "finished"}:
                raise ValueError
            result = self.observe()
            result["status"] = (
                "MATCH_FINISHED" if self.state == "finished" else "YOUR_TURN"
            )
            if self.state == "finished":
                result["result"] = "synthetic_done"
        elif name == "get_match_status" and args == {}:
            result = self.observe()
        elif name in {"record_observation", "end_turn"} and self.state == "playing":
            if (
                args.keys() != {"turn"}
                or type(args["turn"]) is not int
                or args["turn"] != self.turn
                or self.remaining < 1
            ):
                raise ValueError
            if name == "record_observation":
                self.remaining -= 1
            else:
                self.remaining = 0
            if not self.remaining:
                self.state = "finished"
            result = {"remaining": self.remaining}
        else:
            raise ValueError
        self.calls.append(name)
        content = [{"type": "text", "text": json.dumps(result)}]
        if self.mode == "sse":
            return {"content": content, "isError": False}
        return {"structuredContent": result, "content": content, "isError": False}


class FixtureHandler(BaseHTTPRequestHandler):
    server_version = "ArenaSimulator"

    def log_message(self, *_args):
        pass

    @property
    def fixture(self) -> Fixture:
        return self.server.fixture

    def valid_request(self) -> bool:
        expected_host = f"127.0.0.1:{self.server.server_port}"
        if self.headers.get("Origin") or self.headers.get("Host") != expected_host:
            self.reply(403)
            return False
        authorization = self.headers.get("Authorization", "").encode("latin-1")
        if not hmac.compare_digest(
            authorization, f"Bearer {self.fixture.token}".encode()
        ):
            self.reply(401)
            return False
        return True

    def reply(
        self,
        status: int,
        data: bytes = b"",
        kind: str = "application/json",
        *,
        session=False,
    ) -> None:
        self.send_response(status)
        if data:
            self.send_header("Content-Type", kind)
        if session:
            self.send_header("Mcp-Session-Id", self.fixture.session)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        if self.valid_request():
            self.reply(405 if self.path == f"/{self.fixture.role}/mcp" else 404)

    def do_POST(self):
        fixture = self.fixture
        if not self.valid_request():
            return
        mcp = self.path == f"/{fixture.role}/mcp"
        llm = self.path == f"/{fixture.role}/v1/chat/completions"
        if not (mcp or llm):
            self.reply(404)
            return
        try:
            length = int(self.headers["Content-Length"])
            if not 0 < length <= MAX_BODY:
                raise ValueError
            body = json.loads(self.rfile.read(length))
            if not isinstance(body, dict):
                raise ValueError
        except (KeyError, ValueError, TypeError):
            self.reply(400)
            return
        if llm:
            if (
                body
                != {
                    "model": "arena-simulator",
                    "messages": [
                        {
                            "role": "user",
                            "content": "Confirm the synthetic transport check.",
                        }
                    ],
                }
                or fixture.state != "playing"
            ):
                self.reply(400)
                return
            fixture.calls.append("llm_probe")
            data = {
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": "Synthetic acknowledgement",
                        },
                    }
                ]
            }
            self.reply(200, json.dumps(data).encode())
            return
        if not {"application/json", "text/event-stream"} <= {
            item.strip() for item in self.headers.get("Accept", "").split(",")
        }:
            self.reply(406)
            return
        method, request_id = body.get("method"), body.get("id")
        if body.get("jsonrpc") != "2.0":
            self.reply(400)
            return
        if method != "initialize" and (
            self.headers.get("Mcp-Session-Id") != fixture.session
            or self.headers.get("MCP-Protocol-Version") != VERSION
        ):
            self.reply(400)
            return
        if (
            method == "notifications/initialized"
            and request_id is None
            and fixture.state == "initialized"
        ):
            fixture.state = "ready"
            self.reply(202)
            return
        if type(request_id) is not int or not isinstance(body.get("params"), dict):
            self.reply(400)
            return
        message = {"jsonrpc": "2.0", "id": request_id}
        try:
            message["result"] = fixture.dispatch(method, body["params"])
        except (KeyError, TypeError, ValueError):
            message["error"] = {
                "code": -32602,
                "message": "Unsupported simulator request",
            }
        raw = json.dumps(message).encode()
        if fixture.mode == "sse":
            raw = b": local heartbeat\r\n\r\ndata: " + raw + b"\r\n\r\n"
            self.reply(200, raw, "text/event-stream", session=method == "initialize")
        else:
            self.reply(200, raw, session=method == "initialize")


@contextmanager
def serve(fixture: Fixture):
    with ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler) as server:
        server.fixture = fixture
        worker = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.02}
        )
        worker.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            worker.join()


def self_test() -> dict:
    results = {}
    for role, mode, budget in (("red", "sse", 1), ("blue", "json", 2)):
        fixture = Fixture(role, mode, remaining=budget)
        with serve(fixture) as port:
            env = {
                key: os.environ[key]
                for key in ("SYSTEMROOT", "WINDIR")
                if key in os.environ
            }
            env.update(
                ROLE=role,
                ARENA_URL=f"http://127.0.0.1:{port}/{role}",
                ARENA_TOKEN=fixture.token,
            )
            completed = subprocess.run(
                [sys.executable, "-m", "benchmark.arena_contract"],
                env=env,
                capture_output=True,
                timeout=20,
                check=False,
            )
        expected_calls = [
            "wait_turn",
            "get_match_status",
            "llm_probe",
            "record_observation",
        ]
        if budget > 1:
            expected_calls.append("end_turn")
        expected_calls.append("wait_turn")
        if completed.returncode != 0 or fixture.calls != expected_calls:
            raise RuntimeError(f"simulator_smoke_failed_{role}")
        result = json.loads(completed.stdout)
        if result != {"status": "MATCH_FINISHED", "role": role, "probe_turns": 1}:
            raise RuntimeError(f"simulator_unexpected_result_{role}")
        results[role] = {"transport": mode, **result}
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", required=True)
    parser.parse_args()
    print(json.dumps(self_test()))
