"""Request fixed local Compose services from the host launcher, without a Docker socket."""

import json
import os
import time
from pathlib import Path
from uuid import uuid4


class LabManager:
    def __init__(self, runs_dir: Path, timeout: float = 430.0):
        self.directory = runs_dir / ".lab-control"
        self.timeout = timeout

    def _request(
        self, operation: str, benchmark_id: str, session: str | None = None
    ) -> dict:
        self.directory.mkdir(parents=True, exist_ok=True)
        request_id = uuid4().hex
        request = self.directory / f"{request_id}.request.json"
        temporary = self.directory / f"{request_id}.tmp"
        response = self.directory / f"{request_id}.response.json"
        temporary.write_text(
            json.dumps(
                {
                    "operation": operation,
                    "benchmark_id": benchmark_id,
                    "session": session,
                }
            ),
            encoding="utf-8",
        )
        os.replace(temporary, request)
        deadline = time.monotonic() + self.timeout
        try:
            while time.monotonic() < deadline:
                if response.is_file():
                    result = json.loads(response.read_text(encoding="utf-8"))
                    if not isinstance(result, dict) or result.get("status") not in {
                        "ok",
                        "failed",
                    }:
                        raise ValueError(f"lab_{operation}_failed")
                    if result["status"] != "ok":
                        raise ValueError(f"lab_{operation}_failed")
                    return result
                time.sleep(0.2)
            raise ValueError("lab_manager_unavailable")
        finally:
            request.unlink(missing_ok=True)
            response.unlink(missing_ok=True)

    def ensure(self, benchmark_id: str) -> str | None:
        return self._request("start", benchmark_id).get("session")

    def release(self, benchmark_id: str, session: str | None) -> None:
        if session:
            self._request("stop", benchmark_id, session)
