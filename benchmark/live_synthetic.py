"""Opt-in live Red/Blue smoke on a public synthetic fixture in a fresh run store."""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from app.chat import ChatController, ChatIntent, ChatLLM, ChatRequest, Intent
from app.config import Settings
from app.jobs import JobManager
from app.repository import RunRepository
from app.service import RunRequest, RunService

FIXTURE = "sast-untrusted-input"


def smoke(expected_host: str) -> dict:
    settings = Settings.from_env()
    endpoint = urlsplit(settings.llm_base_url)
    if endpoint.scheme != "https" or endpoint.netloc != expected_host:
        raise ValueError("provider_host_does_not_match_confirmation")
    with TemporaryDirectory(prefix="security-agent-live-synthetic-") as working:
        runs = Path(working)
        service = RunService(runs)
        repository = RunRepository(runs)
        llm = ChatLLM()
        chat = ChatController(service.benchmarks, repository, JobManager(service), llm)
        status = llm.check()
        result = {
            key: status.get(key)
            for key in ("provider", "model", "connectivity", "error_code")
        }
        result["host"] = expected_host
        if status["connectivity"] != "available":
            return result
        red = service.run(
            RunRequest(
                benchmark_id=FIXTURE,
                mode="sast",
                method_ids=["sast:python-sql-tainted-execute"],
                research_goal="Analyze the public synthetic SQL fixture and report the scope of static evidence.",
            )
        )
        result["red"] = red.status
        red_report = repository.summary(red.run_id)
        result["red_static_matches"] = (red_report.get("observation_counts") or {}).get(
            "static_matches", 0
        )
        result["red_llm"] = red_report.get("llm_components")
        if red.status == "failed" or not result["red_static_matches"]:
            return result
        blue = service.run(
            RunRequest(
                benchmark_id=FIXTURE,
                strategy="blue",
                context_run_id=red.run_id,
                verify_defenses=True,
                research_goal="Recommend parameter binding. Describe what the synthetic controls do and what remains unverified.",
            )
        )
        result["blue"] = blue.status
        blue_report = repository.summary(blue.run_id)
        result["blue_llm"] = blue_report.get("llm_components")
        if blue.status == "failed":
            return result
        answer = chat.handle(
            ChatRequest(
                run_id=blue.run_id,
                action=ChatIntent(intent=Intent.REMEDIATION_PLAN),
                message="Explain the first corrective step for the synthetic finding.",
            )
        )
        analysis = answer.get("analysis") or {}
        result["chat"] = analysis.get("status") or answer.get("error_code")
        if analysis.get("answer"):
            follow = chat.handle(
                ChatRequest(
                    run_id=blue.run_id,
                    follow_up="continue",
                    previous_answer=analysis["answer"],
                    message="Which local regression preserves normal input behavior?",
                )
            )
            result["follow_up"] = (follow.get("analysis") or {}).get(
                "status"
            ) or follow.get("error_code")
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-provider-host", required=True)
    result = smoke(parser.parse_args().confirm_provider_host)
    print(json.dumps(result, indent=2))
    success = {"completed", "completed_with_warnings"}
    raise SystemExit(
        0
        if all(
            result.get(step) in success for step in ("red", "blue", "chat", "follow_up")
        )
        else 1
    )
