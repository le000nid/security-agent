"""VEGA-only commands, separate from the Security Agent CLI."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from vega import arsenal
from vega.build_legacy import (
    OUTPUT,
    P1Z1_OUTPUT,
    P2Z3_OUTPUT,
    P3Z2_OUTPUT,
    P3Z3_OUTPUT,
    P4Z2_OUTPUT,
    P4Z4_OUTPUT,
    P4Z8_OUTPUT,
    build,
    build_all,
    build_p1z1,
    build_p2z3,
    build_p3z2,
    build_p3z3,
    build_p4z2,
    build_p4z4,
    build_p4z8,
)
from vega.common import PROFILES
from vega.common.profiles import get_profile

TASK_BUILDERS = {
    "evidence": (build, OUTPUT),
    "P1Z1": (build_p1z1, P1Z1_OUTPUT),
    "P2Z3": (build_p2z3, P2Z3_OUTPUT),
    "P3Z2": (build_p3z2, P3Z2_OUTPUT),
    "P3Z3": (build_p3z3, P3Z3_OUTPUT),
    "P4Z2": (build_p4z2, P4Z2_OUTPUT),
    "P4Z4": (build_p4z4, P4Z4_OUTPUT),
    "P4Z8": (build_p4z8, P4Z8_OUTPUT),
}


def run(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m vega.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    ctf = sub.add_parser("ctf", help="Run or package a functional CTF profile")
    ctf.add_argument("--profile")
    ctf.add_argument("--package", type=Path)
    ctf.add_argument("--list-profiles", action="store_true")
    ctf.add_argument("--strategy", type=Path)
    ars = sub.add_parser("arsenal", help="Run isolated attack/defense fixtures")
    ars.add_argument("--category", choices=("lfi", "rfi", "sqli", "all"), default="all")
    ars.add_argument(
        "--mode", choices=("campaign", "matrix", "docs"), default="campaign"
    )
    task = sub.add_parser("build", help="Build a confirmed task ZIP")
    task.add_argument("--task", choices=tuple(TASK_BUILDERS))
    task.add_argument("--all", action="store_true")
    task.add_argument("--output", type=Path)
    audit = sub.add_parser("audit", help="Run the offline CTF boundary audit")
    audit.add_argument(
        "--reports-dir", type=Path, default=Path("reports/ctf-boundary-audit")
    )
    audit.add_argument("--fail-on-observations", action="store_true")
    args = parser.parse_args(argv)

    if args.command == "audit":
        from vega.common.boundary_audit import main as audit_main

        arguments = ["--reports-dir", str(args.reports_dir)]
        if args.fail_on_observations:
            arguments.append("--fail-on-observations")
        return audit_main(arguments)

    if args.command == "arsenal":
        if args.mode == "docs":
            print(arsenal.render_docs())
            return 0
        categories = (
            ("lfi", "rfi", "sqli") if args.category == "all" else (args.category,)
        )
        if args.mode == "matrix":
            for category in categories:
                print(arsenal.render_matrix(category))
            return 0
        failures = 0
        for category in categories:
            result = arsenal.run_campaign(category)
            print(result.render())
            failures += len(result.failed)
        return 2 if failures else 0

    if args.command == "build":
        if (
            args.all
            and args.task
            or not args.all
            and not args.task
            or args.all
            and args.output
        ):
            parser.error("choose --all or --task; --output requires --task")
        if args.all:
            for path in build_all():
                print(path)
        else:
            builder, default = TASK_BUILDERS[args.task]
            print(builder(args.output or default))
        return 0

    if args.list_profiles:
        for name in PROFILES:
            profile = get_profile(name)
            print(
                f"{name:22s} {profile.summary if profile else 'bounded evidence loop'}"
            )
        return 0
    name = args.profile
    if not name:
        print("error: --profile is required (or --list-profiles)", file=sys.stderr)
        return 2
    key = name.strip().lower()
    if key not in PROFILES:
        print(f"error: unknown profile {name!r}; see --list-profiles", file=sys.stderr)
        return 2
    if args.package is not None:
        from vega.common.package import build_archive

        try:
            print(build_archive(key, args.package, strategy_path=args.strategy))
            return 0
        except (OSError, ValueError, SyntaxError) as exc:
            print(f"Cannot build archive: {exc}", file=sys.stderr)
            return 2
    if key == "evidence":
        from vega.common import evidence

        strategy = args.strategy.read_text(encoding="utf-8") if args.strategy else None
        return evidence.main(strategy)
    from vega.common.runtime import run_profile

    return run_profile(get_profile(key))


if __name__ == "__main__":
    raise SystemExit(run())
