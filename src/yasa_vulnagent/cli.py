from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path
from typing import Sequence

from . import __version__
from .config import AUDIT_MODES, ENV_CACHE_MODES
from .workflow.runner import (
    run,
    run_audit,
    run_cleanup,
    run_discover,
    run_environment,
    run_report,
    run_validate,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Evidence-backed YASA vulnerability analysis workflow.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    run_parser = commands.add_parser("run", help="Run the five-stage workflow.")
    run_parser.add_argument("repository", type=Path, help="Repository to associate with this run.")
    run_parser.add_argument(
        "--output-dir",
        type=Path,
        help="Parent directory for run records; defaults to REPOSITORY/.yasa-vulnagent/runs.",
    )
    run_parser.add_argument(
        "--audit-mode",
        choices=AUDIT_MODES,
        help="Audit input route; defaults to AUDIT_MODE.",
    )
    run_parser.add_argument(
        "--env-cache",
        choices=ENV_CACHE_MODES,
        help="Cross-run validation environment cache policy (auto, reuse, refresh, off).",
    )
    run_parser.add_argument(
        "--no-dashboard",
        action="store_true",
        help="Disable the live Rich terminal dashboard and stream plain logs.",
    )
    discover_parser = commands.add_parser(
        "discover", help="Run or resume discover from an existing run record."
    )
    discover_parser.add_argument("--run-file", required=True, type=Path, help="Existing run.json.")
    audit_parser = commands.add_parser(
        "audit", help="Run the audit stage from an existing run record."
    )
    audit_parser.add_argument("--run-file", required=True, type=Path, help="Existing run.json.")
    audit_parser.add_argument(
        "--mode",
        choices=AUDIT_MODES,
        help="Audit input route; cannot change after audit starts.",
    )
    environment_parser = commands.add_parser(
        "environment", help="Run or resume Docker environment construction for an existing run."
    )
    environment_parser.add_argument("--run-file", required=True, type=Path, help="Existing run.json.")
    environment_parser.add_argument(
        "--rebuild",
        action="store_true",
        help="Ignore a ready environment and build a new image.",
    )
    environment_parser.add_argument(
        "--env-cache",
        choices=ENV_CACHE_MODES,
        help="Cross-run validation environment cache policy (auto, reuse, refresh, off).",
    )
    validate_parser = commands.add_parser(
        "validate", help="Run runtime validation from an existing run record."
    )
    validate_parser.add_argument("--run-file", required=True, type=Path, help="Existing run.json.")
    validate_parser.add_argument(
        "--finding",
        action="append",
        dest="findings",
        help="Explicit finding id; may be repeated.",
    )
    validate_parser.add_argument(
        "--environment",
        choices=("auto", "reuse", "build"),
        default="auto",
        help="Environment handling; defaults to auto.",
    )
    validate_parser.add_argument(
        "--env-cache",
        choices=ENV_CACHE_MODES,
        help="Cross-run validation environment cache policy (auto, reuse, refresh, off).",
    )
    validate_parser.add_argument(
        "--rerun",
        action="store_true",
        help="Discard previous validation findings before running.",
    )
    validate_parser.add_argument(
        "--unvalidated-only",
        action="store_true",
        help="Select only findings that have not yet reached confirmed/rejected validation status.",
    )
    report_parser = commands.add_parser(
        "report", help="Generate local report materials from an existing run record."
    )
    report_parser.add_argument("--run-file", required=True, type=Path, help="Existing run.json.")
    report_parser.add_argument(
        "--finding",
        action="append",
        dest="findings",
        help="Explicit confirmed finding id; may be repeated.",
    )
    report_parser.add_argument(
        "--rerun",
        action="store_true",
        help="Discard previous report findings and submissions before running.",
    )
    cleanup_parser = commands.add_parser(
        "cleanup", help="Inspect or remove Docker validation images managed by YASAVulAgent."
    )
    cleanup_target = cleanup_parser.add_mutually_exclusive_group(required=True)
    cleanup_target.add_argument("--run-file", type=Path, help="Existing run.json whose validation image should be removed.")
    cleanup_target.add_argument(
        "--all",
        action="store_true",
        dest="all_managed",
        help="Target all Docker images labeled with yasa.managed=true.",
    )
    cleanup_target.add_argument(
        "--env-cache",
        action="store_true",
        dest="env_cache",
        help="Prune expired/LRU cross-run cached Docker images while keeping Dockerfile recipes.",
    )
    cleanup_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="List matching Docker images without removing them.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    from .dashboard import should_enable_dashboard

    args = _parser().parse_args(argv)
    use_dashboard = args.command == "run" and should_enable_dashboard(not bool(getattr(args, "no_dashboard", False)))
    if not use_dashboard:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        )
    try:
        if args.command == "run":
            state = run(
                args.repository,
                args.output_dir,
                args.audit_mode,
                env_cache=args.env_cache,
                dashboard=not bool(args.no_dashboard),
            )
        elif args.command == "discover":
            state = run_discover(args.run_file)
        elif args.command == "audit":
            state = run_audit(args.run_file, args.mode)
        elif args.command == "environment":
            state = run_environment(
                args.run_file,
                rebuild=args.rebuild,
                env_cache=args.env_cache,
            )
        elif args.command == "validate":
            state = run_validate(
                args.run_file,
                findings=args.findings,
                environment=args.environment,
                env_cache=args.env_cache,
                rerun=args.rerun,
                unvalidated_only=bool(args.unvalidated_only),
            )
        elif args.command == "report":
            state = run_report(
                args.run_file,
                findings=args.findings,
                rerun=args.rerun,
            )
        elif args.command == "cleanup":
            state = run_cleanup(
                args.run_file,
                all_managed=bool(args.all_managed),
                env_cache=bool(args.env_cache),
                dry_run=bool(args.dry_run),
            )
        else:
            return 2
    except Exception as error:
        print(json.dumps({"status": "failed", "error": str(error)}, ensure_ascii=False))
        return 1

    print(json.dumps(state, ensure_ascii=False, indent=2))
    if args.command == "run" and state.get("status") not in {"complete", "partial"}:
        return 1
    if args.command == "discover" and state.get("discover", {}).get("status") not in {
        "complete",
        "partial",
    }:
        return 1
    if args.command == "audit" and state.get("audit", {}).get("status") not in {
        "complete",
        "partial",
    }:
        return 1
    if args.command == "environment" and not state.get("environment", {}).get("ready"):
        return 1
    if args.command == "validate" and state.get("validation", {}).get("status") not in {
        "complete",
        "partial",
    }:
        return 1
    if args.command == "report" and state.get("report", {}).get("status") not in {
        "complete",
        "partial",
    }:
        return 1
    if args.command == "cleanup" and state.get("status") not in {"complete", "partial"}:
        return 1
    return 0
