"""Vantage CLI — one subcommand per phase (phases land in later versions).

Phase 0 ships `version`, `validate-profile`, and `scope` so the safety core is
usable and testable from the command line now.
"""

from __future__ import annotations

import argparse
import os
import sys

# Allow running this file directly (IDE "Run", `python vantage/cli.py`) in
# addition to `python -m vantage` and the installed `vantage` entry point.
# Running a file as a script leaves it without package context, which breaks the
# relative imports below; this restores it before they execute.
if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    __package__ = "vantage"

from . import __version__
from .adapters import DnsxAdapter, HttpxAdapter, SubfinderAdapter
from .adapters.http import UrllibClient
from .core.config import ConfigError, ProgramProfile
from .core.engine import RateLimiter
from .core.store import Store
from .modules.hunt import HuntEngine
from .modules.rank import RankEngine
from .modules.recon import ReconPipeline
from .modules.validate import ValidateEngine
from .orchestrator import run_pipeline
from .reports import ReportEngine


def _cmd_validate_profile(args: argparse.Namespace) -> int:
    try:
        profile = ProgramProfile.load(args.profile)
    except ConfigError as exc:
        print(f"invalid profile: {exc}", file=sys.stderr)
        return 1
    print(f"OK: {profile.name} (platform={profile.platform or 'n/a'})")
    print(f"  authorization: {profile.authorization}")
    print(f"  in-scope:      {len(profile.scope.in_scope)} entr(ies)")
    print(f"  out-of-scope:  {len(profile.scope.out_of_scope)} entr(ies)")
    print(f"  rate limit:    {profile.rate_limit_rps} rps")
    return 0


def _cmd_scope(args: argparse.Namespace) -> int:
    try:
        profile = ProgramProfile.load(args.profile)
    except ConfigError as exc:
        print(f"invalid profile: {exc}", file=sys.stderr)
        return 1
    in_scope = profile.scope.is_in_scope(args.target)
    print(f"{'IN SCOPE' if in_scope else 'OUT OF SCOPE'}: {args.target}")
    return 0 if in_scope else 2


def _cmd_doctor(args: argparse.Namespace) -> int:
    adapters = [SubfinderAdapter(), DnsxAdapter(), HttpxAdapter()]
    print("External tool check:")
    missing = 0
    for a in adapters:
        if a.available:
            print(f"  [ok]      {a.binary}")
        else:
            missing += 1
            print(f"  [missing] {a.binary}  ->  {a.install_hint}")
    if missing:
        print(f"\n{missing} tool(s) missing. Recon will degrade gracefully, "
              "but installing them is recommended for full coverage.")
    else:
        print("\nAll recon tools available.")
    return 0


def _cmd_recon(args: argparse.Namespace) -> int:
    try:
        profile = ProgramProfile.load(args.profile)
    except ConfigError as exc:
        print(f"invalid profile: {exc}", file=sys.stderr)
        return 1
    with Store(args.db) as store:
        pipeline = ReconPipeline(profile, store)
        summary = pipeline.run()
    print(summary.render())
    return 0


def _cmd_rank(args: argparse.Namespace) -> int:
    try:
        profile = ProgramProfile.load(args.profile)
    except ConfigError as exc:
        print(f"invalid profile: {exc}", file=sys.stderr)
        return 1
    with Store(args.db) as store:
        rankings = RankEngine().rank_program(store, profile.name)
    if not rankings:
        print(f"No assets to rank for {profile.name!r}. Run `vantage recon` first.")
        return 0
    top = rankings[: args.top]
    print(f"Top {len(top)} of {len(rankings)} ranked assets for {profile.name!r}:")
    for r in top:
        techs = ", ".join(f"{m.technique_id}({m.score})" for m in r.techniques[:5])
        print(f"  [{r.surface_score:6.2f}] {r.host}")
        if techs:
            print(f"           -> {techs}")
    return 0


def _cmd_hunt(args: argparse.Namespace) -> int:
    try:
        profile = ProgramProfile.load(args.profile)
    except ConfigError as exc:
        print(f"invalid profile: {exc}", file=sys.stderr)
        return 1
    print(
        f"Hunting {profile.name!r} (authorization: {profile.authorization}) — "
        f"in-scope, rate-limited, detection-only.",
    )
    with Store(args.db) as store:
        summary = HuntEngine().run(
            store=store,
            program=profile.name,
            scope=profile.scope,
            client=UrllibClient(),
            authorization=profile.authorization,
            rate_limiter=RateLimiter(profile.rate_limit_rps),
            max_assets=args.max_assets,
            timeout=args.timeout,
        )
    print(summary.render())
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    try:
        profile = ProgramProfile.load(args.profile)
    except ConfigError as exc:
        print(f"invalid profile: {exc}", file=sys.stderr)
        return 1
    with Store(args.db) as store:
        summary = ValidateEngine(profile).run(store)
    print(summary.render())
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    try:
        profile = ProgramProfile.load(args.profile)
    except ConfigError as exc:
        print(f"invalid profile: {exc}", file=sys.stderr)
        return 1
    with Store(args.db) as store:
        result = ReportEngine(profile).generate(store, fmt=args.format, record=args.record)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(result.content)
        print(
            f"Wrote {result.total} validated finding(s) ({result.new} new) to {args.out}",
            file=sys.stderr,
        )
    else:
        print(result.content)
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    try:
        profile = ProgramProfile.load(args.profile)
    except ConfigError as exc:
        print(f"invalid profile: {exc}", file=sys.stderr)
        return 1
    print(
        f"Running full pipeline for {profile.name!r} "
        f"(authorization: {profile.authorization}) — scope-gated, rate-limited.\n",
        file=sys.stderr,
    )
    do_report = not args.no_report
    with Store(args.db) as store:
        result = run_pipeline(
            profile,
            store,
            max_assets=args.max_assets,
            timeout=args.timeout,
            report_fmt=args.format,
            record=args.record,
            do_report=do_report,
            echo=lambda s: print(s, file=sys.stderr),
        )
    if do_report and result.report is not None:
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(result.report.content)
            print(
                f"\nWrote report ({result.report.total} finding(s), "
                f"{result.report.new} new) to {args.out}",
                file=sys.stderr,
            )
        else:
            print(result.report.content)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vantage",
        description="Scope-enforcing bug bounty orchestrator (authorized use only).",
    )
    parser.add_argument("--version", action="version", version=f"vantage {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_val = sub.add_parser("validate-profile", help="Validate a program profile YAML.")
    p_val.add_argument("profile", help="Path to the program profile YAML.")
    p_val.set_defaults(func=_cmd_validate_profile)

    p_scope = sub.add_parser("scope", help="Check whether a target is in scope.")
    p_scope.add_argument("profile", help="Path to the program profile YAML.")
    p_scope.add_argument("target", help="A host or URL to check.")
    p_scope.set_defaults(func=_cmd_scope)

    p_doctor = sub.add_parser("doctor", help="Check for required external tools.")
    p_doctor.set_defaults(func=_cmd_doctor)

    p_recon = sub.add_parser("recon", help="Run scope-gated recon for a program.")
    p_recon.add_argument("profile", help="Path to the program profile YAML.")
    p_recon.add_argument("--db", default="vantage.sqlite", help="SQLite store path.")
    p_recon.set_defaults(func=_cmd_recon)

    p_rank = sub.add_parser("rank", help="Score and route stored assets to techniques.")
    p_rank.add_argument("profile", help="Path to the program profile YAML.")
    p_rank.add_argument("--db", default="vantage.sqlite", help="SQLite store path.")
    p_rank.add_argument("--top", type=int, default=20, help="How many top assets to show.")
    p_rank.set_defaults(func=_cmd_rank)

    p_hunt = sub.add_parser(
        "hunt", help="Run safe, detection-only detectors against top-ranked assets."
    )
    p_hunt.add_argument("profile", help="Path to the program profile YAML.")
    p_hunt.add_argument("--db", default="vantage.sqlite", help="SQLite store path.")
    p_hunt.add_argument("--max-assets", type=int, default=25, help="Max assets to hunt.")
    p_hunt.add_argument("--timeout", type=int, default=10, help="Per-request timeout (s).")
    p_hunt.set_defaults(func=_cmd_hunt)

    p_val = sub.add_parser(
        "validate", help="Run candidate findings through the 7-Question Gate."
    )
    p_val.add_argument("profile", help="Path to the program profile YAML.")
    p_val.add_argument("--db", default="vantage.sqlite", help="SQLite store path.")
    p_val.set_defaults(func=_cmd_validate)

    p_rep = sub.add_parser("report", help="Render validated findings as a report.")
    p_rep.add_argument("profile", help="Path to the program profile YAML.")
    p_rep.add_argument("--db", default="vantage.sqlite", help="SQLite store path.")
    p_rep.add_argument("--format", choices=["md", "json"], default="md", help="Output format.")
    p_rep.add_argument("--out", help="Write to this file instead of stdout.")
    p_rep.add_argument(
        "--record", action="store_true",
        help="Mark reported findings so later runs can show what's new.",
    )
    p_rep.set_defaults(func=_cmd_report)

    p_run = sub.add_parser(
        "run", help="Run the full pipeline: recon -> rank -> hunt -> validate -> report."
    )
    p_run.add_argument("profile", help="Path to the program profile YAML.")
    p_run.add_argument("--db", default="vantage.sqlite", help="SQLite store path.")
    p_run.add_argument("--max-assets", type=int, default=25, help="Max assets to hunt.")
    p_run.add_argument("--timeout", type=int, default=10, help="Per-request timeout (s).")
    p_run.add_argument("--format", choices=["md", "json"], default="md", help="Report format.")
    p_run.add_argument("--out", help="Write the report to this file instead of stdout.")
    p_run.add_argument(
        "--record", action=argparse.BooleanOptionalAction, default=True,
        help="Record reported findings so later runs show what's new (default: on).",
    )
    p_run.add_argument("--no-report", action="store_true", help="Stop after validate.")
    p_run.set_defaults(func=_cmd_run)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
