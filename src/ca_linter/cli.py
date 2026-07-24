"""CLI entry point - subcommands snapshot | lint | diff.

Read-only by house rule. `lint` and `diff` never touch the network; they run
against snapshot files, so results are deterministic and testable. `snapshot`
(the only networked path) is delivered with the Graph collector.
"""

import argparse

from . import snapshot as snap_mod
from .report import write_report

TOOL_NAME = "Conditional Access Linter"


def _cmd_snapshot(args: argparse.Namespace) -> int:
    # Imported lazily so lint/diff never require network libraries or creds.
    from dotenv import load_dotenv

    from . import graph

    load_dotenv()
    config = graph.GraphConfig.from_env()
    token = graph.acquire_token(config)
    snap = graph.collect_snapshot(graph.build_client(token), tenant_ref=config.tenant_id)
    path = snap_mod.save(snap, args.root, args.label)
    print(f"Snapshot written to {path} ({len(snap.policies)} policies)")
    if snap.collection_notes:
        print("Collection notes (checks that will report 'not evaluated'):")
        for note in snap.collection_notes:
            print(f"  - {note}")
    return 0


def _cmd_lint(args: argparse.Namespace) -> int:
    snap = snap_mod.load(snap_mod.resolve(args.snapshot, args.root, args.label))
    old = (
        snap_mod.load(snap_mod.resolve(args.since, args.root, args.label))
        if args.since
        else None
    )
    out = write_report(
        snap,
        args.output,
        tool_name=TOOL_NAME,
        old_snapshot=old,
        client_name=args.client,
        scope_note=args.scope_note,
    )
    print(f"Report written to {out}")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    old = snap_mod.load(snap_mod.resolve(args.old, args.root, args.label))
    new = snap_mod.load(snap_mod.resolve(args.new, args.root, args.label))
    out = write_report(
        new, args.output, tool_name=TOOL_NAME, old_snapshot=old, client_name=args.client
    )
    print(f"Drift report written to {out}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ca-lint",
        description="Conditional Access as Code - read-only linter + drift detector",
    )
    parser.add_argument("--root", default="snapshots", help="Snapshot store root directory")
    parser.add_argument("--label", default="default", help="Snapshot label (subdirectory)")
    sub = parser.add_subparsers(dest="command", required=True)

    snap_p = sub.add_parser("snapshot", help="Export CA policies to a timestamped JSON snapshot")
    snap_p.set_defaults(func=_cmd_snapshot)

    lint_p = sub.add_parser("lint", help="Evaluate a snapshot and write an HTML report")
    lint_p.add_argument("snapshot", nargs="?", default="latest", help="Snapshot path or latest/previous")
    lint_p.add_argument("--since", help="Prior snapshot to include drift (path or previous)")
    lint_p.add_argument("--output", default="report.html", help="Output HTML path")
    lint_p.add_argument("--client", default="Demo Environment", help="Name for the report header")
    lint_p.add_argument("--scope-note", default="", help="What this assessment did not cover")
    lint_p.set_defaults(func=_cmd_lint)

    diff_p = sub.add_parser("diff", help="Compare two snapshots and write a drift report")
    diff_p.add_argument("old", help="Older snapshot path or latest/previous")
    diff_p.add_argument("new", help="Newer snapshot path or latest/previous")
    diff_p.add_argument("--output", default="drift.html", help="Output HTML path")
    diff_p.add_argument("--client", default="Demo Environment", help="Name for the report header")
    diff_p.set_defaults(func=_cmd_diff)

    return parser


def main() -> int:
    args = _build_parser().parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
