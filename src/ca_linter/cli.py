"""CLI entry point. Fast-path boilerplate - wire collectors here."""

import argparse

from .report import write_html
from .scoring import Finding


def _collect() -> list[Finding]:
    """Run every collector and return the combined findings.

    Wire real collectors here as they are built. The placeholder finding
    below exists so the scaffold renders a working report on day one.
    """
    return [
        Finding(
            check="scaffold",
            title="Scaffold finding - replace with real collectors",
            severity="Low",
            summary="The template renders end to end before any checks exist.",
            affected=["demo-object-1"],
            frameworks={"CIS": "0.0"},
            remediation="Implement collectors per SCOPE.md, then delete this.",
            effort="Low",
        )
    ]


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="ca-lint",
        description="Security assessment - read-only, produces a prioritized report",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    report = sub.add_parser("report", help="Run all checks and write an HTML report")
    report.add_argument("--output", default="report.html", help="Output HTML path")
    report.add_argument("--client", default="Demo Environment", help="Name for the report header")
    args = parser.parse_args()

    findings = _collect()
    path = write_html(
        findings,
        args.output,
        tool_name=parser.prog,
        client_name=args.client,
    )
    print(f"Report written to {path} ({len(findings)} findings)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
