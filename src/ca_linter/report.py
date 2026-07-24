"""Render an assessment to a standalone, print-friendly HTML report.

ARCHITECT'S BRIEFING
====================
What it does: turns a posture assessment (and optional drift between two
snapshots) into one HTML page that opens with a business-language executive
summary - the normalized score, how many checks were evaluated, the severity
counts, and the top risks - then the ranked findings, the drift section, an
honest coverage section, and a methodology/limitations block.

Security / design decisions embedded:
  * The exec summary leads with the D7a normalized score and "N of M checks
    evaluated", so coverage is visible up front rather than buried.
  * Drift findings inherit the severity of the control they undermine
    (decision D17, Option 1): the DRIFT_SEVERITY map encodes that ruling, and
    a policy's drift finding takes the most severe of its changes. Every drift
    finding still carries a framework mapping and remediation, so the house
    "severity + framework + remediation" rule holds for drift too.
  * The coverage section states not-evaluated checks as risk, never as a pass
    (decision D10 / J's Q2 ruling) - the report says plainly the tool cannot
    assess what it cannot see.
  * The methodology block ships the point-in-time and configuration-vs-
    enforcement limits (SCOPE.md), so the report's claims stay bounded.
  * HTML autoescaping is on; policy display names and GUIDs come from the
    tenant and must never be rendered as markup.

60-second explanation: "The report opens the way a consultant would brief an
executive - one score, what moved since last time, and the three things to
fix first - then backs it with ranked, framework-mapped findings and a plain
statement of what the assessment did and did not cover."
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import posture
from .diff import DriftReport, diff_snapshots
from .posture import Assessment
from .scoring import SEVERITY_ORDER, Finding, rank
from .snapshot import Snapshot

_TEMPLATE_DIR = Path(__file__).parent / "templates"

# The methodology/limitations block (SCOPE.md "Honest-limits statement").
LIMITS: list[tuple[str, str]] = [
    (
        "Point-in-time",
        (
            "A snapshot reflects the tenant state at the capture instant. Findings speak "
            "only to that moment, not to what was enforced before or after it."
        ),
    ),
    (
        "Configuration, not enforcement",
        (
            "Reading policy definitions shows what is configured, not what is enforced at "
            "run time. Report-only policies, OR-bypass paths, conditions that rarely trigger, "
            "token lifetime, and application-level legacy-auth weaknesses are outside what "
            "policy JSON can prove. This tool assesses Conditional Access posture, not the "
            "full identity attack surface."
        ),
    ),
]

# Decision D17 (Option 1): a security-relevant drift inherits the severity of
# the rule/control it undermines.
DRIFT_SEVERITY: dict[str, str] = {
    "state": "High",
    "grant-control": "High",
    "exclusion": "High",
    "assignment": "Medium",
    "session": "Low",
}
_DRIFT_FRAMEWORKS = {"MCSB": "IM-7"}  # change control; no direct CIS M365 CA control

# Printed in the report footer so a client can pin the exact benchmark versions.
FRAMEWORK_VERSIONS = "MCSB v1 · CIS Microsoft 365 Foundations Benchmark v4.0.0"


def _most_severe(severities: list[str]) -> str:
    return min(severities, key=lambda s: SEVERITY_ORDER[s])


def _is_drift(finding: Finding) -> bool:
    return finding.check.startswith("DRIFT")


def headline_risks(
    lint_findings: list[Finding], drift_findings: list[Finding], n: int = 3
) -> list[Finding]:
    """The 'fix first' list for the executive summary (decision Q1).

    Recent security-relevant drift is promoted into the headline alongside
    standing findings: ranked by severity, and at equal severity a drift
    change (new and actionable) surfaces ahead of a long-standing finding,
    so "what changed and is bad" cannot hide below the fold.
    """
    combined = lint_findings + drift_findings
    ordered = sorted(
        combined,
        key=lambda f: (SEVERITY_ORDER[f.severity], 0 if _is_drift(f) else 1, -len(f.affected)),
    )
    return ordered[:n]


def drift_to_findings(drift: DriftReport) -> list[Finding]:
    """Promote security-relevant drift to ranked findings (decision D17).

    A removed policy is lost enforcement (High). A modified policy takes the
    most severe of its security-relevant changes. Added policies are context,
    not findings, and are listed separately in the report.
    """
    findings: list[Finding] = []
    for name in drift.removed:
        findings.append(
            Finding(
                check="DRIFT-REMOVED",
                title=f"Policy removed since last review: {name}",
                severity="High",
                summary="A policy present at the last review is gone; the enforcement it provided is lost.",
                affected=[name],
                frameworks=dict(_DRIFT_FRAMEWORKS),
                remediation="Confirm the removal was intended and approved; if not, restore it from the prior snapshot.",
                effort="Low - review",
            )
        )
    for m in drift.modified:
        relevant = [c for c in m.changes if c.security_relevant]
        if not relevant:
            continue
        severity = _most_severe([DRIFT_SEVERITY.get(c.kind, "Medium") for c in relevant])
        findings.append(
            Finding(
                check="DRIFT",
                title=f"Security-relevant change: {m.name}",
                severity=severity,
                summary="; ".join(c.detail for c in relevant),
                affected=[m.name],
                frameworks=dict(_DRIFT_FRAMEWORKS),
                remediation="Confirm this change was intended and approved against the last reviewed baseline; revert if unintended.",
                effort="Low - review",
            )
        )
    return rank(findings)


def _environment() -> Environment:
    return Environment(
        loader=FileSystemLoader(_TEMPLATE_DIR),
        autoescape=select_autoescape(["html"]),
    )


def build_report_html(
    assessment: Assessment,
    *,
    tool_name: str,
    drift: DriftReport | None = None,
    client_name: str = "Demo Environment",
    scope_note: str = "",
    generated: str | None = None,
) -> str:
    """Render the full report to an HTML string."""
    generated = generated or datetime.now(tz=UTC).date().isoformat()
    drift_findings = drift_to_findings(drift) if drift is not None else []
    return _environment().get_template("report.html.j2").render(
        tool_name=tool_name,
        client_name=client_name,
        generated=generated,
        summary=assessment.summary,
        findings=assessment.findings,
        top_risks=headline_risks(assessment.findings, drift_findings),
        coverage=assessment.coverage,
        drift=drift,
        drift_findings=drift_findings,
        limits=LIMITS,
        framework_versions=FRAMEWORK_VERSIONS,
        scope_note=scope_note,
    )


def write_report(
    snapshot: Snapshot,
    output: str | Path,
    *,
    tool_name: str,
    old_snapshot: Snapshot | None = None,
    client_name: str = "Demo Environment",
    scope_note: str = "",
) -> Path:
    """Assess a snapshot (with optional drift) and write the HTML report."""
    assessment = posture.assess(snapshot)
    drift = diff_snapshots(old_snapshot, snapshot) if old_snapshot is not None else None
    html = build_report_html(
        assessment,
        tool_name=tool_name,
        drift=drift,
        client_name=client_name,
        scope_note=scope_note,
    )
    path = Path(output)
    path.write_text(html, encoding="utf-8")
    return path
