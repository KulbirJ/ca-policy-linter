"""Findings model and ranking - the consulting-grade layer.

ARCHITECT'S BRIEFING
====================
What it does: defines the single shape every finding in every tool must
take - severity, affected objects, framework control mapping, and a
remediation recommendation - then ranks findings and produces a headline
posture score for the executive summary.

Security/design decisions embedded here:
  * One finding shape across all ten tools. A scanner that emits pass/fail
    is a script; a scanner that emits ranked, framework-mapped, remediable
    findings is a consulting deliverable. This module enforces that.
  * Ranking is severity first, then blast radius (how many objects are
    affected), so the report leads with what a client should fix Monday.
  * Pure functions, no I/O - trivially testable, and the scoring logic can
    be defended in a client meeting without hand-waving about API behaviour.
  * DECISION for J (log in SCOPE.md): qualitative 4-level severity, or a
    weighted numeric score? Default here is qualitative with a derived
    posture score.

60-second client explanation: "Every check produces a finding with a
severity, the objects affected, the control it maps to in your framework,
and what to do about it. Findings are ranked so the report tells you what to
fix first, and the posture score gives leadership a single number to track
between assessments."
"""

from dataclasses import dataclass, field

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

# Weight per severity, used to derive the headline posture score.
# Tune per tool only with a logged decision - consistency across the
# portfolio is what makes the scores comparable.
SEVERITY_WEIGHT = {"Critical": 40, "High": 20, "Medium": 8, "Low": 3}


@dataclass
class Finding:
    """One assessed issue, in the shape every tool in the program emits."""

    check: str
    title: str
    severity: str  # Critical | High | Medium | Low
    summary: str = ""
    affected: list[str] = field(default_factory=list)
    frameworks: dict[str, str] = field(default_factory=dict)  # {"CIS M365": "1.1.4"}
    remediation: str = ""
    effort: str = ""  # e.g. "Low - config change" / "High - project"

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_ORDER:
            raise ValueError(
                f"Invalid severity {self.severity!r}; expected one of {list(SEVERITY_ORDER)}"
            )


def rank(findings: list[Finding]) -> list[Finding]:
    """Sort findings by severity (Critical first), then by blast radius."""
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], -len(f.affected)))


def posture_score(findings: list[Finding]) -> int:
    """Headline score from 100 (clean) down to 0, for the executive summary.

    Deliberately simple and explainable: every finding deducts its severity
    weight. A client must be able to understand the number in one sentence.
    """
    deduction = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
    return max(0, 100 - deduction)


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    """Count findings per severity, in severity order, for the summary bar."""
    return {sev: sum(1 for f in findings if f.severity == sev) for sev in SEVERITY_ORDER}
