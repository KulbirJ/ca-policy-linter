"""Posture assessment - runs the rules and derives the headline score (D7a).

ARCHITECT'S BRIEFING
====================
What it does: the single entry point that runs every rule against a snapshot
and packages the result the report needs - the ranked findings, the coverage
gaps, and a normalized posture score with the counts behind it.

Security / design decisions embedded (decision D7a):
  * The score is normalized against APPLICABLE rules, not merely the ones that
    happened to run, so it is comparable across runs. If coverage changes week
    to week, the denominator does not silently move.
  * A not-evaluated rule stays in the denominator AND is counted as its own
    severity weight in the numerator - a coverage gap can never flatter the
    score. Not knowing is treated as risk, which is what pushes a client to
    grant the read scopes that close the gap.
  * The score is bounded [0, 100] by construction (realized risk is a subset
    of risk-at-stake) so it never saturates at 0 while real differences remain,
    and remediating a finding can only raise it - the monotonicity a trend line
    needs. It is always reported next to "N of M checks evaluated" so a change
    in coverage is visible rather than disguised as a change in posture.

60-second explanation: "The score is your residual Conditional Access risk
across every check that applies to you. Fixing a finding always moves it up,
weighted so the worst issues move it most. Checks we couldn't run count
against you, not for you, and we always show how many of the checks we were
actually able to evaluate."
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .rules import base
from .scoring import SEVERITY_ORDER, SEVERITY_WEIGHT, Finding, rank, severity_counts
from .snapshot import Snapshot


@dataclass
class PostureSummary:
    score: int
    counts: dict[str, int]  # findings per severity
    applicable: int  # rules that apply to this tenant
    evaluated: int  # rules that actually ran (applicable - not_evaluated)
    not_evaluated: list[str] = field(default_factory=list)  # rule ids that couldn't run


@dataclass
class Assessment:
    findings: list[Finding]
    coverage: list  # list[base.CoverageGap]
    summary: PostureSummary


def _normalized_score(
    findings: list[Finding],
    at_stake_weight: int,
    not_evaluated_weight: int,
) -> int:
    if at_stake_weight <= 0:
        return 100
    realized = sum(SEVERITY_WEIGHT[f.severity] for f in findings) + not_evaluated_weight
    return max(0, min(100, round(100 * (1 - realized / at_stake_weight))))


def assess(snapshot: Snapshot, rules: list[base.Rule] | None = None) -> Assessment:
    """Run the rules and compute the normalized posture summary."""
    applicable = rules if rules is not None else base.all_rules()
    findings, coverage = base.run_rules(snapshot, applicable)

    not_evaluated_ids = {g.rule_id for g in coverage}
    by_id = {r.id: r for r in applicable}

    # Risk-at-stake = every applicable rule's resolved severity weight.
    at_stake = sum(SEVERITY_WEIGHT[r.severity_for(snapshot)] for r in applicable)
    # Not-evaluated rules count as their weight in the numerator (known unknown).
    not_eval_weight = sum(
        SEVERITY_WEIGHT[by_id[rid].severity_for(snapshot)] for rid in not_evaluated_ids
    )

    summary = PostureSummary(
        score=_normalized_score(findings, at_stake, not_eval_weight),
        counts=severity_counts(findings),
        applicable=len(applicable),
        evaluated=len(applicable) - len(not_evaluated_ids),
        not_evaluated=sorted(not_evaluated_ids),
    )
    return Assessment(findings=rank(findings), coverage=coverage, summary=summary)


# Re-exported so callers don't need to import scoring just for the order.
SEVERITIES = list(SEVERITY_ORDER)
