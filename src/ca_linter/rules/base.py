"""Rule engine - the registry, the @rule decorator, and the runner.

ARCHITECT'S BRIEFING
====================
What it does: defines what a lint rule IS and runs the whole set against a
snapshot. A rule is one predicate function (given a snapshot, return the
names of the policies that offend) plus declarative metadata - its severity,
framework mapping, and remediation wording. The runner turns each rule's
returned offenders into a house `Finding`, and turns any rule it could not
evaluate into a `CoverageGap`.

Security / design decisions embedded here:
  * The decorator arguments ARE the decision log. Severity, framework control
    IDs, and remediation wording are J's calls (CLAUDE.md rule 4); they live
    as data on each rule, not as judgement buried in detection code. This is
    what lets the rule author write only detection logic and keeps every
    finding carrying severity + framework + remediation by construction.
  * "Not evaluated" is a first-class outcome (decision D10). If a rule needs
    data the snapshot doesn't carry, it is reported as a coverage gap naming
    the missing data - never as a silent pass. A skipped check that looks
    like a pass is the failure mode that gets a consultant in trouble.
  * A rule that raises is contained, not fatal (decision D10 extended to
    code): one buggy rule becomes a coverage gap, the rest of the run still
    completes. A partial, honest report beats a crash.
  * Severity may be context-adjusted (decision D6): a rule's severity can be
    a callable(snapshot) -> level, so e.g. device-compliance severity can
    flex on tenant profile. Fixed string severities are validated at
    registration; callable ones at run time.
  * Adding a rule is one function in a rule module - auto-registered, nothing
    to wire in the CLI. The same registry generates the README rule catalog,
    so the documented checks can never drift from the implemented ones.

60-second client explanation: "Each check is a small, self-contained rule
that carries its own severity, the control it maps to in your framework, and
the fix. Adding a check is adding one function - so the tool grows without
growing risk. If we couldn't read the data a check needs, the report says
'not evaluated' and names what was missing, instead of pretending it passed."
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from .. import snapshot as snap_mod
from ..scoring import SEVERITY_ORDER, Finding
from ..snapshot import Snapshot

# A rule's severity is either a fixed level or a function of the snapshot.
SeveritySpec = str | Callable[[Snapshot], str]
# A rule's detection function: given a snapshot, return offending policy labels.
RuleFn = Callable[[Snapshot], list[str]]


@dataclass(frozen=True)
class Rule:
    """A lint check: detection logic plus the metadata every finding needs."""

    id: str
    title: str
    severity: SeveritySpec
    frameworks: dict[str, str]
    remediation: str
    fn: RuleFn
    effort: str = ""
    summary: str = ""
    requires: tuple[str, ...] = (snap_mod.DOMAIN_POLICIES,)

    def severity_for(self, snapshot: Snapshot) -> str:
        """Resolve severity for this snapshot (supports context adjustment)."""
        level = self.severity(snapshot) if callable(self.severity) else self.severity
        if level not in SEVERITY_ORDER:
            raise ValueError(
                f"Rule {self.id} produced invalid severity {level!r}; "
                f"expected one of {list(SEVERITY_ORDER)}"
            )
        return level


@dataclass
class CoverageGap:
    """A rule that could not run, and why - fuels the report's coverage note."""

    rule_id: str
    title: str
    reason: str
    missing: list[str] = field(default_factory=list)


_REGISTRY: dict[str, Rule] = {}


def rule(
    *,
    id: str,
    title: str,
    severity: SeveritySpec,
    frameworks: dict[str, str],
    remediation: str,
    effort: str = "",
    summary: str = "",
    requires: tuple[str, ...] = (snap_mod.DOMAIN_POLICIES,),
) -> Callable[[RuleFn], RuleFn]:
    """Register a detection function as a lint rule.

    The decorated function takes a Snapshot and returns the labels (names or
    ids) of the policies that offend. Everything else - severity, framework
    mapping, remediation - is J's decision, supplied here as data.
    """

    def decorator(fn: RuleFn) -> RuleFn:
        if id in _REGISTRY:
            raise ValueError(f"Duplicate rule id {id!r} (already registered)")
        if isinstance(severity, str) and severity not in SEVERITY_ORDER:
            raise ValueError(
                f"Rule {id} declares invalid severity {severity!r}; "
                f"expected one of {list(SEVERITY_ORDER)}"
            )
        for domain in requires:
            if domain not in snap_mod.ALL_DOMAINS:
                raise ValueError(f"Rule {id} requires unknown data domain {domain!r}")
        _REGISTRY[id] = Rule(
            id=id,
            title=title,
            severity=severity,
            frameworks=frameworks,
            remediation=remediation,
            fn=fn,
            effort=effort,
            summary=summary,
            requires=tuple(requires),
        )
        return fn

    return decorator


def all_rules() -> list[Rule]:
    """Every registered rule, sorted by id for stable catalogs and output."""
    return [_REGISTRY[k] for k in sorted(_REGISTRY)]


def clear_registry() -> None:
    """Empty the registry. For tests only - never call from tool code."""
    _REGISTRY.clear()


def run_rules(
    snapshot: Snapshot, rules: list[Rule] | None = None
) -> tuple[list[Finding], list[CoverageGap]]:
    """Evaluate rules against a snapshot.

    Returns (findings, coverage_gaps). A rule whose required data is missing,
    or that raises, becomes a coverage gap - never a silent pass. A rule that
    runs and finds nothing simply produces no finding.
    """
    findings: list[Finding] = []
    coverage: list[CoverageGap] = []

    for r in rules if rules is not None else all_rules():
        missing = snapshot.missing(r.requires)
        if missing:
            coverage.append(
                CoverageGap(
                    rule_id=r.id,
                    title=r.title,
                    reason="required data not collected",
                    missing=missing,
                )
            )
            continue
        try:
            offenders = r.fn(snapshot)
            severity = r.severity_for(snapshot)
        except Exception as exc:  # noqa: BLE001 - one bad rule must not sink the run
            coverage.append(
                CoverageGap(
                    rule_id=r.id,
                    title=r.title,
                    reason=f"rule raised: {type(exc).__name__}",
                )
            )
            continue
        if offenders:
            findings.append(
                Finding(
                    check=r.id,
                    title=r.title,
                    severity=severity,
                    summary=r.summary,
                    affected=list(offenders),
                    frameworks=dict(r.frameworks),
                    remediation=r.remediation,
                    effort=r.effort,
                )
            )
    return findings, coverage
