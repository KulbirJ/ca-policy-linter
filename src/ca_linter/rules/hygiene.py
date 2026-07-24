"""Hygiene rules - drift, decay, and sprawl in the policy set (CA004, CA005,
CA011, CA012, CA016).

ARCHITECT'S BRIEFING
====================
What it does: five checks on the health of the policy set over time. CA004
flags policies left in report-only past a staleness threshold (a pilot that
never shipped). CA005 flags fully configured policies that are switched off.
CA011 flags exclusion sprawl - excluded groups large in absolute or relative
terms. CA012 flags stale exclusions - excluded principals with no recent
sign-in. CA016 flags duplicate or conflicting policies on the same audience.

Security decisions embedded: all thresholds are decision D11, read from
snapshot.context so the CLI can override them; severities and mappings are
J's calls. CA011/CA012 need group_sizes / sign_in_recency and report "not
evaluated" without them. Break-glass principals are exempt from CA012 -
emergency accounts are meant not to sign in.

60-second explanation: "Conditional Access rots quietly - pilots left in
report-only, policies switched off and forgotten, exclusion lists that grow
until they swallow the protection. These checks surface that decay so the
policy set means today what it meant when it was written."
"""

from __future__ import annotations

from ..snapshot import (
    DOMAIN_GROUP_SIZES,
    DOMAIN_POLICIES,
    DOMAIN_SIGN_IN_RECENCY,
    Snapshot,
)
from . import _policy as P
from .base import rule


@rule(
    id="CA004",
    title="Report-only policy appears production-intended and is stale",
    severity="Medium",
    frameworks={"MCSB": "IM-7"},  # no direct CIS M365 control for policy lifecycle
    remediation=(
        "Review each stale report-only policy: enable it if it is meant to "
        "enforce, or retire it. Report-only observes but protects nothing."
    ),
    effort="Low - decision + config",
    summary="A report-only policy left for weeks enforces nothing while looking active.",
)
def check_stale_report_only(snap: Snapshot) -> list[str]:
    limit = P.staleness_days(snap)
    offenders: list[str] = []
    for p in snap.policies:
        if not P.is_report_only(p):
            continue
        age = P.age_days(P.created(p))
        if age is not None and age > limit:
            offenders.append(f"{P.name(p)} (report-only for ~{age} days)")
    return offenders


@rule(
    id="CA005",
    title="Policy is fully configured but disabled",
    severity="Medium",
    frameworks={"MCSB": "IM-7"},  # no direct CIS M365 control for policy lifecycle
    remediation=(
        "Confirm intent for each disabled-but-configured policy: enable it, or "
        "delete it so the policy set reflects what is actually enforced."
    ),
    effort="Low - decision + config",
    summary="A configured policy switched off may be an accidental protection gap.",
)
def check_disabled_but_configured(snap: Snapshot) -> list[str]:
    return [P.name(p) for p in snap.policies if P.is_disabled(p) and P.has_any_grant(p)]


@rule(
    id="CA011",
    title="Exclusion sprawl - excluded group exceeds threshold",
    severity="High",
    frameworks={"MCSB": "IM-7"},  # no direct CIS M365 control for exclusion sprawl
    remediation=(
        "Shrink or justify large exclusion groups. Every excluded member is "
        "outside the control; a big exclusion quietly repeals the policy for a "
        "large slice of the tenant."
    ),
    effort="Medium - membership review",
    requires=(DOMAIN_POLICIES, DOMAIN_GROUP_SIZES),
    summary="A large excluded group silently repeals the policy for those users.",
)
def check_exclusion_sprawl(snap: Snapshot) -> list[str]:
    sizes = P.group_sizes(snap)
    total = P.tenant_user_count(snap)
    user_limit = P.exclusion_user_threshold(snap)
    pct_limit = P.exclusion_pct_threshold(snap)
    offenders: list[str] = []
    for p in snap.policies:
        if not P.is_enabled(p):
            continue
        for g in P.exclude_groups(p):
            size = sizes.get(g)
            if size is None:
                continue
            over_abs = size > user_limit
            over_pct = total > 0 and (size / total) > pct_limit
            if over_abs or over_pct:
                pct = f", {size / total:.0%} of tenant" if total else ""
                offenders.append(f"{P.name(p)} excludes group {g} ({size} users{pct})")
    return offenders


@rule(
    id="CA012",
    title="Stale exclusions - excluded principal with no recent sign-in",
    severity="Medium",
    frameworks={"MCSB": "IM-7"},  # no direct CIS M365 control for stale exclusions
    remediation=(
        "Remove excluded principals that no longer sign in. Stale exclusions "
        "accumulate risk: an unused excluded account is a standing bypass no "
        "one is watching."
    ),
    effort="Medium - access review",
    requires=(DOMAIN_POLICIES, DOMAIN_SIGN_IN_RECENCY),
    summary="An excluded account that never signs in is a forgotten standing bypass.",
)
def check_stale_exclusions(snap: Snapshot) -> list[str]:
    recency = P.sign_in_recency(snap)
    bg = P.break_glass_principals(snap)
    limit = P.stale_signin_days(snap)
    offenders: list[str] = []
    for p in snap.policies:
        if not P.is_enabled(p):
            continue
        for principal in P.exclude_users(p):
            if principal in bg:
                continue  # break-glass is meant not to sign in
            last = recency.get(principal)
            age = P.age_days(last) if last else None
            if age is not None and age > limit:
                offenders.append(f"{P.name(p)} excludes {principal} (no sign-in ~{age} days)")
    return offenders


def _audience_key(p: dict) -> tuple:
    return (
        frozenset(P.include_users(p)),
        frozenset(P.include_groups(p)),
        frozenset(P.include_roles(p)),
        frozenset(P.include_apps(p)),
    )


@rule(
    id="CA016",
    title="Duplicate or conflicting policies on the same audience",
    severity="Medium",
    frameworks={"MCSB": "IM-7"},  # no direct CIS M365 control for policy conflicts
    remediation=(
        "Consolidate policies that share the same audience and apps. Where one "
        "blocks and another grants, CA's most-restrictive-wins can produce "
        "surprising results; make the intent explicit in a single policy."
    ),
    effort="Medium - policy consolidation",
    summary="Overlapping policies on one audience make enforcement hard to reason about.",
)
def check_duplicate_conflicting(snap: Snapshot) -> list[str]:
    by_audience: dict[tuple, list[dict]] = {}
    for p in snap.policies:
        if not P.is_enabled(p):
            continue
        by_audience.setdefault(_audience_key(p), []).append(p)
    offenders: list[str] = []
    for group in by_audience.values():
        if len(group) < 2:
            continue
        blocks = any(P.blocks_access(p) for p in group)
        grants = any(P.has_any_grant(p) and not P.blocks_access(p) for p in group)
        names = ", ".join(P.name(p) for p in group)
        if blocks and grants:
            offenders.append(f"Conflicting (block + grant) on same audience: {names}")
        else:
            offenders.append(f"Duplicate policies on same audience: {names}")
    return offenders
