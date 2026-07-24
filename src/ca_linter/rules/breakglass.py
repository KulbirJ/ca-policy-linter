"""Break-glass / emergency-access rules (CA001, CA002).

ARCHITECT'S BRIEFING
====================
What it does: checks the two failure modes of emergency-access accounts.
CA001 catches a tenant-wide MFA/compliance policy that does NOT exclude a
break-glass account - the account that locks you out of your own tenant
during an MFA or federation outage. CA002 catches the opposite extreme - a
break-glass account excluded from every enforcing policy, which bypasses all
controls and therefore must be compensated by sign-in alerting.

Security decisions embedded: severity, framework mapping and remediation are
J's calls, carried on the @rule decorator. Break-glass identity is a lint-
time input (config object-IDs + name heuristic, decision D8) stored in
snapshot.context, so the rules stay pure and testable.

60-second explanation: "Every tenant needs at least one emergency-access
account that can always get in. CA001 makes sure your MFA policy won't lock
that account out during an outage; CA002 makes sure that if the account
bypasses your controls, someone is watching when it's used."
"""

from __future__ import annotations

from ..snapshot import Snapshot
from . import _policy as P
from .base import rule


@rule(
    id="CA001",
    title="Emergency-access account not excluded from a tenant-wide MFA policy",
    severity="High",
    frameworks={"MCSB": "IM-6", "CIS M365": "confirm § (break-glass MFA exclusion)"},
    remediation=(
        "Exclude at least one dedicated emergency-access account from every "
        "tenant-wide MFA/compliance policy so an MFA or federation outage "
        "cannot lock all administrators out of the tenant."
    ),
    effort="Low - config change",
    summary="A tenant-wide MFA policy that excludes no break-glass account risks total lockout.",
)
def check_breakglass_not_excluded(snap: Snapshot) -> list[str]:
    bg = P.break_glass_principals(snap)
    if not bg:
        # No break-glass identified at all - a High finding in its own right,
        # surfaced by the break-glass resolver, not silently passed here.
        return ["No emergency-access account was identified for this tenant"]
    offenders: list[str] = []
    for p in snap.policies:
        if not P.is_enabled(p) or not P.targets_all_users(p):
            continue
        if not (P.requires_mfa(p) or P.requires_compliant_or_hybrid(p)):
            continue
        excluded = set(P.exclude_users(p)) | set(P.exclude_groups(p))
        if not (bg & excluded):
            offenders.append(P.name(p))
    return offenders


@rule(
    id="CA002",
    title="Break-glass account bypasses all policies without compensating alerting",
    severity="Medium",
    frameworks={"MCSB": "IM-2", "CIS M365": "confirm § (emergency account monitoring)"},
    remediation=(
        "Where an emergency-access account is excluded from enforcement, "
        "compensate with a high-priority alert on every sign-in by that "
        "account (this tool cannot see alert rules, so verify manually)."
    ),
    effort="Low - alerting config",
    summary="An account excluded from enforcement must be monitored on use.",
)
def check_breakglass_bypass_unmonitored(snap: Snapshot) -> list[str]:
    bg = P.break_glass_principals(snap)
    if not bg:
        return []
    excluded_somewhere: set[str] = set()
    for p in snap.policies:
        if not P.is_enabled(p) or not P.has_any_grant(p):
            continue
        excluded_somewhere |= (set(P.exclude_users(p)) | set(P.exclude_groups(p))) & bg
    # Flag each break-glass principal that bypasses at least one enforcing
    # policy - it needs monitoring the tool can't confirm.
    return sorted(excluded_somewhere)
