"""Snapshot drift detector - what changed between two captures (decision D4).

ARCHITECT'S BRIEFING
====================
What it does: compares two snapshots and reports policies added, removed, or
modified. Modifications are classified two ways (decision D4): security-
relevant changes (state flipped, MFA/grant control removed, exclusions grown,
assignment broadened, session control removed) are called out; cosmetic
changes (a renamed policy) are listed as informational. Crucially, a control
being *added* is not assumed benign: under an OR operator, adding a weak
control (hybrid/domain-joined) alongside MFA, or flipping the operator from
AND to OR, is a regression the detector flags. This is the "what changed
since the last review" half of the tool.

Security decisions embedded: the list of change types treated as security-
relevant is J's ruling (D4). The comparison keys on policy id, so a rename is
a modification (informational), not a delete-plus-add that would hide the
history. The detector reports facts about change; assigning a severity to a
drift and promoting it to a ranked Finding is a separate, logged decision so
this module never invents severities.

60-second explanation: "Point two snapshots at this and it tells you exactly
what moved in your Conditional Access between reviews - and separates the
changes that weaken your posture, like an MFA control being removed or an
exclusion growing, from cosmetic edits like a policy being renamed."
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .rules import _policy as P
from .snapshot import Snapshot


@dataclass
class Change:
    """One field-level change within a modified policy."""

    kind: str  # e.g. "state", "grant-control", "exclusion", "assignment", "session"
    detail: str
    security_relevant: bool


@dataclass
class PolicyDrift:
    """All changes to a single policy that exists in both snapshots."""

    policy_id: str
    name: str
    changes: list[Change] = field(default_factory=list)

    @property
    def security_relevant(self) -> bool:
        return any(c.security_relevant for c in self.changes)


@dataclass
class DriftReport:
    added: list[str] = field(default_factory=list)  # policy names new in the second snapshot
    removed: list[str] = field(default_factory=list)  # policy names gone from the second
    modified: list[PolicyDrift] = field(default_factory=list)

    @property
    def security_relevant_count(self) -> int:
        return (
            len(self.added)
            + len(self.removed)
            + sum(1 for m in self.modified if m.security_relevant)
        )


def _by_id(policies: list[dict]) -> dict[str, dict]:
    return {str(p.get("id", "")): p for p in policies}


def _grew(old: list[str], new: list[str]) -> list[str]:
    """Items present in new but not old (the audience/exclusion grew)."""
    return sorted(set(new) - set(old))


def _diff_policy(old: dict, new: dict) -> list[Change]:
    changes: list[Change] = []

    if P.name(old) != P.name(new):
        changes.append(Change("rename", f"{P.name(old)!r} -> {P.name(new)!r}", False))

    if P.state(old) != P.state(new):
        # A move toward less enforcement is the drift that matters most.
        changes.append(
            Change("state", f"state {P.state(old)!r} -> {P.state(new)!r}", True)
        )

    old_controls, new_controls = set(P.built_in_controls(old)), set(P.built_in_controls(new))
    old_op, new_op = P.grant_operator(old), P.grant_operator(new)
    removed_controls = old_controls - new_controls
    added_controls = new_controls - old_controls

    if removed_controls:
        changes.append(
            Change("grant-control", f"grant controls removed: {sorted(removed_controls)}", True)
        )

    # An operator flip AND -> OR widens the ways to satisfy the grant, so the
    # same controls now enforce less: a weakening, not a cosmetic edit.
    if old_op == "AND" and new_op == "OR":
        changes.append(
            Change("grant-control", "grant operator AND -> OR (bypass paths widened)", True)
        )

    # Under OR, ADDING a weak control alongside MFA is a regression, not a gain:
    # it lets device state stand in for MFA (see CA013 / decision D12). Acceptable
    # additions like compliantDevice fall through to the informational branch.
    weak_added = added_controls & P.WEAK_OR_CONTROLS
    if new_op == "OR" and "mfa" in new_controls and weak_added:
        changes.append(
            Change(
                "grant-control",
                f"weak control added under OR: {sorted(weak_added)} (MFA now bypassable)",
                True,
            )
        )
        added_controls = added_controls - weak_added

    if added_controls:
        changes.append(
            Change("grant-control", f"grant controls added: {sorted(added_controls)}", False)
        )
    if P.has_auth_strength(old) and not P.has_auth_strength(new):
        changes.append(Change("grant-control", "authentication strength removed", True))

    # Exclusions growing weakens coverage; assignment growing broadens reach.
    for label, getter in (
        ("excludeUsers", P.exclude_users),
        ("excludeGroups", P.exclude_groups),
        ("excludeRoles", P.exclude_roles),
    ):
        grew = _grew(getter(old), getter(new))
        if grew:
            changes.append(Change("exclusion", f"{label} grew by {grew}", True))

    for label, getter in (
        ("includeUsers", P.include_users),
        ("includeGroups", P.include_groups),
        ("includeRoles", P.include_roles),
        ("includeApplications", P.include_apps),
    ):
        grew = _grew(getter(old), getter(new))
        if grew:
            changes.append(Change("assignment", f"{label} broadened by {grew}", True))

    old_session, new_session = P.session_controls(old), P.session_controls(new)
    if old_session and not new_session:
        changes.append(Change("session", "session controls removed", True))

    return changes


def diff_snapshots(old: Snapshot, new: Snapshot) -> DriftReport:
    """Compare two snapshots (old -> new) and return a classified drift report."""
    old_by_id, new_by_id = _by_id(old.policies), _by_id(new.policies)
    report = DriftReport()

    for pid, p in new_by_id.items():
        if pid not in old_by_id:
            report.added.append(P.name(p))
    for pid, p in old_by_id.items():
        if pid not in new_by_id:
            report.removed.append(P.name(p))

    for pid in old_by_id.keys() & new_by_id.keys():
        changes = _diff_policy(old_by_id[pid], new_by_id[pid])
        if changes:
            report.modified.append(PolicyDrift(pid, P.name(new_by_id[pid]), changes))

    report.added.sort()
    report.removed.sort()
    report.modified.sort(key=lambda m: m.name)
    return report
