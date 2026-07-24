"""Coverage rules - who and what the policies actually protect.

ARCHITECT'S BRIEFING
====================
What it does: six checks on the reach of the policy set. CA006 (targets
nobody) catches policies that look protective but apply to an empty audience.
CA007 confirms privileged directory roles are covered by MFA. CA008 checks
for a baseline all-users MFA policy; CA009 for all-cloud-apps coverage so new
apps are protected by default. CA010 checks device-compliance enforcement,
with severity that flexes on the tenant's Intune posture (decision D6). CA014
checks guest/external MFA coverage.

Security decisions embedded: severities, framework mappings and remediation
are J's calls on the decorators. CA007 uses hardcoded well-known privileged
role template IDs (decision D2) and needs the role_names domain for display;
CA006 needs group_sizes to detect zero-member targeting - absent that data
these rules report "not evaluated", never a false pass.

60-second explanation: "These checks answer 'do your policies actually cover
the people and apps that matter?' - your admins, your guests, every cloud
app, and every user - and flag policies that are switched on but point at
nobody."
"""

from __future__ import annotations

from ..snapshot import (
    DOMAIN_GROUP_MEMBERS,
    DOMAIN_GROUP_SIZES,
    DOMAIN_POLICIES,
    DOMAIN_ROLE_MEMBERS,
    Snapshot,
)
from . import _policy as P
from .base import rule


@rule(
    id="CA006",
    title="Policy targets nobody (empty audience or zero-member group)",
    severity="High",
    frameworks={"MCSB": "IM-7"},  # no direct CIS M365 control for empty targeting
    remediation=(
        "Review the assignment. Either scope the policy to a real audience or "
        "remove it - an enabled policy that applies to no one is a false sense "
        "of protection and hides intent from the next reviewer."
    ),
    effort="Low - config change",
    requires=(DOMAIN_POLICIES, DOMAIN_GROUP_SIZES),
    summary="An enabled policy applying to no one protects no one.",
)
def check_targets_nobody(snap: Snapshot) -> list[str]:
    sizes = P.group_sizes(snap)
    offenders: list[str] = []
    for p in snap.policies:
        if not P.is_enabled(p):
            continue
        inc_users, inc_groups, inc_roles = (
            set(P.include_users(p)),
            set(P.include_groups(p)),
            set(P.include_roles(p)),
        )
        if not (inc_users or inc_groups or inc_roles):
            offenders.append(f"{P.name(p)} (empty include)")
            continue
        exc = set(P.exclude_users(p)) | set(P.exclude_groups(p)) | set(P.exclude_roles(p))
        if (inc_users | inc_groups | inc_roles) and (inc_users | inc_groups | inc_roles) <= exc:
            offenders.append(f"{P.name(p)} (include is a subset of exclude)")
            continue
        # Zero-member targeting: only groups are targeted and all are empty.
        if (
            inc_groups
            and not inc_users
            and not inc_roles
            and all(sizes.get(g, 1) == 0 for g in inc_groups)
        ):
            offenders.append(f"{P.name(p)} (all targeted groups have zero members)")
    return offenders


def _principal_groups(principal: str, group_members: dict[str, list[str]]) -> set[str]:
    return {gid for gid, members in group_members.items() if principal in members}


def _principal_has_mfa(
    snap: Snapshot, principal: str, roles_held: set[str], group_members: dict[str, list[str]]
) -> bool:
    """Does an enabled MFA policy actually apply to this admin principal?

    Accounts for exclusions (user or group) and narrowing conditions (a policy
    scoped to risky sign-ins does not protect a normal admin login), so a
    policy is only credited when it genuinely covers the principal.
    """
    pgroups = _principal_groups(principal, group_members)
    for p in snap.policies:
        if not (P.is_enabled(p) and P.requires_mfa(p)) or P.is_conditionally_narrowed(p):
            continue
        if principal in P.exclude_users(p) or pgroups & set(P.exclude_groups(p)):
            continue
        if roles_held & set(P.exclude_roles(p)):
            continue
        applies = (
            P.targets_all_users(p)
            or principal in P.include_users(p)
            or bool(pgroups & set(P.include_groups(p)))
            or bool(roles_held & set(P.include_roles(p)))
        )
        if applies:
            return True
    return False


@rule(
    id="CA007",
    title="Privileged directory roles not covered by an MFA-requiring policy",
    severity="Critical",
    frameworks={"MCSB": "PA-7", "CIS M365": "5.2.2.1"},
    remediation=(
        "Require MFA (ideally phishing-resistant authentication strength) for "
        "all privileged directory roles via an enabled Conditional Access "
        "policy targeting those roles."
    ),
    effort="Low - config change",
    requires=(DOMAIN_POLICIES, DOMAIN_ROLE_MEMBERS, DOMAIN_GROUP_MEMBERS),
    summary="Unprotected admin roles are the highest-value bypass in the tenant.",
)
def check_privileged_roles_mfa(snap: Snapshot) -> list[str]:
    """CA007-B (decision D15): resolve real admin principals and check each is
    actually covered - not merely that a policy names their role."""
    names = P.role_names(snap)
    role_members: dict[str, list[str]] = snap.context.get("role_members", {})
    group_members: dict[str, list[str]] = snap.context.get("group_members", {})

    # Map each admin principal to the privileged roles they hold.
    admins: dict[str, set[str]] = {}
    for template_id, principals in role_members.items():
        if template_id not in P.PRIVILEGED_ROLE_TEMPLATE_IDS:
            continue
        for principal in principals:
            admins.setdefault(principal, set()).add(template_id)

    uncovered_roles: set[str] = set()
    for principal, roles_held in admins.items():
        if not _principal_has_mfa(snap, principal, roles_held, group_members):
            uncovered_roles |= roles_held
    return sorted(names.get(r, P.PRIVILEGED_ROLE_TEMPLATE_IDS[r]) for r in uncovered_roles)


@rule(
    id="CA008",
    title="No baseline policy requires MFA for all users",
    severity="High",
    frameworks={"MCSB": "IM-6", "CIS M365": "5.2.2.2"},
    remediation=(
        "Deploy an enabled Conditional Access policy requiring MFA for all "
        "users across all cloud apps, with only documented exclusions."
    ),
    effort="Low - config change",
    summary="Without an all-user MFA baseline, coverage depends on per-group policies.",
)
def check_baseline_mfa(snap: Snapshot) -> list[str]:
    if any(
        P.is_enabled(p) and P.targets_all_users(p) and P.targets_all_apps(p) and P.requires_mfa(p)
        for p in snap.policies
    ):
        return []
    return ["No enabled policy requires MFA for all users across all cloud apps"]


@rule(
    id="CA009",
    title="No policy targets All cloud apps",
    severity="High",
    frameworks={"MCSB": "IM-7"},  # no direct CIS M365 control for all-apps scoping
    remediation=(
        "Include 'All cloud apps' in at least one enabled policy so newly "
        "registered applications are protected by default rather than being "
        "unprotected until someone remembers to add them."
    ),
    effort="Low - config change",
    summary="App-by-app scoping leaves new apps unprotected until noticed.",
)
def check_all_cloud_apps(snap: Snapshot) -> list[str]:
    if any(P.is_enabled(p) and P.targets_all_apps(p) for p in snap.policies):
        return []
    return ["No enabled policy targets All cloud apps"]


def _ca010_severity(snap: Snapshot) -> str:
    """Device-compliance severity flexes on Intune posture (decision D6)."""
    posture = P.intune_posture(snap)
    return {"yes": "High", "no": "Low"}.get(posture, "Medium")


@rule(
    id="CA010",
    title="Device compliance / hybrid join not required outside report-only",
    severity=_ca010_severity,
    frameworks={"MCSB": "IM-7", "CIS M365": "5.2.2.10"},
    remediation=(
        "If the tenant manages devices, require compliant or hybrid-joined "
        "devices for sensitive access via an enabled policy. Severity reflects "
        "the stated Intune posture (--intune)."
    ),
    effort="Medium - depends on device management maturity",
    summary="Device trust is unenforced if it lives only in report-only or nowhere.",
)
def check_device_compliance(snap: Snapshot) -> list[str]:
    if any(P.is_enabled(p) and P.requires_compliant_or_hybrid(p) for p in snap.policies):
        return []
    return ["No enabled policy requires device compliance or hybrid join"]


@rule(
    id="CA014",
    title="Guests / external users not covered by an MFA-requiring policy",
    severity="High",
    frameworks={"MCSB": "IM-6", "CIS M365": "5.2.2.2"},
    remediation=(
        "Require MFA for guest and external users via an enabled policy "
        "targeting GuestsOrExternalUsers - external identities are a common "
        "lateral-movement path and are often left uncovered."
    ),
    effort="Low - config change",
    summary="External identities frequently sit outside the MFA baseline.",
)
def check_guest_mfa(snap: Snapshot) -> list[str]:
    for p in snap.policies:
        if not P.is_enabled(p) or not P.requires_mfa(p):
            continue
        if P.targets_guests(p) or P.targets_all_users(p):
            return []
    return ["No enabled policy requires MFA for guest / external users"]
