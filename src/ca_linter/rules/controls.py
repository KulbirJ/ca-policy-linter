"""Grant- and session-control rules (CA013, CA015).

ARCHITECT'S BRIEFING
====================
What it does: CA013 inspects grant-control logic. An OR between MFA and a
weaker control creates a bypass: "require MFA OR hybrid-joined device" lets a
stale hybrid-joined machine skip MFA entirely. Per decision D12, "MFA OR
compliant device" is acceptable and is NOT flagged; "MFA OR hybrid/domain-
joined" and a policy with no grant control at all ARE flagged. CA015 flags
guest or external access that has no session controls (sign-in frequency /
persistent browser), where unmanaged sessions should be time-boxed.

Security decisions embedded: the acceptable-vs-flagged OR-pair list is J's
ruling (D12), encoded in _policy.WEAK_OR_CONTROLS. Severities and mappings
are J's calls on the decorators. CA013 is the rule most likely to draw a
knowledgeable client's scrutiny, so its logic is deliberately narrow and
explainable rather than clever.

60-second explanation: "CA013 checks that your grant logic can't be gamed -
an OR that lets a device state stand in for MFA is a real bypass, while MFA
or a compliant device is fine. CA015 checks that guest and unmanaged
sessions are time-boxed instead of lasting indefinitely."
"""

from __future__ import annotations

from ..snapshot import Snapshot
from . import _policy as P
from .base import rule


@rule(
    id="CA013",
    title="Grant controls weakened by OR, or absent entirely",
    severity="High",
    frameworks={"MCSB": "IM-6", "CIS M365": "confirm § (grant control strength)"},
    remediation=(
        "Avoid OR-ing MFA with a weaker control such as hybrid/domain-joined "
        "device, which lets device state bypass MFA. 'MFA OR compliant device' "
        "is acceptable. Ensure every enabled policy grants or blocks something."
    ),
    effort="Low - config change",
    summary="An OR between MFA and a device state is a bypass, not a convenience.",
)
def check_grant_control_logic(snap: Snapshot) -> list[str]:
    offenders: list[str] = []
    for p in snap.policies:
        if not P.is_enabled(p):
            continue
        controls = set(P.built_in_controls(p))
        # No enforcement at all (and no auth strength): the policy grants freely.
        if not controls and not P.has_auth_strength(p):
            offenders.append(f"{P.name(p)} (no grant control - grants access unconditionally)")
            continue
        weak = controls & P.WEAK_OR_CONTROLS
        if P.grant_operator(p) == "OR" and "mfa" in controls and weak:
            offenders.append(f"{P.name(p)} (MFA OR {'/'.join(sorted(weak))} - MFA is bypassable)")
    return offenders


@rule(
    id="CA015",
    title="No session controls on guest / external access",
    severity="Low",
    frameworks={"MCSB": "IM-7", "CIS M365": "confirm § (session controls)"},
    remediation=(
        "Apply sign-in frequency and/or persistent-browser session controls to "
        "guest and external access so unmanaged sessions are time-boxed rather "
        "than lasting until token expiry."
    ),
    effort="Low - config change",
    summary="Unmanaged guest sessions without time-boxing persist far too long.",
)
def check_guest_session_controls(snap: Snapshot) -> list[str]:
    offenders: list[str] = []
    for p in snap.policies:
        if not P.is_enabled(p) or not P.targets_guests(p):
            continue
        s = P.session_controls(p)
        if not s.get("signInFrequency") and not s.get("persistentBrowser"):
            offenders.append(P.name(p))
    return offenders
