"""Legacy authentication rule (CA003).

ARCHITECT'S BRIEFING
====================
What it does: confirms the tenant has an ENABLED policy that blocks legacy
authentication for all users. Legacy auth protocols (Exchange ActiveSync,
POP, IMAP, SMTP, older Office) cannot present a second factor, so they are
the classic password-spray entry point that walks straight past MFA. A
block that exists only in report-only mode does not count - report-only
observes, it does not enforce.

Security decisions embedded: severity is J's call (anchor rule, suggested
Critical). The rule deliberately treats report-only as "not blocking" - a
policy you can see in the portal but that enforces nothing is precisely the
gap this tool exists to expose (configuration vs enforcement).

60-second explanation: "Legacy protocols can't do MFA, so attackers use them
to bypass it. This check verifies you have a live, enforced policy blocking
legacy authentication - not one sitting in report-only where it looks
protective but stops nothing."
"""

from __future__ import annotations

from ..snapshot import Snapshot
from . import _policy as P
from .base import rule


@rule(
    id="CA003",
    title="Legacy authentication is not blocked (enforced) for all users",
    severity="Critical",
    frameworks={"MCSB": "IM-6", "CIS M365": "confirm § (block legacy authentication)"},
    remediation=(
        "Create and ENABLE a Conditional Access policy that blocks legacy "
        "authentication client apps (Exchange ActiveSync and 'other') for all "
        "users. Move any report-only legacy-auth block to enabled after "
        "reviewing sign-in impact."
    ),
    effort="Low - config change",
    summary="Legacy auth bypasses MFA; only an enforced block closes the gap.",
)
def check_legacy_auth_blocked(snap: Snapshot) -> list[str]:
    if any(P.blocks_legacy_auth(p) for p in snap.policies):
        return []
    # Surface whether a report-only block exists, to make the remediation
    # concrete ("you have one, just enable it") vs ("you have none").
    report_only = [
        P.name(p)
        for p in snap.policies
        if P.is_report_only(p)
        and P.blocks_access(p)
        and P.LEGACY_CLIENT_APP_TYPES.intersection(P.client_app_types(p))
    ]
    if report_only:
        return [f"Legacy-auth block exists only in report-only: {', '.join(report_only)}"]
    return ["No policy blocks legacy authentication tenant-wide"]
