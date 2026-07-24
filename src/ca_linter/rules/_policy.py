"""Pure read helpers over raw Graph conditionalAccessPolicy objects.

Not a rule module - no @rule here. These functions let each rule read like
its security intent ("does this policy require MFA?") instead of digging
through nested Graph JSON. Everything here is read-only and total: a missing
key yields a safe empty default, never a KeyError, because snapshots from
different tenants omit different optional blocks.
"""

from __future__ import annotations

from datetime import UTC, datetime

# Client-app buckets that represent legacy authentication (no modern auth).
LEGACY_CLIENT_APP_TYPES = {"exchangeActiveSync", "other"}

# Well-known Entra privileged role template IDs. Hardcoded (decision D2) so
# CA007 needs no extra role-read scope for the ID list itself; display names
# still come from the snapshot's role_names domain. VERIFY against current
# Graph docs before a client engagement - role templates change rarely but do.
PRIVILEGED_ROLE_TEMPLATE_IDS = {
    "62e90394-69f5-4237-9190-012177145e10": "Global Administrator",
    "e8611ab8-c189-46e8-94e1-60213ab1f814": "Privileged Role Administrator",
    "194ae4cb-b126-40b2-bd5b-6091b380977d": "Security Administrator",
    "29232cdf-9323-42fd-ade2-1d097af3e4de": "Exchange Administrator",
    "f28a1f50-f6e7-4571-818b-6a12f2af6b6c": "SharePoint Administrator",
    "fe930be7-5e62-47db-91af-98c3a49a38b1": "User Administrator",
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": "Application Administrator",
    "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9": "Conditional Access Administrator",
}

# Grant controls weaker than MFA that, OR'd with MFA, create a bypass path
# (decision D12). "compliantDevice" is acceptable alongside MFA and is absent.
WEAK_OR_CONTROLS = {"domainJoinedDevice"}


def name(p: dict) -> str:
    return p.get("displayName") or p.get("id") or "(unnamed policy)"


def state(p: dict) -> str:
    return p.get("state", "")


def is_enabled(p: dict) -> bool:
    return state(p) == "enabled"


def is_report_only(p: dict) -> bool:
    return state(p) == "enabledForReportingButNotEnforced"


def is_disabled(p: dict) -> bool:
    return state(p) == "disabled"


def _users(p: dict) -> dict:
    return p.get("conditions", {}).get("users", {}) or {}


def include_users(p: dict) -> list[str]:
    return _users(p).get("includeUsers", []) or []


def exclude_users(p: dict) -> list[str]:
    return _users(p).get("excludeUsers", []) or []


def include_groups(p: dict) -> list[str]:
    return _users(p).get("includeGroups", []) or []


def exclude_groups(p: dict) -> list[str]:
    return _users(p).get("excludeGroups", []) or []


def include_roles(p: dict) -> list[str]:
    return _users(p).get("includeRoles", []) or []


def exclude_roles(p: dict) -> list[str]:
    return _users(p).get("excludeRoles", []) or []


def _apps(p: dict) -> dict:
    return p.get("conditions", {}).get("applications", {}) or {}


def include_apps(p: dict) -> list[str]:
    return _apps(p).get("includeApplications", []) or []


def client_app_types(p: dict) -> list[str]:
    return p.get("conditions", {}).get("clientAppTypes", []) or []


def _grant(p: dict) -> dict:
    return p.get("grantControls") or {}


def grant_operator(p: dict) -> str:
    return _grant(p).get("operator", "") or ""


def built_in_controls(p: dict) -> list[str]:
    return _grant(p).get("builtInControls", []) or []


def has_auth_strength(p: dict) -> bool:
    return bool(_grant(p).get("authenticationStrength"))


def has_any_grant(p: dict) -> bool:
    g = _grant(p)
    return bool(g.get("builtInControls") or g.get("authenticationStrength"))


def session_controls(p: dict) -> dict:
    return p.get("sessionControls") or {}


def requires_mfa(p: dict) -> bool:
    return "mfa" in built_in_controls(p) or has_auth_strength(p)


def requires_compliant_or_hybrid(p: dict) -> bool:
    controls = built_in_controls(p)
    return "compliantDevice" in controls or "domainJoinedDevice" in controls


def blocks_access(p: dict) -> bool:
    return "block" in built_in_controls(p)


def targets_all_users(p: dict) -> bool:
    return "All" in include_users(p)


def targets_guests(p: dict) -> bool:
    if "GuestsOrExternalUsers" in include_users(p):
        return True
    return bool(_users(p).get("includeGuestsOrExternalUsers"))


def targets_all_apps(p: dict) -> bool:
    return "All" in include_apps(p)


def blocks_legacy_auth(p: dict) -> bool:
    """An ENABLED policy that blocks the legacy client-app buckets tenant-wide."""
    return (
        is_enabled(p)
        and blocks_access(p)
        and targets_all_users(p)
        and bool(LEGACY_CLIENT_APP_TYPES.intersection(client_app_types(p)))
    )


def _parse_dt(value: str) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)  # 3.12 parses a trailing 'Z'
    except ValueError:
        return None


def age_days(value: str) -> int | None:
    """Whole days between an ISO timestamp and now (UTC). None if unparseable."""
    dt = _parse_dt(value)
    if dt is None:
        return None
    return (datetime.now(tz=UTC) - dt).days


def created(p: dict) -> str:
    return p.get("createdDateTime", "") or ""


def sign_in_risk_levels(p: dict) -> list[str]:
    return p.get("conditions", {}).get("signInRiskLevels", []) or []


def user_risk_levels(p: dict) -> list[str]:
    return p.get("conditions", {}).get("userRiskLevels", []) or []


def is_conditionally_narrowed(p: dict) -> bool:
    """True if conditions gate the policy so it does NOT apply to a normal sign-in.

    A policy scoped to risky sign-ins (sign-in or user risk levels set) does not
    protect an ordinary admin login, so it must not be credited as blanket
    coverage - this is the false-negative CA007 is designed to avoid.
    """
    return bool(sign_in_risk_levels(p) or user_risk_levels(p))


# --- snapshot context accessors (thresholds, break-glass, tenant scale) ---
# Thresholds are decision D11 defaults; the CLI may override them by writing
# into snapshot.context at lint time, so rules read them here, never hardcode.

DEFAULT_STALENESS_DAYS = 30
DEFAULT_STALE_SIGNIN_DAYS = 90
DEFAULT_EXCLUSION_USER_THRESHOLD = 50
DEFAULT_EXCLUSION_PCT_THRESHOLD = 0.05


def _ctx(snap) -> dict:
    return getattr(snap, "context", {}) or {}


def staleness_days(snap) -> int:
    return int(_ctx(snap).get("staleness_days", DEFAULT_STALENESS_DAYS))


def stale_signin_days(snap) -> int:
    return int(_ctx(snap).get("stale_signin_days", DEFAULT_STALE_SIGNIN_DAYS))


def exclusion_user_threshold(snap) -> int:
    return int(_ctx(snap).get("exclusion_user_threshold", DEFAULT_EXCLUSION_USER_THRESHOLD))


def exclusion_pct_threshold(snap) -> float:
    return float(_ctx(snap).get("exclusion_pct_threshold", DEFAULT_EXCLUSION_PCT_THRESHOLD))


def break_glass_principals(snap) -> set[str]:
    return set(_ctx(snap).get("break_glass_principals", []) or [])


def group_sizes(snap) -> dict[str, int]:
    return dict(_ctx(snap).get("group_sizes", {}) or {})


def tenant_user_count(snap) -> int:
    return int(_ctx(snap).get("tenant_user_count", 0))


def role_names(snap) -> dict[str, str]:
    return dict(_ctx(snap).get("role_names", {}) or {})


def sign_in_recency(snap) -> dict[str, str]:
    return dict(_ctx(snap).get("sign_in_recency", {}) or {})


def intune_posture(snap) -> str:
    """'yes' | 'no' | 'unknown' - drives CA010 context-adjusted severity (D6)."""
    return str(_ctx(snap).get("intune", "unknown"))
