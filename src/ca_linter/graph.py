"""Microsoft Graph collector - the only module that touches the network.

ARCHITECT'S BRIEFING
====================
What it does: authenticates to Microsoft Graph (read-only) and exports the
tenant's Conditional Access posture into a Snapshot - the policies plus the
context the rules need (role names/members, group sizes/members, named
locations, sign-in recency). It is the one networked module; lint and diff
run entirely offline against the file it writes.

Security / design decisions embedded:
  * Auth method is selectable at run time (decision D1): certificate or
    client-secret app-only, or device-code delegated. Credentials come from
    the environment (.env), never hardcoded; a missing variable fails loudly
    naming the variable, and neither tokens nor secret values are ever logged
    - even token-acquisition failures report the provider error, not the
    secret.
  * Read scopes only (decision D2): Graph .default for app-only. Each data
    domain is collected independently and, on failure, recorded in
    collection_notes and left OUT of available_domains, so a rule that needed
    it reports "not evaluated", never a false pass (decision D10).
  * Throttling honours Retry-After on HTTP 429 (decision D9).
  * The collection logic takes an injectable `send` callable, so the paging,
    retry and snapshot-assembly logic is unit-tested with canned Graph JSON
    and no live API call (house rule). Only token acquisition needs a tenant.

60-second explanation: "It signs in read-only with whichever method the
engagement allows, exports your Conditional Access policies and the
supporting directory data to a timestamped evidence file, and records
anything it could not read so the assessment is honest about its own blind
spots. It never writes to your tenant."
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from .rules import _policy as P
from .snapshot import (
    DOMAIN_GROUP_MEMBERS,
    DOMAIN_GROUP_SIZES,
    DOMAIN_NAMED_LOCATIONS,
    DOMAIN_POLICIES,
    DOMAIN_ROLE_MEMBERS,
    DOMAIN_ROLE_NAMES,
    DOMAIN_SIGN_IN_RECENCY,
    Snapshot,
    new_snapshot,
)

GRAPH_BASE = "https://graph.microsoft.com/v1.0"

AUTH_CERTIFICATE = "certificate"
AUTH_SECRET = "secret"
AUTH_DEVICE_CODE = "device_code"
AUTH_METHODS = (AUTH_CERTIFICATE, AUTH_SECRET, AUTH_DEVICE_CODE)


class Response(Protocol):
    """The slice of httpx.Response the collector relies on (also lets tests fake it)."""

    status_code: int
    headers: Mapping[str, str]

    def json(self) -> Any: ...
    def raise_for_status(self) -> Any: ...


Send = Callable[[str], Response]


# --------------------------------------------------------------------------- #
# Configuration - loaded from the environment, never hardcoded.
# --------------------------------------------------------------------------- #
@dataclass
class GraphConfig:
    tenant_id: str
    client_id: str
    auth_method: str
    client_secret: str | None = None
    certificate_path: str | None = None

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> GraphConfig:
        """Build config from environment variables, failing loudly on any gap.

        Never echoes a secret value - the error names the missing variable only.
        """
        env = env if env is not None else os.environ
        method = env.get("AZURE_AUTH_METHOD", AUTH_DEVICE_CODE)
        if method not in AUTH_METHODS:
            raise SystemExit(
                f"AZURE_AUTH_METHOD={method!r} is not one of {AUTH_METHODS}."
            )
        missing: list[str] = []
        tenant = env.get("AZURE_TENANT_ID")
        client = env.get("AZURE_CLIENT_ID")
        if not tenant:
            missing.append("AZURE_TENANT_ID")
        if not client:
            missing.append("AZURE_CLIENT_ID")
        secret = certificate = None
        if method == AUTH_SECRET:
            secret = env.get("AZURE_CLIENT_SECRET")
            if not secret:
                missing.append("AZURE_CLIENT_SECRET")
        elif method == AUTH_CERTIFICATE:
            certificate = env.get("AZURE_CERT_PATH")
            if not certificate:
                missing.append("AZURE_CERT_PATH")
        if missing:
            raise SystemExit(
                "Missing required environment variable(s): "
                + ", ".join(missing)
                + " - set them in .env (never commit it); see .env.example."
            )
        return cls(str(tenant), str(client), method, secret, certificate)


# --------------------------------------------------------------------------- #
# Throttling + paging - pure logic over an injectable `send`.
# --------------------------------------------------------------------------- #
def _retry_after_seconds(resp: Response) -> int:
    try:
        return max(1, int(resp.headers.get("Retry-After", "1")))
    except (TypeError, ValueError):
        return 1


def request_with_retry(
    send: Send, url: str, *, sleep: Callable[[float], Any] = time.sleep, max_retries: int = 5
) -> Response:
    """GET with Retry-After backoff on HTTP 429 (decision D9)."""
    resp = send(url)
    attempts = 0
    while resp.status_code == 429 and attempts < max_retries:
        sleep(_retry_after_seconds(resp))
        resp = send(url)
        attempts += 1
    return resp


def paged_get(send: Send, path: str, *, sleep: Callable[[float], Any] = time.sleep) -> list[dict]:
    """Follow @odata.nextLink, honouring throttling, and return all items."""
    url = path if path.startswith("http") else f"{GRAPH_BASE}{path}"
    items: list[dict] = []
    while url:
        resp = request_with_retry(send, url, sleep=sleep)
        resp.raise_for_status()
        data = resp.json()
        items.extend(data.get("value", []))
        url = data.get("@odata.nextLink")
    return items


# --------------------------------------------------------------------------- #
# Collection - each domain independent so a failure degrades gracefully.
# --------------------------------------------------------------------------- #
def _referenced_group_ids(policies: list[dict]) -> set[str]:
    ids: set[str] = set()
    for p in policies:
        ids.update(P.include_groups(p))
        ids.update(P.exclude_groups(p))
    return ids


def _referenced_excluded_users(policies: list[dict]) -> set[str]:
    users: set[str] = set()
    for p in policies:
        users.update(P.exclude_users(p))
    return users


def _role_names(send: Send, sleep) -> dict[str, str]:
    roles = paged_get(send, "/directoryRoles", sleep=sleep)
    return {r["roleTemplateId"]: r.get("displayName", "") for r in roles if r.get("roleTemplateId")}


def _role_members(send: Send, sleep) -> dict[str, list[str]]:
    roles = paged_get(send, "/directoryRoles", sleep=sleep)
    by_template = {r["roleTemplateId"]: r["id"] for r in roles if r.get("roleTemplateId") and r.get("id")}
    out: dict[str, list[str]] = {}
    for template_id in P.PRIVILEGED_ROLE_TEMPLATE_IDS:
        role_id = by_template.get(template_id)
        if not role_id:
            out[template_id] = []
            continue
        members = paged_get(send, f"/directoryRoles/{role_id}/members", sleep=sleep)
        out[template_id] = [m["id"] for m in members if m.get("id")]
    return out


def _group_members(send: Send, group_ids: set[str], sleep) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for gid in group_ids:
        members = paged_get(send, f"/groups/{gid}/transitiveMembers", sleep=sleep)
        out[gid] = [m["id"] for m in members if m.get("id")]
    return out


def _sign_in_recency(send: Send, user_ids: set[str], sleep) -> dict[str, str]:
    out: dict[str, str] = {}
    for uid in user_ids:
        path = (
            f"/auditLogs/signIns?$filter=userId eq '{uid}'"
            "&$top=1&$orderby=createdDateTime desc"
        )
        items = paged_get(send, path, sleep=sleep)
        if items:
            out[uid] = items[0].get("createdDateTime", "")
    return out


def collect_snapshot(
    send: Send, tenant_ref: str, *, sleep: Callable[[float], Any] = time.sleep
) -> Snapshot:
    """Export the tenant to a Snapshot, degrading gracefully per domain."""
    snap = new_snapshot(tenant_ref)

    def _collect(domain: str, fn: Callable[[], Any], store: Callable[[Any], None]) -> None:
        try:
            store(fn())
            snap.available_domains.append(domain)
        except Exception as exc:  # noqa: BLE001 - one domain failing must not sink the run
            snap.collection_notes.append(f"{domain} not collected: {type(exc).__name__}: {exc}")

    # Policies are the spine; without them nothing else is meaningful.
    try:
        snap.policies = paged_get(send, "/identity/conditionalAccess/policies", sleep=sleep)
        snap.available_domains.append(DOMAIN_POLICIES)
    except Exception as exc:  # noqa: BLE001
        snap.collection_notes.append(f"{DOMAIN_POLICIES} not collected: {type(exc).__name__}: {exc}")
        return snap

    group_ids = _referenced_group_ids(snap.policies)
    excluded_users = _referenced_excluded_users(snap.policies)

    def _ctx(key: str) -> Callable[[Any], None]:
        def store(value: Any) -> None:
            snap.context[key] = value

        return store

    _collect(
        DOMAIN_NAMED_LOCATIONS,
        lambda: paged_get(send, "/identity/conditionalAccess/namedLocations", sleep=sleep),
        _ctx("named_locations"),
    )
    _collect(DOMAIN_ROLE_NAMES, lambda: _role_names(send, sleep), _ctx("role_names"))
    _collect(DOMAIN_ROLE_MEMBERS, lambda: _role_members(send, sleep), _ctx("role_members"))
    _collect(
        DOMAIN_GROUP_MEMBERS,
        lambda: _group_members(send, group_ids, sleep),
        _ctx("group_members"),
    )
    _collect(
        DOMAIN_GROUP_SIZES,
        lambda: {g: len(m) for g, m in _group_members(send, group_ids, sleep).items()},
        _ctx("group_sizes"),
    )
    _collect(
        DOMAIN_SIGN_IN_RECENCY,
        lambda: _sign_in_recency(send, excluded_users, sleep),
        _ctx("sign_in_recency"),
    )
    return snap


# --------------------------------------------------------------------------- #
# Network boundary - token acquisition + an httpx sender. Not unit-tested
# (needs a real tenant); kept thin and secret-safe.
# --------------------------------------------------------------------------- #
def acquire_token(config: GraphConfig) -> str:  # pragma: no cover - network boundary
    """Acquire a read-only Graph token per the chosen auth method (D1)."""
    import msal

    authority = f"https://login.microsoftonline.com/{config.tenant_id}"
    app_scopes = ["https://graph.microsoft.com/.default"]

    if config.auth_method == AUTH_DEVICE_CODE:
        app = msal.PublicClientApplication(config.client_id, authority=authority)
        flow = app.initiate_device_flow(scopes=["https://graph.microsoft.com/.default"])
        if "user_code" not in flow:
            raise SystemExit("Failed to start device-code flow.")
        print(flow["message"])
        result = app.acquire_token_by_device_flow(flow)
    else:
        if config.auth_method == AUTH_SECRET:
            credential: Any = config.client_secret
        else:
            with open(config.certificate_path, encoding="utf-8") as fh:  # type: ignore[arg-type]
                credential = {"private_key": fh.read()}
        app = msal.ConfidentialClientApplication(
            config.client_id, authority=authority, client_credential=credential
        )
        result = app.acquire_token_for_client(scopes=app_scopes)

    if "access_token" not in result:
        # Report the provider error, never the token or secret.
        raise SystemExit(f"Token acquisition failed: {result.get('error_description', 'unknown error')}")
    return result["access_token"]


def build_send(token: str) -> Send:  # pragma: no cover - network boundary
    """An httpx-backed sender carrying the bearer token."""
    import httpx

    client = httpx.Client(
        headers={"Authorization": f"Bearer {token}", "ConsistencyLevel": "eventual"},
        timeout=30.0,
    )
    return client.get
