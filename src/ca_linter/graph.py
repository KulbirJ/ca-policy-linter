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
    naming the variable, and neither tokens nor secret values are ever logged.
  * Read scopes only (decision D2): Graph .default resolves to exactly the
    read permissions admin-consented on the app registration - the limit is
    the granted permissions, not the scope string.
  * Non-intrusive by design. The collector only reads objects REFERENCED by
    the policies (the groups they target/exclude, the privileged roles), never
    the whole directory. Membership is read in JSON $batch requests of up to
    20 (the Graph maximum) with $select=id and $top=999, minimizing round
    trips and payload so the scan is gentle on the tenant. Delta queries are
    the intended path for cheap repeat snapshots (a drift tool re-captures
    often); a full capture is the fallback.
  * Each data domain is collected independently and, on failure, recorded in
    collection_notes and left OUT of available_domains, so a rule that needed
    it reports "not evaluated", never a false pass (decision D10).
  * Throttling honours Retry-After on HTTP 429 (decision D9), at both the
    request and the individual batch-sub-request level.
  * All collection/paging/batching/retry logic takes an injectable client, so
    it is unit-tested with canned Graph JSON and no live API call (house rule).
    Only token acquisition needs a tenant.

60-second explanation: "It signs in read-only with whichever method the
engagement allows, then reads only the policies and the specific groups and
roles those policies reference - batched and paged politely so it isn't an
intrusive directory scan - and writes a timestamped evidence file, recording
anything it couldn't read. It never writes to your tenant."
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Iterable, Mapping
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
BATCH_MAX = 20  # Graph JSON batching limit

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
PostFn = Callable[[str, dict], Response]


@dataclass
class GraphClient:
    """A read client: GET for single/paged reads, POST for /$batch only."""

    get: Send
    post: PostFn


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
            raise SystemExit(f"AZURE_AUTH_METHOD={method!r} is not one of {AUTH_METHODS}.")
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
# Throttling + paging - pure logic over an injectable client.
# --------------------------------------------------------------------------- #
def _retry_after_seconds(resp: Response) -> int:
    try:
        return max(1, int(resp.headers.get("Retry-After", "1")))
    except (TypeError, ValueError):
        return 1


def _abs(path: str) -> str:
    return path if path.startswith("http") else f"{GRAPH_BASE}{path}"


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
    url = _abs(path)
    items: list[dict] = []
    while url:
        resp = request_with_retry(send, url, sleep=sleep)
        resp.raise_for_status()
        data = resp.json()
        items.extend(data.get("value", []))
        url = data.get("@odata.nextLink")
    return items


def _chunks(items: list[str], size: int) -> Iterable[list[str]]:
    for i in range(0, len(items), size):
        yield items[i : i + size]


def _ids(body: dict) -> list[str]:
    return [m["id"] for m in body.get("value", []) if m.get("id")]


def _post_batch_with_retry(
    post: PostFn, body: dict, *, sleep: Callable[[float], Any], max_retries: int = 5
) -> Response:
    resp = post("/$batch", body)
    attempts = 0
    while resp.status_code == 429 and attempts < max_retries:
        sleep(_retry_after_seconds(resp))
        resp = post("/$batch", body)
        attempts += 1
    return resp


def batch_member_ids(
    client: GraphClient, paths: list[str], *, sleep: Callable[[float], Any] = time.sleep
) -> dict[str, list[str]]:
    """Read many member lists via JSON $batch (<=20/call). Returns {path: [id]}.

    Correlates responses by id, retries an individual sub-request that comes
    back 429 as its own GET, and follows @odata.nextLink for large groups.
    """
    out: dict[str, list[str]] = {}
    for chunk in _chunks(paths, BATCH_MAX):
        body = {"requests": [{"id": str(i), "method": "GET", "url": p} for i, p in enumerate(chunk)]}
        resp = _post_batch_with_retry(client.post, body, sleep=sleep)
        resp.raise_for_status()
        responses = {str(r.get("id")): r for r in resp.json().get("responses", [])}
        for i, path in enumerate(chunk):
            r = responses.get(str(i))
            if r is None:
                raise RuntimeError(f"batch response missing for {path}")
            status = r.get("status", 500)
            if status == 429:
                # A throttled sub-request: fall back to an individually retried GET.
                data = _paged_body(client.get, _abs(path), sleep)
            elif status >= 400:
                raise RuntimeError(f"batch sub-request failed ({status}) for {path}")
            else:
                data = r.get("body", {}) or {}
            ids = _ids(data)
            next_link = data.get("@odata.nextLink")
            while next_link:
                page = request_with_retry(client.get, next_link, sleep=sleep)
                page.raise_for_status()
                page_body = page.json()
                ids.extend(_ids(page_body))
                next_link = page_body.get("@odata.nextLink")
            out[path] = ids
    return out


def _paged_body(send: Send, url: str, sleep: Callable[[float], Any]) -> dict:
    resp = request_with_retry(send, url, sleep=sleep)
    resp.raise_for_status()
    return resp.json()


# --------------------------------------------------------------------------- #
# Collection - bounded to referenced objects, batched, gracefully degrading.
# --------------------------------------------------------------------------- #
def _referenced_group_ids(policies: list[dict]) -> list[str]:
    ids: set[str] = set()
    for p in policies:
        ids.update(P.include_groups(p))
        ids.update(P.exclude_groups(p))
    return sorted(ids)


def _referenced_excluded_users(policies: list[dict]) -> list[str]:
    users: set[str] = set()
    for p in policies:
        users.update(P.exclude_users(p))
    return sorted(users)


def _role_id_by_template(client: GraphClient, sleep) -> dict[str, str]:
    roles = paged_get(client.get, "/directoryRoles?$select=id,roleTemplateId,displayName", sleep=sleep)
    return {r["roleTemplateId"]: r["id"] for r in roles if r.get("roleTemplateId") and r.get("id")}


def _role_names(client: GraphClient, sleep) -> dict[str, str]:
    roles = paged_get(client.get, "/directoryRoles?$select=id,roleTemplateId,displayName", sleep=sleep)
    return {r["roleTemplateId"]: r.get("displayName", "") for r in roles if r.get("roleTemplateId")}


def _role_members(client: GraphClient, sleep) -> dict[str, list[str]]:
    role_ids = _role_id_by_template(client, sleep)
    templates = list(P.PRIVILEGED_ROLE_TEMPLATE_IDS)
    path_for = {
        t: f"/directoryRoles/{role_ids[t]}/members?$select=id&$top=999"
        for t in templates
        if t in role_ids
    }
    by_path = batch_member_ids(client, list(path_for.values()), sleep=sleep)
    # Privileged roles not activated in the tenant have no members.
    return {t: by_path.get(path_for.get(t, ""), []) for t in templates}


def _group_members(client: GraphClient, group_ids: list[str], sleep) -> dict[str, list[str]]:
    path_for = {g: f"/groups/{g}/transitiveMembers?$select=id&$top=999" for g in group_ids}
    by_path = batch_member_ids(client, list(path_for.values()), sleep=sleep)
    return {g: by_path.get(path_for[g], []) for g in group_ids}


def _sign_in_recency(client: GraphClient, user_ids: list[str], sleep) -> dict[str, str]:
    out: dict[str, str] = {}
    for uid in user_ids:
        path = (
            f"/auditLogs/signIns?$filter=userId eq '{uid}'"
            "&$top=1&$orderby=createdDateTime desc&$select=createdDateTime"
        )
        items = paged_get(client.get, path, sleep=sleep)
        if items:
            out[uid] = items[0].get("createdDateTime", "")
    return out


def collect_snapshot(
    client: GraphClient, tenant_ref: str, *, sleep: Callable[[float], Any] = time.sleep
) -> Snapshot:
    """Export the tenant to a Snapshot, degrading gracefully per domain."""
    snap = new_snapshot(tenant_ref)

    def _collect(domain: str, fn: Callable[[], Any], key: str) -> None:
        try:
            snap.context[key] = fn()
            snap.available_domains.append(domain)
        except Exception as exc:  # noqa: BLE001 - one domain failing must not sink the run
            snap.collection_notes.append(f"{domain} not collected: {type(exc).__name__}: {exc}")

    try:
        snap.policies = paged_get(client.get, "/identity/conditionalAccess/policies", sleep=sleep)
        snap.available_domains.append(DOMAIN_POLICIES)
    except Exception as exc:  # noqa: BLE001
        snap.collection_notes.append(f"{DOMAIN_POLICIES} not collected: {type(exc).__name__}: {exc}")
        return snap

    group_ids = _referenced_group_ids(snap.policies)
    excluded_users = _referenced_excluded_users(snap.policies)

    _collect(
        DOMAIN_NAMED_LOCATIONS,
        lambda: paged_get(client.get, "/identity/conditionalAccess/namedLocations", sleep=sleep),
        "named_locations",
    )
    _collect(DOMAIN_ROLE_NAMES, lambda: _role_names(client, sleep), "role_names")
    _collect(DOMAIN_ROLE_MEMBERS, lambda: _role_members(client, sleep), "role_members")

    # Members and sizes share fate: sizes are derived from the same fetch, so if
    # membership can't be read, sizes must NOT be marked collected (else CA011
    # would see an empty dict and falsely pass). Both fail or both succeed.
    try:
        members = _group_members(client, group_ids, sleep)
        snap.context["group_members"] = members
        snap.context["group_sizes"] = {g: len(m) for g, m in members.items()}
        snap.available_domains.append(DOMAIN_GROUP_MEMBERS)
        snap.available_domains.append(DOMAIN_GROUP_SIZES)
    except Exception as exc:  # noqa: BLE001
        note = f"{type(exc).__name__}: {exc}"
        snap.collection_notes.append(f"{DOMAIN_GROUP_MEMBERS} not collected: {note}")
        snap.collection_notes.append(f"{DOMAIN_GROUP_SIZES} not collected: {note}")

    _collect(
        DOMAIN_SIGN_IN_RECENCY,
        lambda: _sign_in_recency(client, excluded_users, sleep),
        "sign_in_recency",
    )
    return snap


# --------------------------------------------------------------------------- #
# Network boundary - token acquisition + an httpx client. Not unit-tested
# (needs a real tenant); kept thin and secret-safe.
# --------------------------------------------------------------------------- #
def acquire_token(config: GraphConfig) -> str:  # pragma: no cover - network boundary
    """Acquire a read-only Graph token per the chosen auth method (D1)."""
    import msal

    authority = f"https://login.microsoftonline.com/{config.tenant_id}"
    app_scopes = ["https://graph.microsoft.com/.default"]

    if config.auth_method == AUTH_DEVICE_CODE:
        app = msal.PublicClientApplication(config.client_id, authority=authority)
        flow = app.initiate_device_flow(scopes=app_scopes)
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


def build_client(token: str) -> GraphClient:  # pragma: no cover - network boundary
    """An httpx-backed GraphClient carrying the bearer token."""
    import httpx

    http = httpx.Client(
        headers={"Authorization": f"Bearer {token}", "ConsistencyLevel": "eventual"},
        timeout=30.0,
    )
    return GraphClient(
        get=http.get,
        post=lambda url, body: http.post(_abs(url), json=body),
    )
