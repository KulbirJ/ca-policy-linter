"""Graph collector: config, throttling, and offline collection with a fake send.

No live API calls - a fake `send` returns canned Graph JSON keyed by URL.
"""

import pytest

from ca_linter import graph
from ca_linter import snapshot as snap_mod


class FakeResp:
    def __init__(self, payload, status=200, headers=None):
        self._payload = payload
        self.status_code = status
        self.headers = headers or {}

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


# --- config ---------------------------------------------------------------- #
def test_config_fails_loudly_on_missing_vars():
    with pytest.raises(SystemExit) as exc:
        graph.GraphConfig.from_env({"AZURE_AUTH_METHOD": "secret"})
    msg = str(exc.value)
    assert "AZURE_TENANT_ID" in msg and "AZURE_CLIENT_SECRET" in msg


def test_config_rejects_unknown_auth_method():
    with pytest.raises(SystemExit, match="not one of"):
        graph.GraphConfig.from_env({"AZURE_AUTH_METHOD": "magic"})


def test_config_device_code_needs_no_secret():
    cfg = graph.GraphConfig.from_env(
        {"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_AUTH_METHOD": "device_code"}
    )
    assert cfg.auth_method == "device_code" and cfg.client_secret is None


def test_config_never_puts_secret_in_error():
    # A secret is present but tenant is missing; the error must name the missing
    # variable, never echo the secret value.
    with pytest.raises(SystemExit) as exc:
        graph.GraphConfig.from_env(
            {"AZURE_CLIENT_ID": "c", "AZURE_AUTH_METHOD": "secret", "AZURE_CLIENT_SECRET": "s3cr3t"}
        )
    assert "s3cr3t" not in str(exc.value)


# --- throttling ------------------------------------------------------------ #
def test_retry_after_honoured_on_429():
    calls = []
    waits = []
    responses = [
        FakeResp({}, status=429, headers={"Retry-After": "7"}),
        FakeResp({"value": []}, status=200),
    ]

    def send(url):
        calls.append(url)
        return responses[len(calls) - 1]

    resp = graph.request_with_retry(send, "http://x", sleep=waits.append)
    assert resp.status_code == 200
    assert waits == [7]  # honoured the Retry-After header, not a fixed backoff


def test_paged_get_follows_next_link():
    pages = {
        "http://x/a": {"value": [{"id": "1"}], "@odata.nextLink": "http://x/b"},
        "http://x/b": {"value": [{"id": "2"}]},
    }

    def send(url):
        return FakeResp(pages[url])

    items = graph.paged_get(send, "http://x/a", sleep=lambda _: None)
    assert [i["id"] for i in items] == ["1", "2"]


# --- collection (batched client) ------------------------------------------- #
def _body_for(url):
    """Canned Graph body for a single (non-batch) GET url."""
    if "conditionalAccess/policies" in url:
        return {"value": [
            {"id": "p1", "displayName": "MFA", "state": "enabled",
             "conditions": {"users": {"includeGroups": ["g1"], "excludeUsers": ["u9"]}},
             "grantControls": {"operator": "OR", "builtInControls": ["mfa"]}},
        ]}
    if "namedLocations" in url:
        return {"value": [{"id": "loc1"}]}
    if "/directoryRoles" in url and "/members" in url:
        return {"value": [{"id": "admin-x"}]}
    if "/directoryRoles" in url:
        return {"value": [
            {"id": "r1", "roleTemplateId": "62e90394-69f5-4237-9190-012177145e10",
             "displayName": "Global Administrator"},
        ]}
    if "/transitiveMembers" in url:
        return {"value": [{"id": "m1"}, {"id": "m2"}]}
    if "auditLogs/signIns" in url:
        return {"value": [{"createdDateTime": "2025-01-01T00:00:00Z"}]}
    return {"value": []}


def _client(*, group_status=200):
    """A GraphClient whose POST implements /$batch over the canned bodies."""

    def get(url):
        return FakeResp(_body_for(url))

    def post(url, body):
        responses = []
        for req in body["requests"]:
            sub_url = req["url"]
            status = group_status if "/transitiveMembers" in sub_url else 200
            responses.append({"id": req["id"], "status": status, "body": _body_for(sub_url)})
        return FakeResp({"responses": responses})

    return graph.GraphClient(get=get, post=post)


def test_collect_snapshot_marks_available_domains():
    snap = graph.collect_snapshot(_client(), "tenant-1", sleep=lambda _: None)
    assert snap.policies and snap.has(snap_mod.DOMAIN_POLICIES)
    assert snap.has(snap_mod.DOMAIN_GROUP_MEMBERS, snap_mod.DOMAIN_ROLE_MEMBERS)
    assert snap.context["group_sizes"]["g1"] == 2  # len of transitiveMembers, via $batch
    assert snap.collection_notes == []


def test_group_members_read_via_json_batch():
    posted = []

    base = _client()

    def post(url, body):
        posted.append(url)
        return base.post(url, body)

    client = graph.GraphClient(get=base.get, post=post)
    graph.collect_snapshot(client, "tenant-1", sleep=lambda _: None)
    # Membership was read through the batch endpoint, not one GET per group.
    assert posted and all(u == "/$batch" for u in posted)


def test_collect_degrades_when_membership_batch_fails():
    # The group membership sub-requests return 429-then-still-bad; both
    # group_members AND group_sizes must fail together (no false CA011 pass).
    snap = graph.collect_snapshot(_client(group_status=503), "tenant-1", sleep=lambda _: None)
    assert snap.has(snap_mod.DOMAIN_POLICIES)
    assert not snap.has(snap_mod.DOMAIN_GROUP_MEMBERS)
    assert not snap.has(snap_mod.DOMAIN_GROUP_SIZES)
    assert any("group_members" in n for n in snap.collection_notes)
    assert any("group_sizes" in n for n in snap.collection_notes)


def test_collect_stops_gracefully_if_policies_fail():
    def get(url):
        return FakeResp({}, status=500)

    client = graph.GraphClient(get=get, post=lambda u, b: FakeResp({"responses": []}))
    snap = graph.collect_snapshot(client, "tenant-1", sleep=lambda _: None)
    assert not snap.has(snap_mod.DOMAIN_POLICIES)
    assert any("policies" in n for n in snap.collection_notes)
    assert snap.context == {}


def test_batch_respects_20_request_limit():
    # 45 groups -> 3 batch POSTs (20 + 20 + 5), never a batch over the limit.
    sizes = []

    def get(url):
        return FakeResp(_body_for(url))

    def post(url, body):
        sizes.append(len(body["requests"]))
        return FakeResp({"responses": [
            {"id": r["id"], "status": 200, "body": {"value": [{"id": "m"}]}} for r in body["requests"]
        ]})

    client = graph.GraphClient(get=get, post=post)
    paths = [f"/groups/g{i}/transitiveMembers?$select=id&$top=999" for i in range(45)]
    graph.batch_member_ids(client, paths, sleep=lambda _: None)
    assert sizes == [20, 20, 5]
