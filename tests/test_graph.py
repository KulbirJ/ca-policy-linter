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


# --- collection ------------------------------------------------------------ #
def _canned_send(overrides=None):
    """A send that answers each Graph endpoint with minimal canned data."""
    overrides = overrides or {}

    def send(url):
        if url in overrides:
            return overrides[url]
        if "conditionalAccess/policies" in url:
            return FakeResp({"value": [
                {"id": "p1", "displayName": "MFA", "state": "enabled",
                 "conditions": {"users": {"includeGroups": ["g1"], "excludeUsers": ["u9"]}},
                 "grantControls": {"operator": "OR", "builtInControls": ["mfa"]}},
            ]})
        if "namedLocations" in url:
            return FakeResp({"value": [{"id": "loc1"}]})
        if "directoryRoles" in url and "/members" in url:
            return FakeResp({"value": [{"id": "admin-x"}]})
        if url.endswith("/directoryRoles") or "/directoryRoles?" in url:
            return FakeResp({"value": [
                {"id": "r1", "roleTemplateId": "62e90394-69f5-4237-9190-012177145e10",
                 "displayName": "Global Administrator"},
            ]})
        if "/transitiveMembers" in url:
            return FakeResp({"value": [{"id": "m1"}, {"id": "m2"}]})
        if "auditLogs/signIns" in url:
            return FakeResp({"value": [{"createdDateTime": "2025-01-01T00:00:00Z"}]})
        return FakeResp({"value": []})

    return send


def test_collect_snapshot_marks_available_domains():
    snap = graph.collect_snapshot(_canned_send(), "tenant-1", sleep=lambda _: None)
    assert snap.policies and snap.has(snap_mod.DOMAIN_POLICIES)
    assert snap.has(snap_mod.DOMAIN_GROUP_MEMBERS, snap_mod.DOMAIN_ROLE_MEMBERS)
    assert snap.context["group_sizes"]["g1"] == 2  # len of transitiveMembers
    assert snap.collection_notes == []


def test_collect_degrades_when_a_domain_fails():
    # Make the group endpoint raise; policies still succeed and the group
    # domains become collection notes, not silent passes.
    def send(url):
        if "/transitiveMembers" in url:
            return FakeResp({}, status=503)
        return _canned_send()(url)

    snap = graph.collect_snapshot(send, "tenant-1", sleep=lambda _: None)
    assert snap.has(snap_mod.DOMAIN_POLICIES)
    assert not snap.has(snap_mod.DOMAIN_GROUP_MEMBERS)
    assert any("group_members" in n for n in snap.collection_notes)


def test_collect_stops_gracefully_if_policies_fail():
    def send(url):
        return FakeResp({}, status=500)

    snap = graph.collect_snapshot(send, "tenant-1", sleep=lambda _: None)
    assert not snap.has(snap_mod.DOMAIN_POLICIES)
    assert any("policies" in n for n in snap.collection_notes)
    assert snap.context == {}
