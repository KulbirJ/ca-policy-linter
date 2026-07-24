"""Snapshot contract: round-trip, deterministic output, latest/previous."""

import json

import pytest

from ca_linter import snapshot as snap_mod
from ca_linter.snapshot import Snapshot


def _snap(tenant="contoso", policies=None, domains=None) -> Snapshot:
    s = snap_mod.new_snapshot(tenant)
    s.policies = policies if policies is not None else [{"id": "b"}, {"id": "a"}]
    s.available_domains = domains if domains is not None else [snap_mod.DOMAIN_POLICIES]
    return s


def test_round_trip_preserves_data(tmp_path):
    original = _snap(policies=[{"id": "p1", "displayName": "Block legacy"}])
    original.collection_notes = ["group sizes unavailable: 403"]
    path = snap_mod.save(original, tmp_path, label="demo")
    loaded = snap_mod.load(path)
    assert loaded.tenant_ref == original.tenant_ref
    assert loaded.policies == original.policies
    assert loaded.available_domains == original.available_domains
    assert loaded.collection_notes == original.collection_notes


def test_output_is_deterministic_and_sorted(tmp_path):
    path = snap_mod.save(_snap(policies=[{"id": "b"}, {"id": "a"}]), tmp_path, label="d")
    data = json.loads(path.read_text(encoding="utf-8"))
    # policies sorted by id -> "a" before "b", so a diff is drift not reordering
    assert [p["id"] for p in data["policies"]] == ["a", "b"]
    assert data["policy_count"] == 2


def test_has_and_missing():
    s = _snap(domains=[snap_mod.DOMAIN_POLICIES])
    assert s.has(snap_mod.DOMAIN_POLICIES)
    assert not s.has(snap_mod.DOMAIN_GROUP_SIZES)
    assert s.missing([snap_mod.DOMAIN_POLICIES, snap_mod.DOMAIN_GROUP_SIZES]) == [
        snap_mod.DOMAIN_GROUP_SIZES
    ]


def test_resolve_latest_and_previous(tmp_path):
    # captured_utc drives the filename; force distinct, ordered timestamps
    first = _snap()
    first.captured_utc = "2026-07-20T10:00:00+00:00"
    second = _snap()
    second.captured_utc = "2026-07-24T10:00:00+00:00"
    p1 = snap_mod.save(first, tmp_path, label="d")
    p2 = snap_mod.save(second, tmp_path, label="d")
    assert snap_mod.resolve("latest", tmp_path, "d") == p2
    assert snap_mod.resolve("previous", tmp_path, "d") == p1


def test_resolve_previous_needs_two(tmp_path):
    snap_mod.save(_snap(), tmp_path, label="d")
    with pytest.raises(FileNotFoundError):
        snap_mod.resolve("previous", tmp_path, "d")


def test_resolve_missing_path_fails_loudly():
    with pytest.raises(FileNotFoundError):
        snap_mod.resolve("does-not-exist.json")
