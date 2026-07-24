"""Drift detector: added / removed / modified with security-relevant flags."""

import copy
from pathlib import Path

from ca_linter import snapshot as snap_mod
from ca_linter.diff import diff_snapshots

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic_tenant.json"


def _load_pair():
    old = snap_mod.load(FIXTURE)
    new = snap_mod.load(FIXTURE)
    new.policies = copy.deepcopy(old.policies)
    return old, new


def _find(policies, name):
    return next(p for p in policies if p["displayName"] == name)


def test_added_and_removed():
    old, new = _load_pair()
    # remove Contractor access; add a brand-new policy
    new.policies = [p for p in new.policies if p["displayName"] != "Contractor access"]
    new.policies.append({"id": "99999999-0000-0000-0000-000000000099", "displayName": "New Policy"})
    report = diff_snapshots(old, new)
    assert "Contractor access" in report.removed
    assert "New Policy" in report.added


def test_state_flip_is_security_relevant():
    old, new = _load_pair()
    _find(new.policies, "Require MFA for staff")["state"] = "enabledForReportingButNotEnforced"
    report = diff_snapshots(old, new)
    drift = next(m for m in report.modified if m.name == "Require MFA for staff")
    assert drift.security_relevant
    assert any(c.kind == "state" for c in drift.changes)


def test_grant_control_removed_is_relevant():
    old, new = _load_pair()
    _find(new.policies, "Admin access - MFA or hybrid join")["grantControls"]["builtInControls"] = [
        "domainJoinedDevice"
    ]
    report = diff_snapshots(old, new)
    drift = next(m for m in report.modified if m.name.startswith("Admin access"))
    assert any(c.kind == "grant-control" and c.security_relevant for c in drift.changes)


def test_exclusion_growth_is_relevant():
    old, new = _load_pair()
    _find(new.policies, "Require MFA for staff")["conditions"]["users"]["excludeGroups"].append(
        "grp-new-exclusion"
    )
    report = diff_snapshots(old, new)
    drift = next(m for m in report.modified if m.name == "Require MFA for staff")
    assert any(c.kind == "exclusion" and c.security_relevant for c in drift.changes)


def test_rename_is_informational_only():
    old, new = _load_pair()
    _find(new.policies, "Contractor access")["displayName"] = "External Contractor Access"
    report = diff_snapshots(old, new)
    drift = next(m for m in report.modified if m.policy_id.endswith("06"))
    assert not drift.security_relevant
    assert any(c.kind == "rename" for c in drift.changes)


def test_no_changes_yields_empty_report():
    old, new = _load_pair()
    report = diff_snapshots(old, new)
    assert report.added == [] and report.removed == [] and report.modified == []
