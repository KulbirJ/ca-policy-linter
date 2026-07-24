"""Rule engine: registration, findings, and honest coverage gaps."""

import pytest

from ca_linter import snapshot as snap_mod
from ca_linter.rules import base
from ca_linter.snapshot import Snapshot


@pytest.fixture(autouse=True)
def _isolate_registry():
    # Save the real (16) rules, run each test on an empty registry, then
    # restore - so these unit tests don't wipe the rules other tests need.
    saved = dict(base._REGISTRY)
    base.clear_registry()
    yield
    base._REGISTRY.clear()
    base._REGISTRY.update(saved)


def _snap(domains=(snap_mod.DOMAIN_POLICIES,)) -> Snapshot:
    s = snap_mod.new_snapshot("contoso")
    s.available_domains = list(domains)
    s.policies = [{"id": "p1", "displayName": "Policy One"}]
    return s


def test_offenders_become_a_finding():
    @base.rule(
        id="T001",
        title="Test rule",
        severity="High",
        frameworks={"CIS M365": "1.1.1"},
        remediation="Fix it",
        effort="Low",
    )
    def _r(snap):
        return ["Policy One"]

    findings, coverage = base.run_rules(_snap())
    assert coverage == []
    assert len(findings) == 1
    f = findings[0]
    assert f.check == "T001" and f.severity == "High"
    assert f.affected == ["Policy One"]
    assert f.frameworks == {"CIS M365": "1.1.1"}
    assert f.remediation == "Fix it"


def test_clean_rule_produces_no_finding():
    @base.rule(id="T002", title="Clean", severity="Low", frameworks={}, remediation="-")
    def _r(snap):
        return []

    findings, coverage = base.run_rules(_snap())
    assert findings == [] and coverage == []


def test_missing_data_is_coverage_gap_not_pass():
    @base.rule(
        id="T003",
        title="Needs group sizes",
        severity="High",
        frameworks={},
        remediation="-",
        requires=(snap_mod.DOMAIN_POLICIES, snap_mod.DOMAIN_GROUP_SIZES),
    )
    def _r(snap):
        raise AssertionError("must not run when required data is absent")

    findings, coverage = base.run_rules(_snap(domains=(snap_mod.DOMAIN_POLICIES,)))
    assert findings == []
    assert len(coverage) == 1
    assert coverage[0].rule_id == "T003"
    assert snap_mod.DOMAIN_GROUP_SIZES in coverage[0].missing


def test_raising_rule_is_contained():
    @base.rule(id="T004", title="Buggy", severity="High", frameworks={}, remediation="-")
    def _r(snap):
        raise ValueError("boom")

    findings, coverage = base.run_rules(_snap())
    assert findings == []
    assert coverage[0].rule_id == "T004" and "raised" in coverage[0].reason


def test_context_adjusted_severity():
    @base.rule(
        id="T005",
        title="Flexes",
        severity=lambda snap: "Critical" if snap.tenant_ref == "contoso" else "Low",
        frameworks={},
        remediation="-",
    )
    def _r(snap):
        return ["Policy One"]

    findings, _ = base.run_rules(_snap())
    assert findings[0].severity == "Critical"


def test_duplicate_id_rejected():
    @base.rule(id="T006", title="A", severity="Low", frameworks={}, remediation="-")
    def _a(snap):
        return []

    with pytest.raises(ValueError, match="Duplicate rule id"):

        @base.rule(id="T006", title="B", severity="Low", frameworks={}, remediation="-")
        def _b(snap):
            return []


def test_invalid_severity_rejected_at_registration():
    with pytest.raises(ValueError, match="invalid severity"):

        @base.rule(id="T007", title="X", severity="Sev1", frameworks={}, remediation="-")
        def _r(snap):
            return []


def test_unknown_required_domain_rejected():
    with pytest.raises(ValueError, match="unknown data domain"):

        @base.rule(
            id="T008",
            title="X",
            severity="Low",
            frameworks={},
            remediation="-",
            requires=("not_a_domain",),
        )
        def _r(snap):
            return []
