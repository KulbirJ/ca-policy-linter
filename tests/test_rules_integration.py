"""End-to-end: the 16 rules against the synthetic demo tenant.

Locks the demo tenant's expected findings so a change to any rule that shifts
the sample report is caught here.
"""

from pathlib import Path

import ca_linter.rules  # noqa: F401  (registers all rule modules)
from ca_linter import snapshot as snap_mod
from ca_linter.rules import base

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic_tenant.json"

# Rules that SHOULD fire on the synthetic tenant (the rest are clean passes).
EXPECTED_FINDINGS = {
    "CA002", "CA003", "CA004", "CA005", "CA006", "CA007",
    "CA008", "CA011", "CA012", "CA013", "CA014", "CA015",
}
EXPECTED_PASSES = {"CA001", "CA009", "CA010", "CA016"}


def _run():
    snap = snap_mod.load(FIXTURE)
    return base.run_rules(snap)


def test_all_sixteen_rules_registered():
    ids = {r.id for r in base.all_rules()}
    assert EXPECTED_FINDINGS | EXPECTED_PASSES == ids
    assert len(ids) == 16


def test_expected_findings_fire():
    findings, coverage = _run()
    fired = {f.check for f in findings}
    assert fired == EXPECTED_FINDINGS
    # Every domain is available in the demo, so nothing is "not evaluated".
    assert coverage == []


def test_findings_carry_required_metadata():
    findings, _ = _run()
    for f in findings:
        assert f.severity in {"Critical", "High", "Medium", "Low"}
        assert f.remediation.strip()
        assert f.frameworks  # every finding maps to at least one framework
        assert f.affected  # every finding names what it affects


def test_anchor_rules_are_critical():
    findings, _ = _run()
    by_id = {f.check: f for f in findings}
    assert by_id["CA003"].severity == "Critical"
    assert by_id["CA007"].severity == "Critical"


def test_ca007_lists_uncovered_privileged_roles():
    findings, _ = _run()
    ca007 = next(f for f in findings if f.check == "CA007")
    # admin-1 (Global + Security Admin) is covered by policy 4; admin-2
    # (Privileged Role + Exchange Admin) is covered by nothing.
    assert "Global Administrator" not in ca007.affected
    assert "Security Administrator" not in ca007.affected
    assert set(ca007.affected) == {"Exchange Administrator", "Privileged Role Administrator"}


def test_missing_domain_marks_rules_not_evaluated():
    # Drop the group_sizes + sign_in_recency domains -> CA006/CA011/CA012
    # must become coverage gaps, never silent passes.
    snap = snap_mod.load(FIXTURE)
    snap.available_domains = [snap_mod.DOMAIN_POLICIES, snap_mod.DOMAIN_ROLE_NAMES]
    findings, coverage = base.run_rules(snap)
    gap_ids = {g.rule_id for g in coverage}
    assert {"CA006", "CA011", "CA012"} <= gap_ids
    assert {f.check for f in findings}.isdisjoint({"CA006", "CA011", "CA012"})
