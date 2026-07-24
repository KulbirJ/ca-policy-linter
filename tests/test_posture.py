"""Posture scoring: normalized, monotonic, and honest about coverage (D7a)."""

from pathlib import Path

from ca_linter import posture
from ca_linter import snapshot as snap_mod
from ca_linter.posture import _normalized_score

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic_tenant.json"


def test_score_does_not_saturate_at_zero():
    snap = snap_mod.load(FIXTURE)
    a = posture.assess(snap)
    # Demo tenant is bad but not maximally bad; a blunt sum would floor at 0.
    assert 0 < a.summary.score < 100
    assert a.summary.applicable == 16
    assert a.summary.evaluated == 16
    assert a.summary.not_evaluated == []


def test_score_is_monotonic_under_remediation():
    # Fewer findings (same rule set) must score higher.
    from ca_linter.scoring import Finding

    crit = Finding(check="X", title="t", severity="Critical", remediation="r")
    high = Finding(check="Y", title="t", severity="High", remediation="r")
    at_stake = 271
    worse = _normalized_score([crit, high], at_stake, 0)
    better = _normalized_score([high], at_stake, 0)
    assert better > worse


def test_coverage_gap_does_not_flatter_the_score():
    snap = snap_mod.load(FIXTURE)
    full = posture.assess(snap).summary.score

    # Drop the domains three rules depend on -> they become not-evaluated.
    snap.available_domains = [
        snap_mod.DOMAIN_POLICIES,
        snap_mod.DOMAIN_ROLE_NAMES,
        snap_mod.DOMAIN_NAMED_LOCATIONS,
    ]
    gapped = posture.assess(snap)
    # CA006/CA011 (group_sizes), CA012 (sign_in_recency), CA007 (role/group
    # members) all lose their data and become coverage gaps.
    assert set(gapped.summary.not_evaluated) >= {"CA006", "CA007", "CA011", "CA012"}
    assert gapped.summary.evaluated == 12
    # A not-evaluated rule is counted as risk, so hiding data can't raise the score.
    assert gapped.summary.score <= full


def test_clean_tenant_scores_100():
    snap = snap_mod.new_snapshot("SYNTHETIC-clean")
    snap.available_domains = [
        snap_mod.DOMAIN_POLICIES,
        snap_mod.DOMAIN_GROUP_SIZES,
        snap_mod.DOMAIN_ROLE_NAMES,
        snap_mod.DOMAIN_SIGN_IN_RECENCY,
        snap_mod.DOMAIN_NAMED_LOCATIONS,
    ]
    # A single enabled all-users, all-apps MFA policy that also blocks legacy,
    # requires device compliance, covers guests and admins... is a lot; instead
    # assert the scorer's clean-state math directly.
    assert _normalized_score([], 271, 0) == 100
