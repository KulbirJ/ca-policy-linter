"""Scoring is pure logic -> the natural first test module.
No live API calls anywhere in the suite (CLAUDE.md conventions)."""

import pytest

from ca_linter.scoring import Finding, posture_score, rank, severity_counts


def test_rank_puts_critical_first():
    findings = [
        Finding(check="mfa", title="MFA gap", severity="Medium"),
        Finding(check="apps", title="Risky consent", severity="Critical"),
        Finding(check="guests", title="Stale guests", severity="High"),
    ]
    assert [f.severity for f in rank(findings)] == ["Critical", "High", "Medium"]


def test_rank_breaks_severity_ties_by_blast_radius():
    small = Finding(check="a", title="a", severity="High", affected=["u1"])
    big = Finding(check="b", title="b", severity="High", affected=["u1", "u2", "u3"])
    assert rank([small, big])[0] is big


def test_posture_score_deducts_by_severity_and_floors_at_zero():
    assert posture_score([]) == 100
    assert posture_score([Finding(check="a", title="a", severity="High")]) == 80
    many = [Finding(check="a", title="a", severity="Critical") for _ in range(5)]
    assert posture_score(many) == 0


def test_severity_counts_covers_all_levels():
    counts = severity_counts([Finding(check="a", title="a", severity="Low")])
    assert counts == {"Critical": 0, "High": 0, "Medium": 0, "Low": 1}


def test_invalid_severity_is_rejected_at_construction():
    with pytest.raises(ValueError):
        Finding(check="a", title="a", severity="Sev1")
