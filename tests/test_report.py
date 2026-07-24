"""The report must render end to end from a snapshot, no live environment."""

import copy
from pathlib import Path

from ca_linter import posture
from ca_linter import snapshot as snap_mod
from ca_linter.diff import diff_snapshots
from ca_linter.posture import Assessment, PostureSummary
from ca_linter.report import build_report_html, drift_to_findings, write_report

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic_tenant.json"


def test_report_renders_core_sections():
    html = build_report_html(
        posture.assess(snap_mod.load(FIXTURE)),
        tool_name="CA Linter",
        client_name="Contoso",
    )
    assert "Executive summary" in html
    assert "21" in html  # normalized posture score
    assert "16 of 16 checks evaluated" in html
    assert "Legacy authentication" in html  # an actual finding title
    assert "Methodology" in html
    assert "configured" in html and "enforced" in html  # config-vs-enforcement limit


def test_report_coverage_section_states_the_gap():
    snap = snap_mod.load(FIXTURE)
    snap.available_domains = [
        snap_mod.DOMAIN_POLICIES,
        snap_mod.DOMAIN_ROLE_NAMES,
        snap_mod.DOMAIN_NAMED_LOCATIONS,
    ]
    html = build_report_html(posture.assess(snap), tool_name="t")
    assert "Coverage" in html
    assert "CA011" in html
    assert "cannot see" in html  # the honest not-evaluated statement


def test_drift_findings_inherit_severity():
    old = snap_mod.load(FIXTURE)
    new = snap_mod.load(FIXTURE)
    new.policies = copy.deepcopy(old.policies)
    next(p for p in new.policies if p["displayName"] == "Require MFA for staff")["state"] = "disabled"
    drift = diff_snapshots(old, new)
    findings = drift_to_findings(drift)
    assert any(f.severity == "High" and f.check.startswith("DRIFT") for f in findings)
    # every drift finding still carries framework + remediation (house rule)
    for f in findings:
        assert f.frameworks and f.remediation


def test_report_handles_zero_findings():
    empty = Assessment(
        findings=[],
        coverage=[],
        summary=PostureSummary(
            score=100,
            counts={"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
            applicable=16,
            evaluated=16,
            not_evaluated=[],
        ),
    )
    html = build_report_html(empty, tool_name="t")
    assert "No findings were identified" in html


def test_write_report_end_to_end(tmp_path):
    out = write_report(
        snap_mod.load(FIXTURE),
        tmp_path / "report.html",
        tool_name="CA Linter",
        client_name="Contoso",
    )
    assert out.exists()
    assert "Executive summary" in out.read_text(encoding="utf-8")
