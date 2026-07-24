"""The report must render end to end without a live environment."""

from ca_linter.report import render_html
from ca_linter.scoring import Finding


def test_report_renders_summary_and_findings():
    html = render_html(
        [
            Finding(
                check="guests",
                title="Stale guest accounts",
                severity="High",
                summary="Guests with no sign-in in over 90 days remain active.",
                affected=["guest1@contoso.com", "guest2@contoso.com"],
                frameworks={"CIS M365": "1.1.4"},
                remediation="Disable, then remove after a 30-day grace period.",
            )
        ],
        tool_name="Demo Tool",
        client_name="Contoso",
    )
    assert "Executive summary" in html
    assert "Stale guest accounts" in html
    assert "CIS M365 1.1.4" in html
    assert "80" in html  # posture score: 100 - 20 for one High


def test_report_handles_zero_findings():
    html = render_html([], tool_name="Demo Tool")
    assert "No findings were identified" in html
