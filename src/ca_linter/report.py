"""Render ranked findings to a standalone, print-friendly HTML report.

FAST-PATH MODULE: templating boilerplate, reusable across every tool in the
program. The report opens with an executive summary - posture score, severity
counts, and the top three risks in business language - before any detail.
"""

from datetime import UTC, datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .scoring import Finding, posture_score, rank, severity_counts

_TEMPLATE_DIR = Path(__file__).parent / "templates"


def render_html(
    findings: list[Finding],
    *,
    tool_name: str,
    client_name: str = "Demo Environment",
    scope_note: str = "",
) -> str:
    """Return a complete HTML report as a string."""
    env = Environment(
        loader=FileSystemLoader(_TEMPLATE_DIR),
        autoescape=select_autoescape(["html"]),
    )
    ranked = rank(findings)
    return env.get_template("report.html.j2").render(
        tool_name=tool_name,
        client_name=client_name,
        scope_note=scope_note,
        generated=datetime.now(tz=UTC).date().isoformat(),
        findings=ranked,
        top_risks=ranked[:3],
        score=posture_score(findings),
        counts=severity_counts(findings),
    )


def write_html(findings: list[Finding], output: str | Path, **kwargs) -> Path:
    """Render and write the report; returns the path written."""
    path = Path(output)
    path.write_text(render_html(findings, **kwargs), encoding="utf-8")
    return path
