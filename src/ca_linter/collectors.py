"""Collectors - one function per check.

Per-tool module. Claude Code implements each collector in its own session
and delivers the architect's briefing (CLAUDE.md rule 3) in the docstring.

House rules for every collector:
  * Read-only. No writes to the target environment.
  * Takes raw API JSON (or a fetch callable) so tests can inject fixtures
    from tests/fixtures/ - no live API calls in the test suite.
  * Returns list[Finding] from ca_linter.scoring - never a bare dict, never a
    parallel finding shape.
  * Severity, thresholds, and framework mappings come from J's decisions in
    the SCOPE.md decision log, not from Claude's judgement.

Build order for this week (from SCOPE.md):
  1.
  2.
  3.
  4.
  5.
"""
