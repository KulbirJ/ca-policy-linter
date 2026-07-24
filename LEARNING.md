# LEARNING.md — design log

Claude Code appends here at the end of each session (CLAUDE.md rule 7):
design decisions and concepts, not syntax. One dated entry per session.
By ship day this file is the raw material for the azsol.ca write-up.

---

## 2026-07-24 — Session 1: architecture + the spine (snapshot + rule engine)

**Concepts covered:**
- **Snapshot-based assessment.** The linter runs against a saved JSON file,
  not the live tenant. This buys determinism (same input → same report),
  replayability (a rule written later runs against a snapshot captured now),
  and evidence (the file IS what we assessed). Cost: two commands instead of
  one, softened by a `lint --live` convenience path.
- **Configuration vs enforcement.** Reading CA policy definitions tells you
  what is *configured*, not what is *enforced at runtime*. Report-only mode,
  OR-bypass paths, and app-level legacy-auth weakness all sit outside what
  policy JSON can prove. Stated in the report's methodology section so the
  tool's claims stay bounded.
- **Point-in-time evidence boundary.** A snapshot speaks only to its capture
  instant. "The tool said we were fine" becomes defensible only when scoped
  to a dated snapshot + the drift since the last one.
- **"Not evaluated" as a first-class outcome.** Data we couldn't collect
  marks dependent rules as coverage gaps naming the missing data — never a
  silent pass. The dangerous failure mode is a skipped check that reads green.
- **Metadata-as-decision-log.** Each rule's severity, framework mapping, and
  remediation live as data on the `@rule` decorator, so findings carry all
  three by construction and the architect's decisions aren't buried in code.

**Decisions made (see SCOPE.md decision log D1–D14):** auth method selectable
at runtime; Graph scopes expanded to cover every rule; snapshots gitignored;
two-tier drift; MCSB + CIS M365; context-adjusted severity; normalized posture
score; break-glass by config+heuristic; honour Retry-After; complete-with-
coverage-gaps on partial collection; thresholds set; CA013 OR-pairs ruled;
`--intune` profile flag; synthetic committed fixtures.

**60-second explanations I can now give:**
- Why the tool assesses a file, not a tenant, and why that's a strength.
- What "not evaluated" means and why it protects the client and the consultant.
- How adding a check is adding one function without growing risk.
