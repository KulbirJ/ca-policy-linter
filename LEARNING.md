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

### Rules increment (same day) — the 16 checks + synthetic fixture

**Concepts covered:**
- **Absence findings.** Several anchor checks (CA003 legacy-auth, CA007 admin
  MFA, CA008 baseline MFA, CA009 all-apps) assert the *absence* of a needed
  policy, not a defect in an existing one. Their "affected" is a tenant-level
  statement, so severity-first ranking carries them, not blast radius.
- **Configuration vs enforcement, in code.** CA003 treats a report-only
  legacy-auth block as NOT blocking, and says so in the finding text — the
  clearest place the config-vs-enforcement principle becomes a decision.
- **Grant-control OR bypass (CA013).** "MFA OR compliant device" is fine;
  "MFA OR hybrid/domain-joined" is a bypass because a stale hybrid machine
  skips MFA. The acceptable-pair list (D12) is encoded as data, kept narrow
  and explainable because this is the rule a knowledgeable client scrutinises.
- **Break-glass is a two-sided risk.** CA001 (locked out during an outage)
  and CA002 (bypasses everything, unmonitored) are opposite failure modes of
  the same account; a good design flags both, not just one.
- **Posture score needs normalization (confirms D7).** The blunt formula
  floors the demo tenant at 0, which can't show week-over-week improvement —
  the exact reason to normalize against rules evaluated.
- **Fail-closed fixture guard.** A pytest asserts every committed fixture has
  a SYNTHETIC- tenant_ref, so a real client capture can't reach public git
  via the fixtures folder — a technical control in front of the process rule.

**60-second additions:**
- Why report-only equals "not enforced" and how the tool proves it.
- Why an OR in grant controls can silently defeat MFA.

### Analysis increment (same day) — drift + normalized score

**Concepts covered:**
- **Two-tier drift (D4).** Diff keys on policy id, so a rename is a modification
  (informational), not delete+add that would erase history. Security-relevant
  changes (state flip, grant control removed, exclusion/assignment grown,
  session control removed) are separated from cosmetic ones.
- **Normalized posture score (D7a).** Score = 100 x (1 - realized/at-stake),
  where at-stake is the summed severity weight of every APPLICABLE rule.
  Realized risk is a subset of at-stake, so the score is bounded [0,100] by
  construction, never saturates, and is monotonic under remediation. Demo
  tenant moved from a blunt 0 to a meaningful 21/100.
- **A coverage gap counts as risk, not a free pass.** Not-evaluated rules stay
  in the denominator AND their weight in the numerator, so withholding data
  can't raise the score (demo scores 21 whether three rules fire or are
  unevaluated). This is what makes the score comparable across runs and gives
  clients a reason to grant the read scopes.
- **Separation of concerns for severity.** Diff reports facts about change;
  turning a drift into a ranked Finding with a severity is a separate logged
  decision, so no module invents severities.

**60-second additions:**
- Why the score is "residual risk across checks that apply to you."
- Why a check we couldn't run counts against you, not for you.

### Report + CLI increment (same day)

**Concepts covered:**
- **Consulting-grade report shape.** Opens like an executive briefing — one
  score, "N of M evaluated", top risks in business language — before any tool
  detail. Coverage and methodology sections make the assessment's boundaries
  explicit rather than implied.
- **Drift severity by inheritance (D17 / Option 1).** A promoted drift finding
  takes the severity of the control it undermines (state flip / MFA removed →
  High, session removed → Low), and a modified policy takes the most severe of
  its changes. Drift findings still carry framework + remediation, so the
  house finding contract holds for drift too.
- **Removed vs added asymmetry.** A removed policy is lost enforcement (a High
  finding); an added policy is context, listed but not scored — you can't call
  a new policy a regression without knowing intent.
- **Two network-free verbs.** lint and diff run entirely against snapshot
  files, so the report is deterministic and the whole pipeline is testable
  with fixtures; only `snapshot` will touch Graph.
- **Autoescaping matters.** Policy names and GUIDs are tenant-controlled text
  rendered into HTML; autoescape stays on so a crafted display name can't
  inject markup into a client deliverable.

**60-second additions:**
- How the report briefs an executive before it briefs an engineer.
- Why lint and diff never touch the tenant, and what that buys.

### CIS verification + headline drift (same day)

**Concepts covered:**
- **Map only what maps (D19).** CIS M365 v4.0.0 §5.2.2 has real controls for
  MFA (5.2.2.1 admin, 5.2.2.2 all-user), legacy auth (5.2.2.3), session
  (5.2.2.4) and managed device (5.2.2.10) — but NOT for exclusion sprawl,
  duplicates, empty targeting, grant-logic, or lifecycle. Those map to MCSB
  only. Inventing a CIS number to fill the column would be the exact
  credibility hit that sinks a whole deliverable; a real ID where one exists
  and an honest gap where it doesn't is stronger than a full-but-fabricated
  column.
- **Framework versions belong in the report.** A control ID without its
  benchmark version is unciteable; the footer now pins MCSB v1 + CIS v4.0.0.
- **Headline = severity + recency (D20).** The executive summary now promotes
  recent security-relevant drift into the "fix first" list, and at equal
  severity a fresh drift outranks a long-standing finding — because "what
  broke since last review" is what a 5-minute executive read most needs.

**60-second additions:**
- Why a partial-but-honest framework mapping beats a complete-but-guessed one.
- Why yesterday's regression should outrank last year's known issue up top.

### Graph collector + CA007-B (same day)

**Concepts covered:**
- **The network boundary is one module.** graph.py is the only networked code;
  its collection/paging/retry logic takes an injectable `send`, so everything
  but token acquisition is unit-tested offline with canned Graph JSON.
- **Graceful degradation as a design property (D10).** Each data domain is
  collected independently; a 503 on group membership records a note and omits
  the domain, so dependent rules report "not evaluated" instead of a false
  pass. Verified by a test that fails one endpoint and asserts the rest survive.
- **Secret-safe failures.** Config validation names the missing variable and
  never echoes a secret; token-acquisition failure reports the provider error,
  not the token. A test asserts a supplied secret never appears in an error.
- **CA007-B: principals, not role names (D15).** The accurate admin-MFA check
  resolves the actual people holding privileged roles, then verifies each is
  covered by a policy that applies to them - accounting for group/user
  exclusions and risk-narrowed conditions that the role-set-only check waved
  through. It requires role_members + group_members, so without that
  collection it honestly reports "not evaluated" rather than guessing.
- **Retry-After over fixed backoff (D9).** Honouring the server's stated wait
  is both correct and respectful of Graph's throttling contract.

**60-second additions:**
- Why the collector is the only thing that touches the tenant, and how it's
  still fully tested.
- Why CA007 now reasons about admins as people, and what that fixes.

### Non-intrusive collection (same day, Q2)

**Concepts covered:**
- **`.default` scope precision.** App-only `.default` grants exactly the
  read permissions admin-consented on the app registration - the limit is the
  granted permissions (all `*.Read.All`), not the scope string. Proof to a
  client is the app-registration permissions blade + consent record.
- **Bounded scope = non-intrusive.** The collector reads only the groups and
  roles the policies reference, never the whole directory. That single choice
  is what separates an assessment from a directory sync.
- **JSON $batch (max 20).** Membership reads are combined into batch POSTs of
  up to 20 (the Graph limit), each sub-request status-checked and 429-retried
  individually, with `$select=id`/`$top=999` to shrink payload and pages -
  fewer, gentler round trips.
- **Shared fate for derived data.** Group sizes are derived from the member
  fetch, so they must fail together - a size dict that looks collected but is
  empty would be a false CA011 pass. The collector marks both or neither.
- **Delta as the scale path.** A drift tool re-snapshots often; delta queries
  make runs 2+ cheap. Documented now, implementation deferred.

**60-second additions:**
- What `.default` really grants and how to prove read-only to a client.
- Why the scan reads only what the policies point at, and batches even that.
