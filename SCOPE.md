# SCOPE.md — Conditional Access as Code (linter + drift detector)

**Ship date:** Friday, 2026-07-31 *(assumed next Friday — confirm from Notion
Ship Tracker)* · **Tier:** Quick Win · **Est:** ~10 hrs · **Week:** 2

> Claude Code reads this file to know what "done this week" means. Nothing
> outside "in scope" gets built this week.

## The client question this answers

"Are my Conditional Access policies actually enforcing what I think they
enforce, and what changed since the last review?"

## v1 scope — in

1. **snapshot** — export all CA policies via Microsoft Graph (read-only) to a
   timestamped JSON snapshot, plus the supporting context the rules need
   (role definitions, named locations, group sizes, sign-in recency).
2. **lint** — evaluate a snapshot against the rule set below (16 rules, one
   may be cut). Runs against a snapshot file, never the live tenant, so it is
   deterministic and testable against fixtures.
3. **diff** — compare two snapshots and report drift: policies added, removed
   or modified, with security-relevant changes promoted to findings (see D4).

Each finding carries: **severity · affected policies · framework mapping
(MCSB + CIS M365) · remediation recommendation**. Output is one prioritized
HTML report opening with an executive summary. The report includes a
**methodology / limitations** section (see "Honest-limits statement" below).

## v1 scope — out (do not build this week)

- Any **write or remediation** action against a tenant (read-only, full stop).
- **Terraform / Bicep** emission ("as code" is snapshot+diff this week, not IaC).
- **What-if / sign-in simulation.**
- **Multi-tenant batching.**
- **PDF** output (HTML only).

## Architecture (approved this session)

```
cli.py        subcommands: snapshot | lint | diff  (+ lint --live convenience)
graph.py      the ONLY networked module: auth, paged GET, 429 backoff
snapshot.py   snapshot read/write, "latest"/"previous" resolution, schema version
rules/        base.py (@rule decorator + registry + runner) + themed rule modules
diff.py       snapshot A vs B -> Change records -> Findings
scoring.py    UNCHANGED house Finding shape
report.py     exec summary + lint section + drift section + coverage note
```

- **lint reads a snapshot file, never the network** — deterministic, testable
  with fixtures, and the snapshot is client evidence.
- A rule = one predicate function + declarative metadata on the `@rule`
  decorator; adding a rule is one function, auto-registered. The decorator
  args (severity, frameworks, remediation) ARE the decision-log rows below.
- `requires=` on each rule drives the coverage note: data that couldn't be
  collected marks dependent rules **not evaluated**, never "pass" (D10).
- Replaces the scaffold's `collectors.py` with `rules/` (deviation from the
  template's per-check collector shape — approved: this tool calls Graph once
  and evaluates many rules against one in-memory document).

## Rule set (16 — one may be cut)

Severities are **J's calls**, recorded in the rule catalog at build time.

| ID | Rule | Severity (J) | Extra data |
|----|------|--------------|-----------|
| CA001 | No emergency-access account excluded from tenant-wide MFA/compliance policy | High | — |
| CA002 | Break-glass excluded from every policy with no compensating alerting | Medium | — |
| CA003 | Legacy authentication not blocked for all users | Critical | — |
| CA004 | Report-only policy, production-intended, older than staleness threshold | Medium | — |
| CA005 | Policy disabled but fully configured (abandoned / accidentally off) | Medium | — |
| CA006 | Policy targets nobody (empty include, include ⊆ exclude, zero-member group) | High | group sizes |
| CA007 | Privileged directory roles not covered by an MFA-requiring policy | Critical | role names |
| CA008 | No baseline policy requires MFA for all users | High | — |
| CA009 | No policy scoped to All cloud apps | High | — |
| CA010 | Device compliance / hybrid join not required outside report-only | Medium* | tenant profile |
| CA011 | Exclusion sprawl — excluded group over threshold | High | group sizes |
| CA012 | Stale exclusions — excluded principals with no recent sign-in | Medium | sign-in logs |
| CA013 | Grant controls weakened by OR across unequal-strength controls; or none | High | — |
| CA014 | Guests / external users not covered by an MFA-requiring policy | High | — |
| CA015 | No session controls on unmanaged or guest access | Low | — |
| CA016 | Duplicate or conflicting policies (contradictory grants, same target+app) | Medium | — |

\* CA010 severity is **context-adjusted by tenant profile** (D6).

**Lowest-confidence rules (flagged to J):** CA013 (OR acceptable-pairs list
needed), CA012 (false-positive risk on service accounts), CA010 (client
Intune-maturity dependent), CA004/CA005 (heuristic), CA015 (weak framework
mapping). CA003 and CA007 are the anchor rules.

## Success test

Run against the demo/lab snapshot → report generates in one command, and a
stranger reading only the README + sample report understands what the tool
found and why it matters. `diff` of two snapshots surfaces a planted change.

## Honest-limits statement (goes in the report methodology section)

Per J's ruling this session, the report states plainly:

1. **Point-in-time.** A snapshot is the tenant state at capture; findings
   speak only to that instant, not to what happened before or after.
2. **Configuration, not enforcement.** Reading policy definitions shows what
   is *configured*, not what is *enforced at runtime* — report-only policies,
   OR-bypass paths, sign-in-frequency that never triggers, token lifetime,
   and application-level legacy-auth weaknesses are outside what policy JSON
   can prove. The tool assesses CA posture, not the identity attack surface.

## Decision log (J's calls — Claude Code records them here)

Per CLAUDE.md rule 4: Claude presents options with tradeoffs, J decides,
Claude records the outcome here.

| # | Decision | Options presented | J's call | Date |
|---|----------|-------------------|----------|------|
| D1 | Auth method | certificate app-only / client-secret app-only / device-code delegated | **Keep all options open — user selects at runtime** (`--auth`) | 2026-07-24 |
| D2 | Graph permissions | policy-read only / +group / +audit-log / +directory | **Expand to the full picture** — request the scopes needed so every rule can run (Policy.Read.All, Group.Read.All, AuditLog.Read.All, RoleManagement.Read.Directory; exact names verified at build) | 2026-07-24 |
| D3 | Snapshot storage & git | all gitignored / all committed / sanitized-demo committed / private store | **Everything gitignored.** Real captures never enter git history | 2026-07-24 |
| D4 | Drift scope | all changes / security-relevant only / two-tier | **Two-tier — start with Claude's proposal**: promote to findings = state flipped, grant control removed/weakened, exclusion added/grown, assignment broadened, condition narrowed, session control removed, policy deleted; everything else informational | 2026-07-24 |
| D5 | Framework mappings | choose two | **Two latest well-known frameworks: MCSB + CIS Microsoft 365 Foundations Benchmark**; exact versions pinned from source docs at build, printed in report footer | 2026-07-24 |
| D6 | Severity model | fixed per rule / context-adjusted by tenant profile | **Context-adjusted by tenant profile** (e.g. CA010 depends on Intune maturity) | 2026-07-24 |
| D7 | Posture score | blunt fixed deductions / normalize against rules evaluated | **Normalize against rules evaluated** (so score moves week-over-week and isn't pinned at 0) | 2026-07-24 |
| D8 | Break-glass identification | config object-ID list / name heuristic / both | **Both** — config list + heuristic; High finding when neither locates one | 2026-07-24 |
| D9 | Throttling | simple retry / honour Retry-After on 429 | **Honour Retry-After on 429 with backoff** (recorded row was blank; this is the recommended Graph behaviour — confirm) | 2026-07-24 |
| D10 | Partial-collection behaviour | fail whole run / complete with not-evaluated | **Complete the run**, mark affected rules *not evaluated*, and call out where/why collection failed in a coverage section | 2026-07-24 |
| D11 | Thresholds | numeric values | **Approved via "Go"**: report-only staleness 30 days · exclusion sprawl >50 users OR >5% of tenant · stale-sign-in window 90 days. Implemented as overridable config | 2026-07-24 |
| D12 | CA013 acceptable OR-pairs | which OR grant combinations are acceptable vs flagged | **Approved via "Go"**: "MFA OR compliant device" acceptable; "MFA OR hybrid/domain-joined" flagged; "MFA OR trusted-location" flagged | 2026-07-24 |
| D13 | Tenant profile input (D6) | CLI flag / profile file / inferred | **Approved via "Go"**: `--intune {yes,no,unknown}` flag; only CA010 reads it; unknown → default Medium | 2026-07-24 |
| D14 | README/test fixtures under D3 | synthetic committed / gitignored | **Approved via "Go"**: `tests/fixtures/` holds a synthetic hand-built demo tenant (invented GUIDs, no real client) — committed; real captures stay gitignored | 2026-07-24 |

| D15 | CA007 accuracy | A: condition/exclusion-aware but role-set based (cheap) / B: principal-based using role-member + group-member data (accurate, needs collection) | **Option B.** CA007 resolves actual admin principals and checks each is covered (not excluded via group, not gutted by narrowing conditions). Needs new data domains `role_members` + `group_members` | 2026-07-24 |
| D16 | Posture score normalization (refines D7) | D7a applicable-rules denominator / D7b evaluated-rules denominator | **D7a.** Denominator = all applicable rules (stable across runs). Not-evaluated rules stay in the denominator counted as their severity weight (never flatter the score); score always shown next to "N of 16 evaluated" | 2026-07-24 |
| D17 | Drift finding severity | 1: inherit undermined rule's severity / 2: flat band / 3: per-change-type table | **Option 1.** A security-relevant drift inherits the severity of the rule it undermines. Concrete change-kind → rule mapping table to be approved with the report increment | 2026-07-24 |
| D18 | Diff treats an added grant control | benign / context-aware | **Fix (Q1).** Under an OR operator, adding a weak control (hybrid/domain-joined) alongside MFA, or flipping operator AND→OR, is flagged as a security-relevant regression; adding compliantDevice (D12-acceptable) stays informational | 2026-07-24 |
| D19 | CIS control IDs | placeholder / verified real / drop where none | **Verified from CIS M365 Foundations Benchmark v4.0.0 §5.2.2** (Tenable transcription). Real IDs where a control exists (5.2.2.1 admin MFA, 5.2.2.2 all-user MFA, 5.2.2.3 legacy auth, 5.2.2.4 session, 5.2.2.10 managed device); rules with no CIS equivalent map to MCSB only — no invented numbers. Versions printed in footer | 2026-07-24 |
| D20 | Executive-summary drift (Q1) | drift in own section / promoted to headline | **Promote to headline.** `headline_risks()` merges drift into the top-risks list ranked by severity, with drift surfacing first at equal severity (recency), tagged "New since last review" | 2026-07-24 |
| D21 | Non-intrusive collection (Q2) | enumerate directory / bounded + batched | **Bounded + batched** (grounded in Graph docs). Read only objects referenced by policies (never the whole directory); membership via JSON $batch (≤20/request, Graph max) with $select=id, $top=999; Retry-After honoured per request and per batch sub-request; delta queries documented as the repeat-snapshot scale path | 2026-07-24 |

**Scope flag on D15 (CLAUDE.md rule 8).** Option B is the right accuracy call
but it materially expands the Week-2 build: two new Graph collections (privileged
role members, group members) and heavier CA007 logic — 2-3 hrs over Option A,
landing in the graph.py collector which is the last increment. To protect the
Friday ship gate, CA007 is built to the B design NOW but gated on the new
domains via `requires=`; if the collector for them doesn't land by Friday, CA007
reports **"not evaluated: needs role-member + group-member data"** via the
existing coverage machinery rather than blocking the release. The accuracy ships
when the collector does. J to confirm this sequencing.

All open items resolved by J's "Go" on 2026-07-24. Ship-date Friday still to be
confirmed against the Notion Ship Tracker (not a security decision).
