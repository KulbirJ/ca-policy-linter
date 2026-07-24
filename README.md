# Conditional Access Linter

**Conditional Access as Code — a read-only linter and drift detector for
Microsoft Entra Conditional Access.** It exports your CA policies to a
timestamped snapshot, evaluates them against 16 prioritized rules, compares
snapshots to show what changed, and produces one HTML report that opens with a
business-language executive summary.

> The client question it answers: *"Are my Conditional Access policies actually
> enforcing what I think they enforce, and what changed since the last review?"*

**Why this exists:** free tools tell you *what failed*; they rarely tell you
*what to fix first*. This tool ranks findings by severity and blast radius,
maps each to a control framework (MCSB + CIS Microsoft 365), gives every
finding a remediation, and opens with an executive summary — the deliverable
format of a consulting engagement, not a compliance printout.

## Sample client report

📄 **[View the sample report](docs/sample-report.md)** (styled HTML:
[sample-report.html](docs/sample-report.html)) — generated from a synthetic
demo tenant. A recruiter or client should understand the tool's value from
this alone.

## What it checks (v1)

Each finding carries **severity · affected policies · framework mapping ·
remediation**.

| ID | Check |
|----|-------|
| CA001 | Emergency-access (break-glass) account not excluded from a tenant-wide MFA policy |
| CA002 | Break-glass account bypasses all policies without compensating alerting |
| CA003 | Legacy authentication not blocked (enforced) for all users |
| CA004 | Report-only policy looks production-intended and is stale |
| CA005 | Policy fully configured but disabled |
| CA006 | Policy targets nobody (empty audience or zero-member group) |
| CA007 | Privileged directory roles not covered by an MFA-requiring policy |
| CA008 | No baseline policy requires MFA for all users |
| CA009 | No policy targets All cloud apps |
| CA010 | Device compliance / hybrid join not required outside report-only |
| CA011 | Exclusion sprawl — excluded group exceeds threshold |
| CA012 | Stale exclusions — excluded principal with no recent sign-in |
| CA013 | Grant controls weakened by OR, or absent entirely |
| CA014 | Guests / external users not covered by an MFA-requiring policy |
| CA015 | No session controls on guest / external access |
| CA016 | Duplicate or conflicting policies on the same audience |

## Quick start

```bash
git clone https://github.com/KulbirJ/ca-policy-linter
cd ca-policy-linter
python -m venv .venv && . .venv/Scripts/activate   # or .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env        # fill in tenant + auth details
```

Then run the three verbs:

```bash
ca-lint snapshot                       # export CA policies to snapshots/default/<timestamp>.json
ca-lint lint latest --output report.html --client "Contoso"
ca-lint diff previous latest --output drift.html
```

`lint` and `diff` never touch the network — they run against snapshot files, so
results are deterministic and reproducible. Only `snapshot` calls Microsoft
Graph.

### Authentication (choose per engagement)

Set `AZURE_AUTH_METHOD` in `.env` (see [.env.example](.env.example)):

| Method | When |
|--------|------|
| `device_code` | Delegated, no app secret; interactive once per run |
| `certificate` | App-only, preferred for client engagements (no secret at rest) |
| `secret` | App-only, dev convenience only |

### Permissions — read-only

App-only auth uses the Graph `.default` scope, which resolves to exactly the
read permissions admin-consented on your app registration. Grant only:

| Scope | Used for |
|-------|----------|
| `Policy.Read.All` | Conditional Access policies + named locations |
| `RoleManagement.Read.Directory` | Privileged role definitions and members (CA007) |
| `Group.Read.All` | Group membership and sizes (CA006, CA011, CA007) |
| `AuditLog.Read.All` | Sign-in recency for stale-exclusion checks (CA012) |

**Read-only by design** — no scope ends in `.ReadWrite`, and the tool never
writes to the tenant. The collector is also **non-intrusive**: it reads only
the groups and roles your policies reference (never the whole directory), and
batches membership reads via Graph JSON `$batch` (≤20/request) to stay gentle
on throttling limits.

## Architecture

```
                 ┌── graph.py ──┐   (the only networked module)
  Microsoft Graph │  auth (D1)   │
       │          │  $batch/429  │
       ▼          └──────┬───────┘
  snapshot.py  ◄─────────┘   timestamped JSON evidence (gitignored)
       │
       ├──► rules/  (16 rules, auto-registered) ─┐
       │                                          ├─► scoring / posture ─► report.py ─► HTML
       └──► diff.py (drift between two snapshots) ┘
```

- **Snapshot-based:** the assessed artifact is a file, so a report is
  reproducible and replayable, and the tenant state is client evidence.
- **"Not evaluated" is first-class:** data the tool couldn't read marks
  dependent rules as coverage gaps (counted as risk), never a silent pass.
- **Normalized posture score:** 0–100, comparable across runs, shown next to
  "N of 16 checks evaluated."

## Frameworks

Findings map to **MCSB v1** and the **CIS Microsoft 365 Foundations Benchmark
v4.0.0** (§5.2.2 Conditional Access) where an equivalent control exists;
otherwise MCSB only — no invented control IDs. Versions are printed in the
report footer.

## Limitations (stated in every report)

- **Point-in-time** — findings reflect the tenant state at capture.
- **Configuration, not enforcement** — reading policy definitions shows what is
  *configured*, not what is *enforced at runtime*; this tool assesses CA
  posture, not the full identity attack surface.

## Development

```bash
ruff check .    # lint
pytest          # tests (no live API calls — fixture-based)
```

Built with [Claude Code](https://www.claude.com/product/claude-code) under an
architect-directed working agreement. Architecture, security decisions,
severities, thresholds, and framework mappings are mine (see the `SCOPE.md`
decision log); implementation is AI-assisted.

## License

MIT
