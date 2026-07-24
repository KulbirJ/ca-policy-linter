# Sample client report — Conditional Access Linter

> Generated from a **synthetic demo tenant** (`tests/fixtures/synthetic_tenant.json`) — no real client data. The styled HTML version is [sample-report.html](sample-report.html).

**Client:** Contoso (Demo Lab)  
**Assessment:** read-only, point-in-time

## Executive summary

**Posture score: 21 / 100** — 16 of 16 checks evaluated.

Findings by severity — Critical: 2 · High: 5 · Medium: 4 · Low: 1.

**Fix first:**

1. **Privileged directory roles not covered by an MFA-requiring policy** — Unprotected admin roles are the highest-value bypass in the tenant.
1. **Legacy authentication is not blocked (enforced) for all users** — Legacy auth bypasses MFA; only an enforced block closes the gap.
1. **[New since last review]** **Policy removed since last review: Contractor access** — A policy present at the last review is gone; the enforcement it provided is lost.

## Findings

| Severity | Check | Finding | Affected | Framework |
|---|---|---|---|---|
| Critical | CA007 | Privileged directory roles not covered by an MFA-requiring policy | 2 | MCSB PA-7, CIS M365 5.2.2.1 |
| Critical | CA003 | Legacy authentication is not blocked (enforced) for all users | 1 | MCSB IM-6, CIS M365 5.2.2.3 |
| High | CA006 | Policy targets nobody (empty audience or zero-member group) | 1 | MCSB IM-7 |
| High | CA008 | No baseline policy requires MFA for all users | 1 | MCSB IM-6, CIS M365 5.2.2.2 |
| High | CA011 | Exclusion sprawl - excluded group exceeds threshold | 1 | MCSB IM-7 |
| High | CA013 | Grant controls weakened by OR, or absent entirely | 1 | MCSB IM-6 |
| High | CA014 | Guests / external users not covered by an MFA-requiring policy | 1 | MCSB IM-6, CIS M365 5.2.2.2 |
| Medium | CA002 | Break-glass account bypasses all policies without compensating alerting | 2 | MCSB IM-2 |
| Medium | CA004 | Report-only policy appears production-intended and is stale | 1 | MCSB IM-7 |
| Medium | CA005 | Policy is fully configured but disabled | 1 | MCSB IM-7 |
| Medium | CA012 | Stale exclusions - excluded principal with no recent sign-in | 1 | MCSB IM-7 |
| Low | CA015 | No session controls on guest / external access | 1 | MCSB IM-7, CIS M365 5.2.2.4 |

### Detail (top findings)

**CA007 · Critical · Privileged directory roles not covered by an MFA-requiring policy**  
Unprotected admin roles are the highest-value bypass in the tenant.  
*Affected:* Exchange Administrator, Privileged Role Administrator  
*Recommendation:* Require MFA (ideally phishing-resistant authentication strength) for all privileged directory roles via an enabled Conditional Access policy targeting those roles.  
*Maps to:* MCSB PA-7, CIS M365 5.2.2.1

**CA003 · Critical · Legacy authentication is not blocked (enforced) for all users**  
Legacy auth bypasses MFA; only an enforced block closes the gap.  
*Affected:* Legacy-auth block exists only in report-only: Block legacy authentication (report only)  
*Recommendation:* Create and ENABLE a Conditional Access policy that blocks legacy authentication client apps (Exchange ActiveSync and 'other') for all users. Move any report-only legacy-auth block to enabled after reviewing sign-in impact.  
*Maps to:* MCSB IM-6, CIS M365 5.2.2.3

**CA006 · High · Policy targets nobody (empty audience or zero-member group)**  
An enabled policy applying to no one protects no one.  
*Affected:* Contractor access (all targeted groups have zero members)  
*Recommendation:* Review the assignment. Either scope the policy to a real audience or remove it - an enabled policy that applies to no one is a false sense of protection and hides intent from the next reviewer.  
*Maps to:* MCSB IM-7

**CA008 · High · No baseline policy requires MFA for all users**  
Without an all-user MFA baseline, coverage depends on per-group policies.  
*Affected:* No enabled policy requires MFA for all users across all cloud apps  
*Recommendation:* Deploy an enabled Conditional Access policy requiring MFA for all users across all cloud apps, with only documented exclusions.  
*Maps to:* MCSB IM-6, CIS M365 5.2.2.2

## Drift since last review

Comparing two snapshots (security-relevant changes ranked, severity inherited from the control each undermines):

- **High** — Policy removed since last review: Contractor access: A policy present at the last review is gone; the enforcement it provided is lost.
- **High** — Security-relevant change: Require MFA for staff: state 'enabled' -> 'enabledForReportingButNotEnforced'

*Policies removed:* Contractor access

## Methodology & limitations

- **Point-in-time.** Findings reflect the tenant state at capture, not before or after.
- **Configuration, not enforcement.** Reading policy definitions shows what is configured, not what is enforced at runtime (report-only, OR-bypass paths, risk-scoped conditions, token lifetime, app-level legacy-auth are outside what policy JSON proves).
- **Coverage.** Checks that can't be evaluated are counted as risk, never as a pass.

*Framework mappings: MCSB v1 · CIS Microsoft 365 Foundations Benchmark v4.0.0. Findings without a CIS control map to MCSB only where no equivalent CIS control exists.*
