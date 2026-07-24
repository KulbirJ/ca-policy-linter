# SCOPE.md — Conditional Access Linter

**Ship date:** Friday, MMM D, 2026 · **Tier:** Quick Win / Core / Flagship
· **Est:** N hrs

> Monday ritual: copy this week's v1 scope from the Notion Ship Tracker into
> the sections below. Claude Code reads this file to know what "done this
> week" means. Nothing outside "in scope" gets built this week.

## The client question this answers

<!-- One sentence, in business language. E.g. "Which identity
misconfigurations in my tenant should I fix first, and why?" -->

## v1 scope — in

1.
2.
3.
4.
5.

Each finding must carry: severity · affected objects · framework mapping
· remediation recommendation. Output is one prioritized report opening with
an executive summary.

## v1 scope — out (do not build this week)

- Write/remediation actions of any kind (read-only unless logged below)
-
-

## Success test

Run against the demo/lab environment → report generates in one command, and
a stranger reading only the README + sample report understands what the tool
found and why it matters.

## Decision log (J's calls — Claude Code records them here)

Per CLAUDE.md rule 4: Claude presents options with tradeoffs, J decides,
Claude records the outcome here. This table is the artifact that proves who
made the architecture decisions.

| # | Decision | Options presented | J's call | Date |
|---|----------|-------------------|----------|------|
| 1 | Authentication / credential type | | | |
| 2 | API permissions requested (and why not more) | | | |
| 3 | Severity model | qualitative 4-level vs weighted score | | |
| 4 | Error/throttling strategy | simple retry vs backoff w/ Retry-After | | |
| 5 | Framework(s) findings map to | | | |
