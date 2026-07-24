# Conditional Access Linter

> One-line description: what it assesses, and what it produces.

**Why this exists:** free tools tell you *what failed*; they rarely tell you
*what to fix first*. This tool ranks findings by exploitability and business
impact, maps each to a control framework, and opens with an executive
summary — the deliverable format of a consulting engagement, not a
compliance printout.

## What it checks (v1)

| # | Check | Why it matters |
|---|-------|----------------|
| 1 | | |
| 2 | | |
| 3 | | |
| 4 | | |
| 5 | | |

## Sample client report

📄 **[View the sample report](docs/sample-report.md)** — generated against a
demo environment.

*(This is the most important file in the repo. A recruiter or client should
understand the tool's value from this alone.)*

## Quick start

```bash
git clone https://github.com/<you>/<repo>
cd <repo>
pip install -e ".[dev]"
cp .env.example .env       # fill in environment details
ca-lint report --output report.html
```

### Required permissions (read-only)

| Permission / scope | Used for |
|--------------------|----------|
| | |

This tool is **read-only by design**. It never writes to the target
environment.

## Architecture

```
collect (API) ──► score (severity + framework map) ──► report (HTML)
```

<!-- One-paragraph architecture note + diagram before ship -->

## Development

```bash
ruff check .    # lint
pytest          # tests (no live API calls — fixture-based)
```

Built with [Claude Code](https://www.claude.com/product/claude-code) under an
architect-directed working agreement — see `CLAUDE.md`. Architecture,
security decisions, thresholds, and framework mappings are mine
(see `SCOPE.md` decision log); implementation is AI-assisted.

## License

MIT
