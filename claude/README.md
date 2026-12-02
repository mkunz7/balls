# BALLS (Claude Code edition)

**Better Agentic Large Language Scanner** is a local-first source vulnerability audit workflow inspired by Cloudflare's security audit skill, vulnerability harness, and Anthropic's original Project Glasswing blog. This is a Claude Code port of the Codex original ([mkunz7/balls](https://github.com/mkunz7/balls)): it uses Claude Code skills and project subagents, and builds repository knowledge with CodeGraph's locally indexed symbol/call graph.

### Why BALLS?

Agentic code analysis keeps a lot of balls in the air: component reviews, focused hunts, candidate tracking, independent verification, and report writing all need to stay coordinated. BALLS is a reminder to keep those threads moving without dropping the evidence.

![Three colorful balls following a juggling arc](../assets/balls-juggling.jpg)

BALLS runs entirely inside your signed-in Claude Code session. It does not call a model API and does not require an API key. Open the `balls-claude` folder as the Claude Code project to load its skills (`.claude/skills/`), subagents (`.claude/agents/`), and `CLAUDE.md`. The coordinator fans out up to 12 concurrent subagents, refilling slots as tasks finish. Agents use `model: inherit` (whatever model your session runs); routine verification uses medium effort, while high-risk or contested findings use the high-effort `balls-verifier-deep`. Edit the `model:`/`effort:` frontmatter in `.claude/agents/*.md` to change that (e.g. `model: sonnet` for cheaper hunters).

## Layout

| Path | Purpose |
| --- | --- |
| `.claude/skills/balls-scan/` | Full-scan skill plus category and workflow reference guides |
| `.claude/skills/balls-quick-scan/` | Bounded triage skill |
| `.claude/agents/balls-reviewer.md` | Maps one component's inputs, trust boundaries, sinks |
| `.claude/agents/balls-hunter.md` | Hunts one vulnerability class in one component |
| `.claude/agents/balls-verifier.md` | Tries to disprove a routine candidate (medium effort) |
| `.claude/agents/balls-verifier-deep.md` | Deep verification for Critical/High/contested candidates (high effort) |
| `scripts/` | SQLite evidence ledger, candidate ledger, report renderer, CodeGraph wrapper |

## Setup

1. Install prerequisites: Python 3 (stdlib only, includes `sqlite3`), Node.js/npm (for CodeGraph), and on Windows, Git for Windows (Claude Code runs Bash through Git Bash).
2. Install the scanner-pinned CodeGraph CLI locally, from the `balls-claude` folder:

   ```bash
   npm install --prefix .tools/codegraph --no-audit --no-fund @colbymchenry/codegraph@1.6.2
   ```

   The `.tools/` directory is ignored by Git. BALLS agents call `scripts/codegraph-agent.sh`, which resolves the local binary without relying on a subagent inheriting your shell `PATH`. The CLI works without a CodeGraph MCP connection. Without CodeGraph, scans fall back to direct source reads.
3. Open Claude Code in the `balls-claude` folder and give it read access to the target:

   ```bash
   cd balls-claude
   claude --add-dir /path/to/repository
   ```

   (or run `/add-dir /path/to/repository` inside a session).
4. Scan with `/balls-scan /path/to/repository` (or `/balls-quick-scan ...`), or just ask: `Use the balls-scan skill to audit /path/to/repository`.

Optional: to cut down on permission prompts from the many subagent tool calls, add allow rules for the BALLS scripts to `.claude/settings.local.json`, for example `Bash(*/scripts/codegraph-agent.sh *)` and `Bash(python3 */scripts/balls-db.py *)`.

The skill initializes CodeGraph for the target if needed, maps its architecture, and tracks coverage as explicit component-by-category units. Reviewers stay scoped to one component; category hunters work bounded related units within that component. It independently verifies each candidate and writes artifacts under `<target>/.balls/scans/<scan-id>/`. The target source is not edited. The optional `.codegraph/` index and `.balls/` scan output are local generated artifacts.

The audit reference library contains vulnerability-category and workflow guides, indexed in `.claude/skills/balls-scan/references/README.md`. The scan records each candidate from initial hypothesis through final disposition; `balls-quick-scan` supports bounded triage.

## Adding a vulnerability category

Just ask your AI to add some based on skill files you find online or types you want. 

Category guides are the focused security skills that BALLS hunters load for a scan. To add one:

1. Create `.claude/skills/balls-scan/references/categories/<category>.md`, using a short kebab-case name that matches the category identifier.
2. Make the guide actionable: describe the weakness and relevant sources/sinks, give checks for the supported language or framework, explain common defenses and false positives, and require evidence for attacker reachability and impact. Include concise remediation guidance and authoritative references where useful.
3. Add a link to the new guide in `.claude/skills/balls-scan/references/README.md`. If the category is new to the scanner’s required coverage, update the category list in `.claude/skills/balls-scan/SKILL.md` as well.
4. During a scan, add a component-by-category unit to `coverage.json` (for example, `web-app::<category>`), assign it to a hunter, and point the prompt to the relevant guide sections. The hunter should trace the source to the sensitive operation with CodeGraph, inspect the source directly, and return either an evidence-backed candidate or an explicit no-finding result. Record every candidate before verification.

These Markdown guides are reference material loaded by the `balls-scan` skill; they do not need separate skill frontmatter or their own skill directory.

## Pipeline

1. **Reconnaissance and coverage:** map project boundaries and build a coverage ledger.
2. **Review and hunt:** fan out Claude Code subagents by component and vulnerability class, using CodeGraph to trace source, calls, and trust boundaries.
3. **Independent verification:** a fresh verifier tries to disprove each candidate.
4. **Candidate ledger:** every hypothesis is retained with a pending, verified, needs-validation, rejected, or merged disposition.
5. **Evidence ledger:** concurrent-safe SQLite stores components, verifier decisions, and promoted findings.
6. **Deterministic report:** IDs and counts are assembled from the DB; source excerpts are read from disk with obvious hard-coded credential values redacted.

## Output

- `BALLS-REPORT.md` — executive summary, methodology, scope, architecture diagram, component/category coverage, severity/component/CWE indexes, evidence and data-flow diagrams, chains, unresolved leads, remediation priorities, and appendices. Each finding includes vulnerable source, safe reproduction steps (with bounded commands when supported), an example fixed implementation, and remediation guidance.
- `BALLS-REPORT.json` — machine-readable report with the same scan metadata and candidates
- `report-narrative.json` — evidence-led executive and section summaries saved with the scan for review
- `scan.db` — evidence ledger
- `coverage.json` / `candidates.json` — scan coverage and complete candidate audit trail, including rejected, merged, likely, and unresolved leads
- `reference-claim-matrix.json` — optional claim-by-claim comparison against a supplied prior assessment

For CLI details, run `python3 scripts/balls-db.py --help` (or `python` on Windows).

## References

- [Cloudflare Security Audit Skill](https://github.com/cloudflare/security-audit-skill)
- [Build your own vulnerability harness](https://blog.cloudflare.com/build-your-own-vulnerability-harness)
- [evilsocket/audit](https://github.com/evilsocket/audit)
- [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter/tree/main)
- [Mythos Preview](https://www.anthropic.com/research/mythos-preview)
- [CodeGraph](https://github.com/colbymchenry/codegraph)
- [Claude Code subagents](https://docs.claude.com/en/docs/claude-code/sub-agents)
- [Original Codex BALLS](https://github.com/mkunz7/balls)
- [Claude Security](https://github.com/anthropics/claude-plugins-official/tree/main/plugins/claude-security)
- [OpenAI Security](https://github.com/openai/codex-security)
