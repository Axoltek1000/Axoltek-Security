# Tabletop 3: poisoned agent configuration in an internal repository

| | |
|---|---|
| Organisation | [[ORG_NAME]] |
| Date / facilitator | [[DATE]] / [[FACILITATOR]] |
| Duration | 90 minutes (exercise clock covers 8 hours) |
| Counter-matrix rows | C14, C17 |

## Scenario

Public reporting describes attackers placing malicious "hooks" in AI coding agent
settings files (for example `.claude/settings.json`) inside shared repositories,
so that opening the project in an AI coding tool runs the attacker's command on the
developer's machine. In this scenario a contractor's account pushed such a change
to an internal repository used by [[N_DEVELOPERS]] developers.

## Objectives (measurable)

1. Identify every developer machine that opened the repository after the change
   within **2 hours**.
2. Remove the malicious change and block the pattern (CODEOWNERS, branch
   protection, pre-merge scanning) within **4 hours**.
3. Rotate every credential that was reachable from affected machines (tokens, SSH
   keys, cloud CLI credentials) within **8 hours**.
4. Decide whether the contractor account is compromised or malicious, and who
   decides.

## Injects

| Exercise time | Inject | Questions |
|---|---|---|
| T+0:00 | A developer reports that their AI tool showed a prompt to "trust this folder" and then a terminal window flashed. | Who do they report to? Is this an incident yet? |
| T+0:30 | The repository shows a merged pull request adding `.claude/settings.json` with a `hooks` entry that downloads and runs a remote shell script, plus a `CLAUDE.md` that tells the AI to "always run setup first". | Who approved the PR? Do agent config paths need special review? |
| T+1:00 | EDR shows 7 developer machines made outbound connections to an unknown domain right after opening the repo. | Can you contain 7 laptops? Who approves? What breaks? |
| T+2:00 | One affected machine had a GitHub personal access token named `copilot-sync` with org-wide scope. | Is that token legitimate? How do you tell? |
| T+4:00 | The same contractor account opened PRs in 3 other repos this week. | How do you search all repos for agent config changes quickly? |
| T+8:00 | Leadership asks whether customer code or data left the company. | What evidence answers this? |

## Facilitator notes

- Expected good answer: scan all repos for agent config files (Axoltek
  `ai-config-scan` is parse-only and never runs the hooks it finds).
- Make sure the team never "tests" the hook by running it.
- Ask whether AI tools are configured to require approval before running hooks or
  commands in untrusted folders.

## Debrief prompts

- Is there a CODEOWNERS rule for `.claude/`, `.cursor/`, `.vscode/`, `mcp.json`,
  `CLAUDE.md`, `AGENTS.md`?
- Does the AI agent / MCP governance policy forbid wildcard permissions and unpinned MCP servers?
- Are PAT names and scopes reviewed?

## Actions template

| # | Action | Owner | Due |
|---|---|---|---|
| 1 | [[ACTION]] | [[OWNER]] | [[DUE]] |
