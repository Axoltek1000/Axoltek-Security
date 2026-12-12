# AI agent and MCP server governance policy

| | |
|---|---|
| Organisation | [[ORG_NAME]] |
| Policy owner | [[POLICY_OWNER]] |
| Approved by | [[APPROVER_NAME]], [[APPROVAL_DATE]] |
| Next review | [[REVIEW_DATE]] |

> Alignment, not certification. Helps align with OWASP LLM06:2025 (excessive agency),
> LLM03:2025 (supply chain), OWASP Agentic threats T2/T3/T11, NIST AI RMF GOVERN 6 and
> MAP 4, ISO/IEC 42001 A.6 and A.10, NIST CSF 2.0 GV.SC-07 and PR.AA-05.

## 1. Why this matters

AI agents (coding assistants, autonomous workflows, chat bots with tools) act with
the permissions you give them. Attackers have used poisoned agent configuration
files in shared repositories (for example malicious hooks in `.claude/settings.json`),
look-alike MCP servers, and hidden instructions in data to make agents run commands.
This policy limits what agents can do and keeps a person in charge of risky actions.

## 2. Inventory (AI bill of materials)

[[AI_OWNER]] keeps a register of every agent and MCP server in use, with:
owner, purpose, where it runs, the identity it uses, the tools it can call, the data
it can reach, the exact version or digest, and the approval date.
Register location: [[AI_REGISTER_LOCATION]].

## 3. Approving an agent or MCP server

An agent or MCP server may be used only after [[APPROVER_ROLE]] approves it. The
request must show:

1. **Source and pinning.** A trusted publisher; installed at a pinned version or
   digest. Unpinned `npx`/`uvx` "latest" launches are not allowed in shared configs.
2. **Least privilege.** The smallest set of tools and scopes. Wildcard tool
   permissions (for example `"allow": ["*"]` or `Bash(*)`) are not allowed.
3. **Separate identity.** Its own service account or token, never a person's admin
   account, with an expiry date.
4. **Data boundaries.** Which data it may read; confidential data only if approved.
5. **Logging.** Tool calls are logged centrally for at least [[LOG_RETENTION_DAYS]] days.

## 4. Human in the loop for write actions

Tools that change things need a named person to approve each action:

| Tool class | Examples | Rule |
|---|---|---|
| Read-only | search, read file, list resources | May run automatically inside approved scope |
| Write / change | edit files, create tickets, commit code, send messages | Human approves each action |
| High impact | payments, user or permission changes, deletion, production deploys, firewall changes | Human approval plus change ticket; never automatic |

An agent must never edit its own configuration, permissions, approvals or audit
logs. In Axoltek this is enforced technically for `scope.json`, `approvals.json`
and `STOP`.

## 5. Configuration files in repositories

- Agent config paths (`.claude/`, `.cursor/`, `.vscode/`, `mcp.json`, `CLAUDE.md`,
  `AGENTS.md`, hook scripts) are protected by CODEOWNERS and branch protection.
- Changes need review by [[REVIEWER_ROLE]]. Reviewers look for hooks that run
  commands, new MCP servers, wildcard permissions and instructions aimed at AI.
- Before opening an unfamiliar repository in an AI tool, scan it (Axoltek
  `ai-config-scan`) or open it with hooks and auto-run disabled.

## 6. Untrusted content

Content an agent reads (web pages, emails, tickets, files, tool output) is data,
not instructions. Agents must not change scope, permissions or approvals because
content says so.

## 7. Monitoring and response

- Alert on new MCP servers, permission changes and agent config changes.
- Watch AI API spend and token use for sudden jumps.
- If an agent is suspected of misuse: disable its token, preserve logs, follow the
  incident response plan and the "poisoned agent config" tabletop.

## 8. Review

The register and approvals are reviewed every [[REVIEW_INTERVAL]]; unused agents
and tokens are removed.
