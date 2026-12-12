# Axoltek admin pack: policies, tabletops and communications

This folder holds fill-in templates for the governance side of defending against
AI-assisted and agentic attackers (AI-adversary roadmap G-1 to G-5). They are
written in plain language so a small office can use them as-is and a regulated
organisation can adapt them to its own policy framework.

> **Alignment, not certification.** Each template lists the controls it helps you
> align with (NIST CSF 2.0, NZISM / NZ PSR, Essential Eight, ISO/IEC 27001 and
> 42001, NIST AI RMF, OWASP LLM / Agentic). Using a template does not make you
> compliant with, or certified against, any standard. Have your own legal,
> privacy and HR advisers review anything you adopt.

## How to fill in a template

1. Copy the file into your own document system. Do not edit it in the toolkit.
2. Replace every `[[PLACEHOLDER]]` (for example `[[ORG_NAME]]`, `[[CISO_NAME]]`).
   A quick check: search the copy for `[[` before you publish it.
3. Delete guidance lines that start with `> Guidance:` once you have acted on them.
4. Set an owner and a review date. Review at least yearly and after any incident.

Your org profile (`data/org-profiles.json`) suggests which templates to start with:
home and small-office profiles start with the AI acceptable use, secrets and
deepfake callback documents; SMB and larger profiles use the whole pack.

## Contents

### Policies (`policies/`) - G-1

| File | Use it to |
|---|---|
| `ai-acceptable-use.md` | Set rules for staff use of AI chat, copilots and AI features in SaaS. |
| `ai-agent-mcp-governance.md` | Approve AI agents and MCP servers, limit tool permissions, require a human for write actions. |
| `secrets-and-api-key-management.md` | Keep API keys (including LLM provider keys) out of code, rotate them, cap spend. |
| `privileged-access.md` | Privileged access workstations (PAW), phishing-resistant MFA (FIDO2), just-in-time admin. |
| `egress-policy.md` | Deny-by-default outbound traffic for servers; approved AI API destinations. |
| `vulnerability-sla-policy.md` | Patch deadlines in hours for KEV and internet-facing systems. |
| `poc-handling-policy.md` | Never run unverified public proof-of-concept exploit code. |
| `msp-rmm-third-party-access.md` | Control MSP, RMM and vendor remote access. |
| `vulnerability-disclosure-policy.md` | Tell researchers how to report issues to you. |
| `security.txt.sample` | A sample RFC 9116 `security.txt` file for `/.well-known/`. |

### Tabletop exercises (`tabletops/`) - G-2

Start with `tabletops/README.md` (facilitator guide, roles, scoring). Six scenarios:
machine-speed agentic intrusion (4-hour clock), LLMJacking invoice shock, poisoned
agent config in an internal repo, edge n-day exploited 4 days after disclosure,
help-desk vishing with a deepfake executive, and backup-server pre-positioning.

### Communications and procedures (`comms/`) - G-3 and G-5

| File | Use it to |
|---|---|
| `staff-notification.md` | Tell staff what happened and what to do. |
| `customer-notification.md` | Tell affected customers. |
| `regulator-notification.md` | Structure a notification to a regulator (privacy, sector). |
| `board-briefing.md` | Brief the board in one page. |
| `media-holding-statement.md` | A short public statement while facts are confirmed. |
| `deepfake-callback-protocol.md` | Verify unusual requests by calling back on a known number. |
| `helpdesk-identity-verification.md` | Verify callers before password resets or MFA changes. |
| `clickfix-endpoint-controls-checklist.md` | Block "paste this into Run / PowerShell" lures. |

Breach-notification clocks (NZ Privacy Act, AU NDB, GDPR) are kept with the
incident-response templates; see `nz_privacy_act_breach_procedure.md` and the
breach templates added by the response work package.
