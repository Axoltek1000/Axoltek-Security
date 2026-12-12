# AI acceptable use policy

| | |
|---|---|
| Organisation | [[ORG_NAME]] |
| Policy owner | [[POLICY_OWNER]] |
| Approved by | [[APPROVER_NAME]], [[APPROVAL_DATE]] |
| Next review | [[REVIEW_DATE]] |
| Version | 1.0 |

> Alignment, not certification. This template helps align with NIST AI RMF GOVERN 1,
> ISO/IEC 42001 A.2 and A.9, NIST CSF 2.0 GV.PO-01 and NZ PSR GOV1. It is not legal advice.

## 1. Purpose

AI tools save time, but they can leak confidential data, give wrong answers with
confidence, and be tricked by text hidden in documents and web pages ("prompt
injection"). This policy sets simple rules so staff can use AI safely.

## 2. Scope

Everyone who works for or with [[ORG_NAME]] (staff, contractors, volunteers) and
every AI tool used for work: chat assistants, coding assistants, AI features inside
email, documents, CRM or other SaaS, browser extensions, and AI agents.

## 3. Approved tools

- Only use AI tools on the approved list: [[APPROVED_AI_TOOLS_LIST_LOCATION]].
- Use the work account for the tool, never a personal account, so that data
  retention and training settings are under company control.
- Ask [[IT_CONTACT]] before trying a new AI tool or browser extension. If in doubt,
  do not install it.

## 4. Data you may and may not put into AI tools

| Data | Approved enterprise tools | Any other AI tool |
|---|---|---|
| Public information | Yes | Yes |
| Internal (not public) | Yes | No |
| Confidential: customer data, personal information, health, financial, contracts | Only tools approved for it in [[DATA_CLASSIFICATION_REF]] | Never |
| Secrets: passwords, API keys, tokens, private keys, recovery codes | Never | Never |

> Guidance: if you hold personal information, check your privacy obligations
> (for example the NZ Privacy Act 2020 IPPs 5, 10 and 11) before approving a tool.

## 5. Using AI output

1. You are responsible for anything you send, publish or deploy, including AI output.
2. Check facts, numbers, legal and security statements before relying on them.
3. Do not run commands or code suggested by AI on production systems without the
   normal review and change process.
4. Label AI-generated content where [[DISCLOSURE_RULE]] requires it.

## 6. Prompt injection and AI agents

- Treat text from websites, emails, documents and tickets as untrusted: it may
  contain hidden instructions for the AI.
- Never let an AI tool approve payments, change access, delete data or send
  external messages without a person checking first.
- AI agents and MCP servers are covered by the AI agent / MCP governance policy.

## 7. Things that are never allowed

- Using AI to impersonate a real person (voice, video, writing) without their consent.
- Using AI to bypass security controls, write malware or attack systems.
- Uploading another organisation's confidential data without permission.

## 8. Reporting

Report suspected misuse, data leakage or strange AI behaviour to
[[SECURITY_CONTACT]] straight away. Reporting a mistake early is always welcome.

## 9. Exceptions and review

Exceptions need written approval from [[POLICY_OWNER]] with an expiry date. This
policy is reviewed every [[REVIEW_INTERVAL]] and after any AI-related incident.
