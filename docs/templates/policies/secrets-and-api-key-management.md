# Secrets and API key management policy

| | |
|---|---|
| Organisation | [[ORG_NAME]] |
| Policy owner | [[POLICY_OWNER]] |
| Approved by | [[APPROVER_NAME]], [[APPROVAL_DATE]] |
| Next review | [[REVIEW_DATE]] |

> Alignment, not certification. Helps align with NIST CSF 2.0 PR.AA-01 and PR.DS-01,
> CIS Controls v8 (3, 5, 16), ISO/IEC 27001 A.5.17 and A.8.24, OWASP LLM02 and LLM10:2025,
> NZISM access-control chapters.

## 1. Purpose

Leaked keys are one of the fastest ways in. Criminals scan public code for cloud
and AI provider keys within minutes and run up large bills ("LLMJacking").
This policy keeps secrets out of code and limits the damage when one leaks.

## 2. What counts as a secret

Passwords, API keys (including OpenAI, Anthropic, Google, Azure OpenAI, AWS Bedrock
and other LLM providers), tokens, private keys, certificates with keys, connection
strings, webhook URLs with tokens, recovery codes and session cookies.

## 3. Rules

1. **Store** secrets only in [[SECRETS_VAULT]] (for example a cloud key vault or a
   password manager). Never in code, tickets, chat, email, spreadsheets or AI prompts.
2. **Scope** every key to the minimum permissions, one purpose and one environment.
3. **Expire** keys: maximum lifetime [[MAX_KEY_LIFETIME_DAYS]] days; prefer
   short-lived credentials (workload identity, OIDC federation) over static keys.
4. **Cap spend** on every paid API key: a hard budget limit and an alert at
   [[SPEND_ALERT_PERCENT]]% of the expected daily spend.
5. **Scan** repositories, CI logs and container images for secrets on every commit
   (pre-commit hook plus CI). Scanning tools must not test keys against the
   provider by default; live verification needs a Tier-2 approval.
6. **Name honestly.** Tokens are named after their real owner and purpose; a token
   named to look like a platform service (for example "copilot-sync") is a red flag.
7. **No sharing.** Each person and service has its own credential.

## 4. When a secret leaks

| Step | Who | Deadline |
|---|---|---|
| Revoke or rotate the secret | Secret owner | Within [[LEAK_ROTATE_HOURS]] hours of discovery |
| Check provider logs and billing for misuse | Secret owner + security | Same day |
| Remove it from history (and treat it as compromised anyway) | Repository owner | Within 2 working days |
| Record the incident | Security | Same day |

Removing a secret from git history is not enough on its own: always revoke it.

## 5. Exceptions

Written approval from [[POLICY_OWNER]], with an expiry date and compensating controls.
