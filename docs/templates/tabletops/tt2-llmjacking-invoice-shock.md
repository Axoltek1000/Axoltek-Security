# Tabletop 2: LLMJacking invoice shock

| | |
|---|---|
| Organisation | [[ORG_NAME]] |
| Date / facilitator | [[DATE]] / [[FACILITATOR]] |
| Duration | 90 minutes (exercise clock covers 24 hours) |
| Counter-matrix rows | C13, C12 |

## Scenario

A developer committed an AI provider API key to a public repository six days ago
while testing a prototype. Criminals harvested it and are reselling access to
your AI account. Industry reports describe losses of tens of thousands of dollars
per day from this kind of abuse.

## Objectives (measurable)

1. Revoke the key within **[[TARGET_REVOKE_MIN]] minutes** of the first alert.
2. Identify every place the key was used legitimately before revoking (to avoid an outage).
3. Confirm whether any data (prompts, files, fine-tunes) was accessed or exfiltrated.
4. Decide on provider and finance notification within 4 hours.
5. Name the control that would have prevented it (spend caps, secret scanning, key scoping).

## Injects

| Exercise time | Inject | Questions |
|---|---|---|
| T+0:00 | Finance forwards a provider email: "Usage alert: your organisation has exceeded 500% of its usual daily spend." | Who receives billing alerts? Does security? |
| T+0:20 | Provider console shows 2 million tokens per hour from IP ranges in three countries, using models your team never uses. | Which key? Who owns it? Is there a spend cap? |
| T+0:45 | A secret-scanning alert (unread since last week) shows the key in a public repo. | Why was the alert missed? Who triages secret alerts? |
| T+1:15 | The product team says revoking the key will break the customer chatbot. | How do you rotate without an outage? Who decides? |
| T+3:00 | The provider shows the attacker listed your uploaded files and fine-tuned models. | Is this a privacy breach? What data was in the files? Notification clock? |
| T+24:00 | The invoice estimate is [[INVOICE_AMOUNT]]. The provider asks for an incident report to consider a credit. | Who writes it? What evidence do you need? |

## Facilitator notes

- Steer the team to rotate, not just delete the commit: history and forks keep the key.
- Ask whether keys are scoped per project and whether spend caps exist per key.
- Ask whether any process on servers calls AI APIs that is not in the AI register.
- Do not put a real key on the slides.

## Debrief prompts

- Does the secrets policy cover AI provider keys and spend caps?
- Are AI API destinations in the egress allow-list tied to approved hosts?
- Who gets billing anomaly alerts, and are they routed to security?

## Actions template

| # | Action | Owner | Due |
|---|---|---|---|
| 1 | [[ACTION]] | [[OWNER]] | [[DUE]] |
