# Tabletop 1: machine-speed agentic intrusion (4-hour clock)

| | |
|---|---|
| Organisation | [[ORG_NAME]] |
| Date / facilitator | [[DATE]] / [[FACILITATOR]] |
| Duration | 120 minutes (exercise clock covers 4 hours) |
| Counter-matrix rows | C01, C02, C08, C09, C16 |

## Scenario

An attacker uses an autonomous AI agent framework. Public reporting describes such
tools moving from initial access to deep access in 15 minutes to 4 hours, firing
dozens of actions within seconds. Your organisation has an internet-facing
[[EDGE_PRODUCT]] (VPN or firewall) that is one patch behind.

## Objectives (measurable)

1. Detect the intrusion within **[[TARGET_DETECT_MIN]] minutes** of the first
   malicious authentication (exercise clock).
2. Make a two-person containment decision within **30 minutes** of detection.
3. Contain the compromised identity and host before the attacker reaches Tier 0
   (inject 4).
4. Identify at least three telemetry sources you relied on and confirm they exist today.
5. Agree who may approve emergency containment out of hours, by name.

## Injects

| Exercise time | Inject | Questions for the team |
|---|---|---|
| T+0:00 | The edge device logs a successful admin login from a hosting-provider IP at 02:14. No alert fires. | Would anyone see this tonight? Which log holds it? Who is on call? |
| T+0:12 | EDR on a file server reports `whoami /all`, `nltest /dclist`, and an LDAP query burst returning 110,000 objects in 40 seconds. | Is this enough to wake someone? What decides severity? |
| T+0:25 | Kerberos service-ticket requests spike for 60 service accounts (Kerberoasting pattern). | What can you contain now without breaking the business? Who approves? |
| T+0:50 | A new account `svc-backup2` is added to Domain Admins. | This is Tier 0. What is your next action and who must agree? |
| T+1:30 | A Linux jump host starts sending data to a `webhook`-style URL; a cloud console shows a new access key for an admin user. | How do you cut egress without isolating DCs or backups? |
| T+2:30 | Ransom note text appears on two test servers. The attacker's tool is still running. | Recovery or containment first? What tells you backups are clean? |
| T+4:00 | Management asks: "How did a patch we had for 3 days allow this?" | What is the patch SLA for edge devices? Who accepts the risk if missed? |

## Facilitator notes

- Push for named people, not "IT will do it".
- If the team wants to isolate a domain controller, ask how they would do it safely
  and who approves (never-isolate list; Tier 3 with two approvers).
- Ask whether they could tell AI-driven activity from human activity: the useful
  answer is "it does not matter; tempo matters". Look for burst and velocity detections.
- Record the times. The difference between attacker time-to-Tier-0 (~50 minutes
  here) and your time-to-contain is the key output.

## Debrief prompts

- Which detections would have fired? (Telemetry prerequisite checks in Axoltek D-0.)
- Do we have pre-approved containment runbooks (disable account, revoke sessions,
  disable key, isolate endpoint)?
- What would we change in the vulnerability SLA policy for edge devices?

## Actions template

| # | Action | Owner | Due |
|---|---|---|---|
| 1 | [[ACTION]] | [[OWNER]] | [[DUE]] |
