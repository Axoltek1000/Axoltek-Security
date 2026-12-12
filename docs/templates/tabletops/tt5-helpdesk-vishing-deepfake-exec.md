# Tabletop 5: help-desk vishing with a deepfake executive

| | |
|---|---|
| Organisation | [[ORG_NAME]] |
| Date / facilitator | [[DATE]] / [[FACILITATOR]] |
| Duration | 90 minutes (exercise clock covers 2 hours) |
| Counter-matrix rows | C15, C06 |

## Scenario

Government advisories (for example CCCS AL26-028) describe attackers phoning help
desks while impersonating staff, sometimes with AI-cloned voices or video, to get
password and MFA resets. Here a caller sounding exactly like [[EXEC_TITLE]] calls the
help desk from "the airport" asking for an urgent MFA reset before a board meeting.

## Objectives (measurable)

1. The help desk follows the identity-verification procedure without exception,
   even under executive pressure (score 2 only if no reset happens before verification).
2. The suspicious call is reported to security within **15 minutes**.
3. Security checks for other calls or resets in the last 7 days within **1 hour**.
4. The real executive is contacted through a known channel (callback protocol).

## Injects

| Exercise time | Inject | Questions |
|---|---|---|
| T+0:00 | Caller: "It's [[EXEC_NAME]]. My phone died, I'm about to board, reset my MFA to this new number now." The voice matches. | What does the procedure require? Who can the agent escalate to? |
| T+0:05 | Caller becomes angry and says the CEO approved it. A follow-up Teams video call shows the executive's face. | Is video proof of identity? What is the callback rule? |
| T+0:15 | An agent on another shift reset a manager's MFA yesterday after a similar call. | How do you find all resets? What do you do with that account now? |
| T+0:40 | Sign-in logs show the manager's account signed in from a new device, read mail and created an inbox rule forwarding invoices. | Containment steps? Who approves revoking sessions? |
| T+1:30 | A supplier receives a payment-change email from the manager's mailbox. | Who contacts the supplier? What do you tell finance? |
| T+2:00 | Media enquiry: "We hear executives were deepfaked." | Holding statement? Who speaks? |

## Facilitator notes

- Praise agents who refuse politely and escalate; pressure is the attack.
- Use `../comms/helpdesk-identity-verification.md` and
  `../comms/deepfake-callback-protocol.md` as the reference answers.
- Ask whether executives have pre-registered a verification phrase or a FIDO2 key.

## Debrief prompts

- Are MFA resets for privileged and executive accounts restricted to in-person or
  verified-manager processes?
- Does the help desk have authority to say no to executives?
- Are MFA-method changes alerted to security?

## Actions template

| # | Action | Owner | Due |
|---|---|---|---|
| 1 | [[ACTION]] | [[OWNER]] | [[DUE]] |
