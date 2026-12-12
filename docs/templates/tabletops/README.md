# Tabletop exercises for AI-era attacks: facilitator guide

Six discussion-based exercises (AI-adversary roadmap G-2). They test people,
decisions and procedures, not systems: **nothing in a tabletop touches a live
system**. If you want technical validation afterwards, use the benign,
ATT&CK-mapped emulation in the purple-team skills under the normal tier approvals.

> Alignment, not certification. Running these exercises supports NIST CSF 2.0
> RS.MA-01 and GV.RM-01, NZ PSR GOV6 and GOV7, ISO/IEC 27001 A.5.24-A.5.27 and
> Essential Eight incident-readiness expectations. It does not certify anything.

| # | File | Theme | Clock |
|---|---|---|---|
| 1 | `tt1-machine-speed-agentic-intrusion.md` | An AI agent goes from internet foothold to domain admin | 4 hours |
| 2 | `tt2-llmjacking-invoice-shock.md` | A leaked AI API key runs up a huge bill | 24 hours |
| 3 | `tt3-poisoned-agent-config.md` | A malicious hook in a shared repo's agent config | 8 hours |
| 4 | `tt4-edge-nday-4-days.md` | Edge device exploited 4 days after a patch | 96 hours |
| 5 | `tt5-helpdesk-vishing-deepfake-exec.md` | Deepfake "executive" talks the help desk into an MFA reset | 2 hours |
| 6 | `tt6-backup-server-prepositioning.md` | Attackers sit on the backup server before ransomware | 72 hours |

## Roles (RACI used in every scenario)

| Role | Who (fill in) | Typical responsibility |
|---|---|---|
| Incident commander (IC) | [[IC_NAME]] | **A**ccountable for decisions and the timeline |
| Security lead / SOC | [[SEC_LEAD]] | **R**esponsible for triage, containment proposals |
| IT operations | [[IT_OPS]] | **R**esponsible for executing approved changes |
| Second approver for containment | [[APPROVER_2]] | **R**esponsible: containment needs two distinct approvers |
| Executive sponsor / CISO | [[CISO_NAME]] | **A**ccountable for business-impacting decisions; **C**onsulted on comms |
| Legal / privacy | [[LEGAL]] | **C**onsulted on notification duties |
| Communications | [[COMMS]] | **R**esponsible for staff/customer/media messages |
| MSP / vendors | [[VENDORS]] | **C**onsulted / **I**nformed |
| Scribe | [[SCRIBE]] | Records times and decisions |
| Facilitator | [[FACILITATOR]] | Runs injects; does not play a role |

## Running an exercise (90 to 150 minutes)

1. **Before (1 week):** pick a scenario, fill in the placeholders, confirm attendees,
   print the inject cards, agree the "no-fault" rule.
2. **Brief (10 min):** objectives, rules, roles, the scenario clock (exercise time runs
   faster than real time: each inject states its exercise time).
3. **Play (60 to 100 min):** read one inject at a time. Ask the listed questions. The
   scribe records the exercise time at which each decision was made.
4. **Hot debrief (20 min):** what went well, what slowed us down, what we did not know.
5. **After (2 weeks):** write up actions with owners and dates; update runbooks, the
   contact list and the policies in `../policies/`.

## Measuring the objectives

Each scenario lists measurable objectives. Score each one:

| Score | Meaning |
|---|---|
| 2 | Met within the target time with the right people |
| 1 | Met late, or only after facilitator prompting |
| 0 | Not met, or the team did not know how |

Record **time to detect**, **time to decide on containment** and **time to contain**
(exercise clock) for every scenario. Compare them with the attacker tempo stated in
the scenario: the gap is the headline finding for the board.

## Ground rules that apply to every scenario

- Containment actions (disable accounts, isolate hosts, block egress) need two
  distinct approvers. Domain controllers, backup servers, hypervisors and OT are
  never isolated automatically.
- AI output (from Axoltek or any other tool) is advice, never an instruction. It
  does not approve, contain or close anything.
- Do not use real customer data or real secrets in exercise material.
