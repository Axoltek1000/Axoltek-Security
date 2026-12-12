---
name: deception-and-canary-tokens
description: >-
  Use to plan, track and retire honeytokens and decoys in an owned environment (canary
  cloud keys, honey SPNs, decoy Tier-0 accounts, canary files, canary database rows,
  decoy URLs) so that an intruder touching them raises an alert, and to prove the alert
  actually fires. Every token has a named owner and approver, an alert route and a hard
  expiry; deployment is Tier 3. Axoltek writes reviewed plans and a register; people
  deploy and remove the decoys.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Deception and Canary Tokens

A decoy that nobody legitimate ever uses is one of the cheapest, most reliable alarms
there is: if it is touched, something is wrong. Decoys are also easy to forget, and a
forgotten fake admin account is a real risk. This skill keeps each decoy on a short leash:
planned with an owner, approved, verified to alert, and removed on time with proof.

**Preconditions:** scope passed, decoy locations named in `engagement/scope.md`, and you
operate under `safety-ruleset`. Planning, reading the register and sweeping for expiry are
Tier 1 (files only). Deploying a decoy into a real directory, cloud account, database or
file share changes the environment, so it is Tier 3: `scope.tier3Governance` enabled and a
dual-signed approval (two different named people) for the task.

## Token types

| Type | What it is | Alert you should see |
|---|---|---|
| `canary_cloud_key` | an access key with a deny-all boundary (AWS or Azure) | any use of the key in CloudTrail / sign-in logs |
| `honey_spn` | a service account with an SPN nobody uses | a Kerberos ticket request for it (event 4769) |
| `decoy_tier0_account` | a fake privileged-looking account that is denied every kind of logon | any lookup or logon attempt |
| `canary_file` | a tempting file with only a marker inside | a read audit event (4663 on Windows) |
| `canary_db_row` | a fake record in a real table | any query that returns it |
| `decoy_url` | a path nobody links to | any request for it |

Parameters are checked against strict patterns before they go into a plan, so a hostile
value cannot smuggle in extra commands. Locations on public hosting (public repositories,
paste sites, package indexes) are refused.

## Lifecycle

1. **Plan:** type, parameters, owner, approver, alert route, lifetime (default 90 days,
   hard cap 180 days). Axoltek writes a plan with deploy, monitor, verify, retire and
   retire-verify steps for a human to review.
2. **Deploy (Tier 3):** a person runs the deploy steps, then records it. Recording is
   refused without Tier-3 governance and a valid dual-signed approval.
3. **Verify:** trigger the decoy safely, as the plan describes, and record the alert as
   evidence. A decoy that did not alert is a finding about detection, not a success.
4. **Sweep:** anything past its expiry is flagged `expired` with loud warnings. Expiry can
   never be extended in place; expired decoys cannot be deployed or verified again.
5. **Retire:** a person runs the retire steps, then confirms with evidence that the object
   no longer exists.

Secrets (canary key material, honey-SPN passwords) are created on the operator's own
machine when they run the plan, and are never written to the plan or the register. Never
ask the user to paste them into chat.

## Record findings

Record in `engagement/findings/` (`risk-scoring` schema): decoys that did not alert
(detection gap), decoys past expiry still present, and decoys with no owner. Framework refs:
MITRE D3FEND decoy techniques, NIST CSF 2.0 DE.CM, CIS Control 13. An alert you saw fire is
confirmed; "the SIEM should catch it" is `candidate`.

## Guardrails

- Never deploy a decoy without the Tier-3 approval, and never into a location the scope
  does not cover. Never use a real person's account as a decoy.
- Every decoy has an expiry, an owner and a retire step. Run the sweep at each check-in.
- Decoys must not grant real access. A canary key gets a deny-all boundary; a decoy
  account is denied every kind of logon through the Tier-0 group policy.
- Automatic response when a decoy is touched is off unless a named person switched it on
  (see `alerting-and-approved-auto-response`).
- Pair with `detection-and-logging-coverage` (does the alert reach a human?) and
  `incident-response-readiness`.

## Run it with Axoltek

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on Linux/macOS).

- Tier 3 canary tasks (for example the identity, cloud, database and web canaries) are
  chosen in **02 · Execution Tier & Governance** (`gui.card_tier`, help id `tier.tier3`),
  which asks for the two-person approval. When such a task runs, Axoltek only plans the
  matching honeytoken; it never deploys it.
- The **LAN Tripwire (network canary)** panel (`dev28.trip_title`, help id `rf.tripwire`)
  in the **Wi-Fi, network & radio tools** card (`dev28.card_title`, help id `rf.v28`) arms
  decoy ports on the paired Axoltek handheld. It only listens and records who connects.
- **Automatic response when a decoy is touched** is shown read-only in the **Alerts and
  approvals** panel (`dev28.alert_title`, help id `rf.alerting`).

There is no register card yet; use the CLI.

**CLI.** Run from the `tools` folder. Note that `--engagement` comes **before** the command:

| Task | Command |
|---|---|
| Plan a token | `python -m axoltek.deception --engagement ../engagement plan --type canary_file --params "{\"os\": \"linux\", \"path\": \"/srv/finance/old-credentials.txt\"}" --owner "<owner full name>" --approver "<approver full name>" --alert-route "siem:soc" --days 60` |
| Record that a person deployed it (Tier 3) | `python -m axoltek.deception --engagement ../engagement deployed --id DC-XXXXXXXX --by "<name>" --task T3-IAM-CANARY-01` |
| Record that the alert fired | `python -m axoltek.deception --engagement ../engagement verify --id DC-XXXXXXXX --evidence alert-evidence.json --by "<name>"` |
| Find expired tokens | `python -m axoltek.deception --engagement ../engagement sweep` |
| Start retirement, then confirm it is gone | `... retire --id DC-XXXXXXXX --by "<name>"`, then `... confirm-retired --id DC-XXXXXXXX --evidence gone-evidence.json --by "<name>"` |
| Show the register | `python -m axoltek.deception --engagement ../engagement status` |
| Summarise the token behind a Tier 3 task | `python -m axoltek.deception --engagement ../engagement task-hook --task T3-CLOUD-CANARY-01` |

Types: `canary_cloud_key`, `honey_spn`, `decoy_tier0_account`, `canary_file`,
`canary_db_row`, `decoy_url`. In `--params`, Windows paths need doubled backslashes inside
JSON. Evidence files are small JSON objects you write (what you did, when, what you saw).
Exit code 3 means a lifecycle step was refused; the reason is in the output.

**Where things land.** `engagement/deception/deception-register.json` (every token and its
history), `engagement/deception/plans/<id>.md` and `.json` (the reviewed steps), and
`engagement/deception/engagement-canary.json` (the engagement's own canary value).

**Tier.** Tier 1 to plan, sweep and read. Tier 3, with a dual-signed approval, to deploy.

**How to verify.** `status` shows each token as `planned`, `deployed`, `verified`,
`verification_failed`, `expired`, `retire_pending` or `retired`. At the end of the
engagement every token must be `retired`, and `sweep` must report no warnings.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
