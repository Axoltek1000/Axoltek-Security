---
name: alerting-and-approved-auto-response
description: >-
  Use to set up, check or explain Axoltek's local alert service for an owned
  engagement: signed alert intake from a SIEM, canary or the Axoltek handheld,
  minimal-content notifications (ntfy, Teams, Slack, webhook, SMTP), single-use
  approval links that need two different named people before any containment package
  is written, and the narrow, opt-in decoy auto-response (disable the touched decoy,
  block an external source for one hour). Defaults are loopback-only, dry run and
  auto-response off.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Alerting and Approved Auto-Response

An alert nobody sees is wasted, and an automatic block that takes down the office gateway
is worse than the attack. This skill sets up a small alert service that tells the right
people quickly, lets two of them approve a response from their phones, and only ever acts
on its own in one narrow, reversible case that a named person switched on.

**Preconditions:** scope passed, the engagement folder exists, and you operate under
`safety-ruleset`. Reading status, verifying the audit log and sending a test notification
are Tier 1. Running the service so it receives alerts is Tier 2 (it listens on the
network and sends messages). Any containment of a real asset is Tier 3 and goes through
`containment-and-dfir`.

## How it works

- **Intake.** SIEM and canary sources sign each request (HMAC with timestamp and nonce);
  the handheld signs with its own device key. Unsigned, replayed, oversized or malformed
  requests are rejected. Rate limits apply.
- **Notifications** carry exactly five fields: engagement short id, severity, event class,
  package id and a link. Host names, user names, IP addresses and decoy values can never
  reach a third-party channel. SMTP always uses STARTTLS.
- **Approvals.** A containment proposal becomes a package with a SHA-256. Each approver
  gets their own single-use link (default 2 hours, never longer than the 4-hour package).
  Opening the link only shows a confirmation page; approving needs the approver's typed
  name and a reason, and three wrong tries burn the link. Two different named people make
  the package APPROVED; the containment gates then decide, and at most an execution
  package is written for a person to dispatch.
- **Two-person rule at start-up.** The service refuses to start if the approvers are not
  two different real people or share a channel.
- **Decoy auto-response (off by default).** Only when a named person enabled it, with
  their name and date, in `scope.json` or `alerting.json`. It can do two things only:
  disable the decoy object named in the deception register (never an account or host
  named in the alert), and block an external source address for 1 hour, renewable once,
  never past 2 hours. Gateways, DNS servers, domain controllers, never-touch hosts,
  approver networks, private and loopback addresses are never blocked. Expired blocks are
  removed and the removal is checked; an unverified removal raises an urgent alert until a
  person confirms it.
- **Audit.** Every event goes into a hash-chained log whose head is anchored in the
  evidence manifest, so edits or deletions are detected.

## Record findings

Record readiness gaps in `engagement/findings/` (`risk-scoring` schema): alerts with no
route to a person, only one approver, approvers sharing a phone or channel, no test
notification in the last exercise. Framework refs: NIST CSF 2.0 DE.AE / RS.CO, CIS Control
17. A notification you saw arrive is confirmed; one assumed to work is `candidate`.

## Guardrails

- Never switch on live execution (`execution.live`) or decoy auto-response yourself. Both
  need a named person's decision, recorded with their name and date.
- Never invent approver names, and never let one person hold both approver slots.
- Secrets (SIEM HMAC secrets, ntfy tokens, webhook URLs, the device key) stay in
  environment variables named by `*Env` keys or in the gitignored engagement folder. Never
  ask the user to paste them into chat, and never repeat a device key the tool printed.
- Bind to loopback unless the user explicitly needs a LAN bind and has set
  `service.allowNonLoopbackBind` to true.
- Pair with `deception-and-canary-tokens` (what the decoys are) and `containment-and-dfir`
  (what an approved package does).

## Run it with Axoltek

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on Linux/macOS) and
open the **Alerts and approvals** panel (`dev28.alert_title`, help id `rf.alerting`) in the
**Wi-Fi, network & radio tools** card (`dev28.card_title`, help id `rf.v28`).

1. Press **Refresh** (`dev28.refresh`). The panel shows whether the service runs, its
   address, linked devices, approvers, and dry run or live.
2. The platform never starts the service for you. Copy the start command the panel shows
   (**Copy**, `dev28.copy`) and run it in a terminal.
3. With the handheld paired over USB, **Link device to alert service**
   (`dev28.alert_link`) creates the device key and hands it to the device over the cable.
   **Send test event** (`dev28.alert_test`) checks the path end to end.
4. **Containment requests waiting for two approvers** (`dev28.alert_pending`) lists open
   packages. Approval links are never shown here; they go only to each approver's phone.
5. **Automatic response when a decoy is touched** (`dev28.alert_decoy`) is read only.

**CLI.** First copy `data/alerting/alerting.template.json` to `engagement/alerting.json`
and replace every `REPLACE` value with real names and long random topics. Then, from the
`tools` folder:

| Task | Command |
|---|---|
| Check configuration, opt-ins, blocks and packages | `python -m axoltek.alerting status --engagement ../engagement` |
| Send a test notification to every (or one) channel | `python -m axoltek.alerting test-notify --engagement ../engagement --channel ntfy-approver-1` |
| Start the service (loopback by default) | `python -m axoltek.alerting serve --engagement ../engagement` |
| LAN bind (also needs the config opt-in) | add `--bind <address> --port 8711` |
| Remove expired blocks now | `python -m axoltek.alerting sweep --engagement ../engagement` |
| Verify the audit log | `python -m axoltek.alerting verify --engagement ../engagement` |
| A person confirms an unverified block removal | `python -m axoltek.alerting confirm-removal --engagement ../engagement --block-id <id> --by "<full name>" --note "<what you checked>"` |
| Create a device key without the GUI | `python -m axoltek.alerting provision-device --engagement ../engagement --label handheld` |

`provision-device` prints the key once. Prefer the GUI button, which hands the key to the
device directly. If you use the command, the user passes the key to the device over the
paired serial link; it must not be pasted into chat or saved anywhere else.

**Where things land.** `engagement/alerting.json` (configuration and device keys,
gitignored), `engagement/alerts/packages/<PKG-ID>.json`,
`engagement/alerts/approvals/tokens.json` (only hashes of the links),
`engagement/alerts/state/blocks.json`, `engagement/alerts/audit.jsonl`, and audit anchors in
`engagement/evidence/evidence-manifest.jsonl`.

**Tier.** Tier 1 for `status`, `verify` and `test-notify`. Tier 2 to run the service.
Tier 3, with two named approvers, for anything that contains a real asset. Decoy
auto-response is the only automatic action, and only after a named person's opt-in.

**How to verify.** `status` shows `execution_live: false` and `decoy_auto_response: false`
unless someone deliberately changed them, with the reasons listed. `serve` exits with code 2
and explains why if the two-person rule is broken. `verify` returns `"ok": true`.
`test-notify` returns `ok` for each channel and the approvers confirm the message arrived.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
