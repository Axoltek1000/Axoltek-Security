<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Changelog

All notable user-facing changes to the Axoltek platform and to its support for the Axoltek
handheld device. The device firmware is proprietary and unpublished; it is not part of this
repository and is not covered by the repository's licence. This page lists what the platform
does with each device release, in user terms.

## Unreleased

### Linux and macOS fixes, and CI
- Linux and macOS: making the signing key in the key ceremony works again, the Windows private key is
  limited to your own account only, Windows file-share and drive paths (for example `\\server\share` or
  `C:\Shares`) are no longer mistaken for folders inside the Axoltek folder, evidence recorded on Windows
  checks as intact on Linux and macOS, and the macOS installer writes its tool launchers again.
- Features that exist only on Windows (the Windows task for "Run while I'm away", and live mode, which needs the
  Windows vault in this version) say so clearly on other systems. The end-to-end GUI tests check this instead of
  failing.
- CI: the checkout step is updated (v7.0.1, pinned by commit), so every job runs again. The test runs on Windows,
  Linux and macOS no longer depend on Windows-only behaviour or on the runner's folder or account name. The
  headless-browser war-room check runs in the war-room CI job, where Chrome is set up, and browser start-up
  failures now show the browser's own error output. Test GUIs on Linux keep their state inside the test sandbox.
- CI runs the full local test cycle on every pull request, including pull requests from forks, and every check
  now blocks a merge: the end-to-end GUI test in all 10 languages on Linux (with the CJK fonts installed, so the
  layout checks run too) and in English on Windows (including the Windows-only flows, all against simulated
  hosts and fakes), the war-room layout test, a rebuild of the sample report with its privacy scan, and the leak
  gate. When a check fails, its logs (and, for the war room, screenshots) are attached to the run for 14 days.
- War room: each decision card now shows its countdown at the very top, above the title, so a long title
  (for example in German, or with wider fonts on Linux) can no longer push the countdown out of view.
- CI safety checks for contributions: a new workflow checks that every CI workflow stays safe (pinned actions,
  read-only permissions, no `pull_request_target`, no secrets, timeouts), reviews new dependencies for known
  vulnerabilities and licences that do not fit Apache-2.0, and runs CodeQL code scanning. The pull request
  template and `CONTRIBUTING.md` explain what CI checks and what a maintainer still reviews by hand.
- Security: the CI audit tools now use filelock 4.5.1 (was 4.2.12, hash-locked), which fixes the filelock
  advisories reported by Dependabot. pip-audit finds no known vulnerabilities in any of the three hash-locked
  requirement files.
- Supply chain: Dependabot version updates now wait 7 days after a release (14 for major versions) before
  proposing it, group minor and patch bumps into one weekly pull request per area, and also cover the CI
  tooling in `tools/ci`. Security updates still arrive immediately. Nothing merges automatically.
- Licensing wording: the README (all 10 languages), `NOTICE`, `TRADEMARKS.md`, `docs/LEGAL.md` and the app's About
  window now say plainly that the Axoltek name, logo and mascot are **reserved** trademarks of Axoltek and that
  the Apache License grants no right to use them (section 6); brand media are "Reserved (all rights reserved)".
  The licence terms themselves are unchanged.

### Reports: richer visuals and easier navigation
- The posture report has a **Contents** list (sticky sidebar on wide screens, collapsible list on narrow ones,
  numbered contents page in print / PDF) and a **Back to top** link after every section. Contents links open the
  right tab.
- New visuals, all drawn inside the file as inline SVG (offline, no external scripts, same strict CSP): key-figure
  tiles and a severity donut ("At a glance"), an attack-path diagram (entry point to crown jewels), an
  internet-facing exposure world map with a per-country table (only when exposure was located), a maturity by
  framework heatmap next to the radar and alignment table, findings-by-asset bars in the findings register, a
  remediation roadmap (Now / 30 / 90 / later days) and a defence-flow diagram (AI-attacker capability to defence
  layer).
- The remediation plan opens with the tiles, donut and roadmap; the board, IT-admin, auditor, regulator and insurer
  versions show the visuals that suit their reader.
- Printing keeps figures whole and adds hatch / dot patterns to severity colours, so black-and-white printouts stay
  readable. Every new label is translated into all 10 report languages. Risk score and heatmap are indicative
  alignment aids, not a certification.
- A **sample report** built only from the made-up sample engagement is in `docs/samples/` (HTML, A4 PDF, light
  and dark previews) and linked from every README. Without a located vantage point the call-home map no longer
  assumes one: it shows destinations only and says so. External exposure (`assets/external-exposure.json`:
  public services and cloud regions) now feeds the exposure map. Printed reports wrap wide tables and code instead
  of cutting them at the page edge. Maintainers rebuild the sample with `tools/Build-SampleReport.ps1`
  (reproducible, frozen clock, privacy scan); the release gate accepts a PDF only under `docs/samples/`, after
  inflating and scanning it and refusing scripts, actions, attachments and forms.

### Licence
- Axoltek is now licensed under the **Apache License 2.0** (`Apache-2.0`) instead of the PolyForm Noncommercial
  License 1.0.0. You may use it at home, at work, in a business or for clients, change it and share it, as long as
  you keep the licence and the `NOTICE` file. `LICENSE` holds the unmodified Apache License 2.0 text.
- The separate commercial licence is retired and `COMMERCIAL-LICENSE.md` has been removed: commercial use no longer
  needs one. Enterprise, support and partnership questions go to `licensing@axoltek.net` (see `SUPPORT.md`).
- Contributions use a light Contributor License Agreement (`CLA.md` version 2.0): contributors keep their copyright,
  and Axoltek may offer future releases under other terms. Code already released under Apache-2.0 stays Apache-2.0.
  DCO sign-off is still required.
- New `DISCLAIMER.md`: Axoltek is a pre-release community edition, not yet used in production or commercially and
  without an independent security audit, provided "as is". It lists the known limitations.
- Unchanged: the Axoltek name, logo and mascot are trademarks (`TRADEMARKS.md`; a modified version that is distributed or published needs its own name), the
  brand media stay all rights reserved, the Code of Conduct stays CC BY 4.0, third-party material keeps its own
  licence, and the device firmware stays proprietary and outside this repository. The AI model licence checks are
  unchanged: they are about each model maker's licence, not Axoltek's.

### AI model licences (legal review D8 follow-up)
- Every AI model in Axoltek's list now records its maker's licence, whether it may be used at work, and a one-line
  plain note. All built-in AI policies refuse models whose licence is non-commercial or research-only (Cohere
  Command A, Mistral Large 2), and the model suggestions never offer one.
- That refusal now also covers other names for the same model: `command-a`, `mistral-large:latest`, longer
  download tags, `registry.ollama.ai/...` and `hf.co/...` names, and the renamed HuggingFace organisation. Other
  well-known non-commercial models that are not in Axoltek's list (Cohere Command R, R+, R7B and Aya; Codestral
  22B) are refused too, under every policy.
- The Workbench model slots now show the same licence information as the setup wizard: the maker's licence (or
  "not recorded", never a made-up label), the plain note about use at work, and any licence condition.
- Licence conditions are shown in your own language, in all ten languages, next to the model: for example, Llama 4
  says it is not licensed to people living in the EU or to companies whose main office is there.
- The pre-release privacy check now reads videos like images: it checks the video's embedded details (title,
  comments, author, recorded location) instead of the compressed picture data, and refuses a video file it cannot
  read.

### Live war room on desktop and phone (Milestone 3, Waves D + E)
- The Defence tab lists open incidents; "Open war room" shows, in one place, what is happening, which accounts or
  devices are at risk, notes from the other approver and each decision card. A card starts with the time left,
  then explains the step in everyday words with an everyday comparison, what Go does, the risk of going and of
  waiting, why it is recommended and how to undo it.
- Approver A gives Go or No-Go on the card with the code from their own phone. "Send war-room link to a phone"
  sends the second approver a link to their own alert channel only; it works only on their enrolled phone and is
  never shown on the desktop. The phone page is the same card in a small-screen layout (Now, Talk, Timeline).
- The war room updates live and resumes after a dropped connection without missing or repeating anything. A
  record changed outside Axoltek stops the updates and says so.
- The AI helper explains cards and answers questions for both people, marked "may be wrong; check the evidence".
  It never approves or runs anything, and its text is shown as plain text only.
- New "Axoltek's own safety check" card (how Axoltek itself is set up on this computer) and "Warning checks"
  card (what the warning checks look for, when they last ran, their sensitivity and the remote-control tools you
  approve).
- The layout is checked at 11 screen sizes from 320 px phones to 1920 px desktops, in light and dark, in English,
  German and Japanese (`tools/tests/test-warroom-responsive.mjs`), and the GUI end-to-end test has a new war-room
  scenario (S21). All new text is in the ten GUI languages with five-part (i) help.
- Nine live warning checks (D1-D9): risky sign-in followed by a new inbox rule, token replay, device-code phishing,
  MFA reset from a new device, a new credential on an app registration, an unapproved remote-control tool, a
  vulnerable driver being loaded, cloud ransom precursors and an unusual VPN session. Each one opens an incident and
  proposes one fixed plan; the plan goes to the war room and still needs two people on two enrolled phones before
  anything runs. Techniques are mapped to MITRE ATT&CK Enterprise v20.
- `scope.json` and finding files are now checked against `data/scope.schema.json` and `data/findings.schema.json`
  while Axoltek runs. A scope file that breaks the schema stops every action (fail closed); a finding file that breaks
  it is left out of the report, and the report says how many were left out. The findings schema now also accepts the
  status words the finding template names (`candidate`, `validated`, `false-positive`, `risk-accepted`) and the
  lower-case ids the handheld writer uses.
- When Axoltek's own safety check cannot check something (for example where the control panel listens), the card
  says so in plain words ("Could not check ...") instead of showing a missing text, in all ten languages.

### Active defence panels (Milestone 2, Wave C)
- New Defence console panels: defence connectors and their encrypted vault, what active defence may do
  (scope permissions), live mode with a readiness checklist and timings, approvers with their own enrolled
  phones (QR code drawn on this computer, nothing loaded from the internet), the war room, containment plans,
  what happened (a timeline per step) with "Prepare undo", and the counter-move watch with active blocks.
- Dry run is the default. Live mode is a per-engagement switch: it needs your full name, the word LIVE typed
  exactly, a confirmation and the usage agreement, and it is recorded. Turning it off works at once and never
  needs the agreement.
- Version 1.0 has no unattended execution: every live step needs two different named people approving with a
  code from their own enrolled device (device-bound approval). The AI never approves. Undo is a new plan that
  needs the same two approvals.
- Connector secrets are sent once to the encrypted vault on this computer and are never shown again, logged or
  returned. Changing the active defence scope, removing a device or Emergency Stop closes every open war room.
- All new text is translated into the nine other languages, with five-part (i) help for each panel.

### Active defence: live containment works end to end (Milestone 2, Wave C)
- Enrolling an approver's phone now sends the enrolment link only to that approver's own phone app; the desktop
  shows just the 6-digit pairing code, so nobody at the computer can enrol a phone in someone else's name. A
  waiting plan has a "Send phone link to the second approver" button, a live card in Needs your OK points to the
  War room instead of offering a plain Approve, and plans are named after the kind of alert.
- Live containment plans now run from the Defence console: a fixed playbook turns a matching alert into a plan,
  two different approvers join the war room and approve on two enrolled phones (desktop approval with the phone's
  code, phone approval through the co-sign link), and "Run approved plan" carries it out step by step. Each step
  is checked again before it runs (war room, STOP, live mode, scope, connector address), then verified by
  reading the result back; "What happened" shows every check. In dry run the same plan makes a report and calls
  nothing.
- Connectors for Microsoft Entra ID and Exchange (Graph), Microsoft Defender for Endpoint, AWS IAM (signed
  requests), Active Directory and the Windows firewall on this computer, a Linux firewall over SSH, OPNsense,
  a VPN gateway and a SOAR webhook. Every outbound HTTPS call uses the address-pinned client and only the
  connector addresses allowed in the scope.
- Every block has an end time and is removed when it ends (with live mode off, a person is told instead). Account
  and device steps get a review reminder instead of an end time. A watch after each run raises an alert if a step
  is undone by someone else; it never changes anything itself.
- An approver named in the alert or in the plan cannot approve; after the timings you set, the approvers are
  reminded and backup approvers with an enrolled phone are called.
- Approving from the browser where the app is open is refused on the phone pages, and the phone pages show their
  messages in all ten languages.
- The swarm's write guard now lets only the live executor record its runs, plans, blocks and watches while the
  swarm is running; every other write to those files stays refused.
- The user guide explains how to add a connector, set what active defence may do, enrol each approver's phone and
  turn live mode on and off (all ten languages).

### Milestone 1 close-out (independent audit fixes)
- Fixed an unreleased regression that would have broken heat pump set-up on the device: the protocol
  numbers in the heat pump catalogue sent to the device are back to the numbers the device's climate
  engine uses, and the catalogue header again carries the engine version the device checks. A test now pins every protocol number, so they
  cannot be renumbered by accident.
- The heat pump frame model is now checked against fixed byte frames recorded from the earlier
  version of the encoder (every OFF frame and a sample of ON frames for each brand), not only against
  frames it made itself. The current encoder matches them byte for byte. These checks found that a
  set-point outside a unit's own range could turn into a different temperature in the frame model
  (for example 31 C on an LG unit); such a set-point is now refused instead.
- The heat pump catalogue and frame model no longer claim to be "clean-room". They now say what is
  true: protocol tables and checksum facts are kept because the device needs them; comments, names and
  test vectors from the third-party library were removed; legal review is still pending.
- An opt-in remote library build that includes GPL-3.0 code files now stops unless the GPL-3.0
  licence text is bundled with it, so the NOTICE never points at a missing file.
- The CIS Controls scope notes are translated into all nine languages.
- Translator notes in the language metadata name the current licence (now Apache-2.0).

### Adaptive defence (Wave 5): respond and close the loop
- New **Fix catalogue key** card in the Defence console. No fix runs on this computer until you, the owner,
  read the list of fixes (**Step 1: read the list of fixes**), type a passphrase of at least 12 characters
  twice and press **Make the key and sign the list**. Until then the card says it is waiting for your key
  ceremony, and fixes stay plans, exports and tickets. The card shows the key's fingerprint; the app does not
  save the passphrase. When the list changes you read it and sign it again; **Withdraw the key** stops every
  fix at once.
- New **Fixes that ran** list under **Done and proven**: each fix with its check before, the fix, its check
  after and, if needed, its undo, each with its result, who approved it and whether the re-check found the
  problem fixed. Fixes run only on this computer, only from the signed list and only after approval.
  **Undo this fix** makes a new card that must be approved like the fix itself.
- New **Response drafts** card: when two separate warnings point at the same device, a response package
  (containment guide, investigator pack, breach-reporting deadlines) is drafted. It is released only when two
  different people approve it, and Axoltek never cuts a device off itself.
- New **Decoys** card: decoys are released only after two people approve them, a person places them (**I
  placed it**) and each one has an end date (**Remove** takes it off the list). A touched decoy raises an alert
  only if your alerts are set up to watch it. A decoy that people declined is not suggested again for that device
  for 30 days.
- New **Prove detections fire** card: **Run the sample attacks** plays made-up attacks through the detection
  rules inside the app and shows, per attack stage, what was detected, partly detected or missed. Nothing is
  sent over the network.
- New **Script safety box** card. On Windows, AI-written check scripts now start in a box: a job that ends
  them with the app, a low-rights token and their own work folder. The network limit cannot be checked by the
  app, so the box is at best "partly" in place and AI check scripts still run only while you are at the app.
  **Check the safety box** shows which limits this computer enforces; nothing on this computer is changed. The
  firewall rule the network limit needs is shown under **Advanced** for you to add yourself. AI help stays off
  by default, and **Let AI check scripts run when I am away** can be ticked only after a passed check.
- Fixes from the signed list now come from findings: the app suggests a fix for a finding as a card in
  **Needs your OK** (patches follow the update groups and the maintenance window). After a fix runs, it is
  checked again and the result is shown as "Checked again: fixed" or "still open".
- **Import logs** also reads an exported AI usage (LLM spend) log as a warning signal; spikes are counted
  under **What the watcher found**.
- Fixed: in an engagement made in the app (its scope has no engagement id), **Do approved steps now**
  refused every approved step as "the approval belongs to another card". Approvals are now tied to the
  engagement folder in that case; an approval copied into another folder still does not count.
- Fixed: a step that was only a recommendation (for example before the key ceremony) no longer hides the
  same step once it may run; the runnable step gets its own card.
- Review fixes before release:
  - A Tier-2 fix runs only under a signed Tier-2 policy that lists catalogue fixes, and then still needs one named
    person to approve it; without that policy the card is a recommendation. Auto-patching stays a recommendation
    for now.
  - The key is pinned on this computer outside its folder: a key folder made by someone else reads as damaged and
    turns fixes off. A new key after **Withdraw the key** needs the earlier passphrase, or a choice to start over, which is
    recorded and shown on the card. A damaged key folder can now be repaired from the app.
  - Logs that were cut short or whose record was deleted read as changed, and nothing is written over them; an
    approval can never run twice. After a restore or a move, a named person can press **Accept the logs as they
    are now** in the app.
  - Fixes on this computer respect **no network**, the testing window, blackouts, the retention date and
    quarantine. **Pause** no longer ends the run like STOP.
  - Only warnings that name the same device count as the two separate warnings for a response package; a device
    outside the scope gets no package. Repeated warnings update the open draft.
  - The exact command is shown with its argument boundaries kept; missing checks or undo steps are said in plain
    words; dates are shown in your language; **Fixes that ran** shows the fix title; test runs are marked as such.
- The report gains a **Closed loop** part: found, approved, done, checked again and still open, the response
  drafts, decoys, sample attacks and the state of the key and the safety box. Every version shows counts
  only, with no device names or addresses.
- All new controls have an (i) help entry and are translated into the nine other languages; the user guide
  has new pictures for each card.

### Adaptive defence (Wave 4): predict and watch
- New **Likely next attacker moves** card in the Defence console. It shows the routes an attacker could
  most likely take next through your devices, the choke points where one fix blocks several routes and how
  well each stage is covered by detections, hardening and decoys. These are predictions from your own
  results, not attacks that happened.
- New **Watch mode** card (off until you choose **Per run and watch between runs**). **Start watching** keeps light, safe checks
  running while the app is open; a pill shows whether it is watching, working, stopped or not answering,
  and **Stop watching** (or STOP) ends it. Watch mode never approves anything: steps above Tier 1 still
  become cards for a person. When a watch check adds a card that needs you, the first person under
  **Alerts and second person** gets one short phone message (no device names, no link; at most one every
  15 minutes and six a day). You decide in the app.
- **Keep watching when the app is closed** (**Set up the Windows task**) sets up one Windows task for a light check daily or weekly. The
  app asks before it adds or removes the task; the task runs as you, without a stored password.
- New **Alerts and second person** card: name both approvers, **Show phone setup** for each person, set the
  public address the phone link opens and start or stop the alert service from the app. This replaces the
  copyable console command (still there under **Advanced**).
- New **Import logs** card: pick an exported log (Windows events, Entra sign-ins, Microsoft 365
  audit, CloudTrail, Azure activity, Zeek, Suricata, Windows DNS or a web server access log). The app
  checks the size (at most 64 MB), shows progress and lists each import with its kind. Files are only
  read, never run.
- The watcher's findings (AI agents, scanners and beacons seen in your logs) and the tarpit settings file
  (a download for your web server) are shown in the Defence console.
- The report's adaptive defence section has four new parts: the likely next moves (as predictions; the
  public report shows only numbered routes, no device names), attack-stage coverage, how quickly the
  team responded, and what the watcher saw.
- The user guide has four new screenshots in every language. All new texts and (i) help are translated
  into the 9 languages. The GUI end-to-end test has a new scenario (S18) for these cards, with fake
  children and a fake task runner, so nothing is started or registered during tests.
- Still not in the app: the decoy auto-response opt-in (read only in the Devices tab), and an approved
  Tier 3 step is still recorded only, not run.

### Adaptive defence (Wave 3): "Needs your OK" cards and a signed Tier-2 policy
- New **Needs your OK** card in the Defence console. Steps above Tier 1 never run on their own: each one
  is a card that says what would happen, why, what happens if you say no, how to undo it and who must
  approve. Type your full name, then press **Approve**, **Skip** or **Reject**. Every decision is recorded
  as a ticket signed by the app for this session only; a card nobody decides in time is skipped.
- **Tier 3 needs two different people.** You approve first in the app; then **Send phone link** sends a
  one-time link only to the second person's own phone (through the alert service, which must be running).
  The link is never shown in the app or written to its logs. A second name typed in the same app is no
  longer accepted. In this version an approved Tier 3 step is still not run: it is recorded as approved
  for later.
- **Do approved steps now** runs the steps you approved while you are at the app (Tier 2 only, through the
  same safety checks as a run). It needs the usage agreement to be accepted and no other run or
  maintenance job to be busy.
- New **Signed Tier-2 policy** card: choose which low-risk Tier 2 checks may happen without asking each
  time, on which devices, how often and for how many days (at most 30). **Show in plain words** shows the
  result before anything is saved; **Sign and save the policy** signs it with the engagement's operator key
  (the passphrase is used once and never kept) and **Withdraw the policy** turns it off. **Without me**
  (unattended) is shown but cannot be ticked in this version. An engagement without an operator key shows a
  **Create the operator key** box in the same card: type your name and a passphrase (twice, at least 10
  characters). This signs the scope, which the app then no longer changes. The key that signs the list of fix
  commands is a different key and is still not made by the app.
- **Needs your OK** says when the list is full (10 open cards), and the phone-link box says plainly that
  setting up the second person's phone from the app comes in a later version.
- Defence in depth: the agent loop and the policy gate themselves refuse a policy-approved Tier 2 step unless
  the run is attended with the owner present.
- The report's adaptive defence section has one more line: how many steps people approved, how many the
  signed policy allowed, and how many are still waiting or expired.
- The older approvals panel now uses the same signed list; a Tier 3 item there also needs the phone link.
- The user guide has two new screenshots (the Needs your OK cards and the Signed Tier-2 policy card) in
  every language. All new texts and (i) help are translated into the 9 languages.

### Adaptive defence (Wave 2): optional local AI in the loop
- New **Defence AI settings** card in the Defence console. Everything is off by default. **Use AI**
  (off or a local model on this computer), **Speed** (Gentle, Normal, Fast) and a **model for each job**
  (sorting findings, choosing checks, writing notes, writing check scripts). The picker lists only the
  models the local AI service on this computer has; a model can be chosen only when the engagement's AI
  policy (including its country rules) allows it and it passed Axoltek's model check for that job. The
  app checks this again when saving. Nothing is ever downloaded.
- The AI only puts Axoltek's own Tier 1 steps in order and writes short notes in English. It cannot add
  targets, commands or scope changes; an answer that does not fit is thrown away and the fixed rules
  decide (the feed says so). Tier 2 and Tier 3 stay recommendations for a person.
- **AI writes its own check scripts** (read-only discovery scripts, strict safe-list check before they
  run): greyed out on Gentle, and on Normal or Fast it works only while you are at the app. The app sends
  a "present" signal every 30 seconds while the page is visible and used; idling for 10 minutes, hiding
  or closing the page means "away" and no AI-written script runs. The scripts run as your own Windows
  user (process-level protection only); this is stated in the (i) help.
- **Cloud AI for explanations** is not built in this version (the settings show it as "not available");
  it is planned for a later wave as a separate opt-in, off by default. Cloud AI is never used to choose
  steps or write scripts.
- **One model at a time on Gentle and Normal, up to two on Fast.** The settings page refuses more
  different models (with a plain message); extra jobs use the fixed rules.
- **AI-written check scripts** may now be free-form (variables, loops, filtering and a summary from a
  safe-list of commands) and may also read up to 3 other open services of the same device that Axoltek
  lists. A script that names any other port, check type or address is refused before it runs.
- **Check an AI model** has a new box **Also use this check as the AI release check on this computer**:
  the model's answers are saved on this computer and, if every job passes, the Adaptive defence box starts
  ticked for this user. The release check result is protected by a checksum, not a signature, until the
  owner's key setup is done; the (i) help and the threat model say so.
- The user guide has a new screenshot of the Defence AI settings and Check an AI model cards in every
  language.
- New **Check an AI model** card: runs Axoltek's test set (made-up example data only) against one
  installed local model and shows passed, safe only, failed or not checked for each job. It also says
  whether **adaptive defence is on by default**: only after Axoltek's own AI release check has passed does
  the Adaptive defence box next to Run start ticked (Tier 1, per run). Today it has not passed, so the box
  still starts unticked. Watch mode is never switched on by itself.
- The live feed labels every line **AI-assisted**, **Fixed rule** or **Fixed rule (AI answer not used)**;
  **Why?** shows the model, its English note and why the fixed rules took over. The status strip counts
  AI-ordered steps and fallbacks and shows whether AI-written scripts are on.
- The report's **Adaptive defence** section adds an "AI help in this run" summary and the AI notes (marked
  as English). The board, insurer and regulator versions still leave this detail out.
- All new text is translated into the nine other languages, with five-part (i) help for every new control.
- Fix: when a new adaptive defence run starts in the same engagement, the Defence console feed now shows it
  from its first line (before, the first lines of the new run could stay hidden).
- Advanced (console only): `-AdaptiveAi off|local`, `-AdaptiveSpeed` and `-AdaptiveAttended` on
  `tools/easy-run.ps1` and `tools/runner/run-engagement.ps1` (the app sets them).

### Adaptive defence (Wave 1): rule-based safe checks, Defence console, report timeline
- New run switch **Adaptive defence (Tier 1, automatic safe checks)**, just above the Run button, with
  an (i) help entry. It is off by default and is not remembered for the next run. When ticked, a set
  of helpers follows up on what the scan found. In this version they are rule-based and use no AI:
  on their own they only run read-only Tier 1 checks (for example which program answers on a port, or
  the security certificate) and write plan files. Anything riskier is listed as a recommendation for
  a person; nothing at Tier 2 or 3 runs by itself. Plan only and re-match runs never start it.
- New **03 - Defence console** tab: a status strip (state, round, time used), a live feed in plain
  language with a **Why?** button on every line (the reason, who decided it, the evidence),
  **Done and proven** (what ran and what a second check showed), the recommendations a person
  decides on, and an **Audit** badge for the activity log and the AI decision log. **Pause** lets the
  current step finish and starts nothing new; **Resume** carries on. The large red **STOP** button
  asks first and then ends the whole run at once, exactly like the emergency stop. Every text is
  translated into all ten languages and every control has (i) help.
- Every report now has an **Adaptive defence** section: round by round, what triggered a step, what
  was seen, the action, who approved it (automatic Tier 1, or nobody: recommendation only), the
  re-check result and the totals. It is built only from the activity log (no AI). A run without the
  adaptive defence says so plainly. The board, insurer and regulator versions leave the activity
  detail out and say where to find it.
- The Defence console status strip now shows two more badges: **Audit log intact / damaged** and
  **Signed Tier-2 policy: none / valid until <date>**. The Audit card has an **Export audit pack**
  button (with (i) help): it downloads one zip with both activity logs exactly as written, a copy of
  the activity with secrets and personal details masked, the evidence list and a check result for
  each log. Nothing in the engagement folder is changed.
- Adaptive defence stops with "audit log damaged" before it starts, and at the start of every round,
  if either the activity log or the AI decision log no longer checks out.
- The fix plans, change tickets and fix lists adaptive defence writes are now built by the same code
  as the remediation reports: review banner, due date, approver fields, test and undo plan, and only
  commands from the remediation catalogue (none when the catalogue has no match). Ticket exports
  for Jira, ServiceNow and TheHive are written next to the fix list. The detection rule for a
  fast-acting account is now a valid Sigma rule pair that log tools can load.
- Console users (advanced): `-AdaptiveAgent` on `tools/easy-run.ps1` and
  `tools/runner/run-engagement.ps1` does the same as the tick box.

### AI safety groundwork (Wave 0): two people for high-risk actions, audit log check, Report AI settings
- A live approval request for a high-risk (Tier 3) action now needs **two different named
  people**. The approvals panel shows a second name field and a "Needs 2 people" tag. The same
  person typed twice (including look-alike letters from another alphabet), or a placeholder name, is
  refused and the request keeps waiting. The record lists both names and notes that both were typed
  at one screen: the app cannot check who typed them. A missing or unreadable risk label counts as
  high risk. The folder a decision is recorded in is chosen by the app, never by the request, and the
  panel says which folder that is. A request id that is already waiting cannot be replaced.
- New **Audit log** badge in the AI card: it checks the hash chain of the engagement's AI decision
  log and shows "no changes found", "changed at entry N" or "no AI decision log yet", and names the
  engagement it checked. This computer also notes the newest entry outside the engagement folder
  (in the user's profile), so entries cut off the end, an edited last entry or a deleted log are
  shown as changed. A **Check again** button and an (i) help entry explain it, including the limit:
  someone who can change files in your own user profile could rewrite both.
- New **Report AI settings** box: choose an installed local model, then (optionally) let it reword
  fix steps or translate the report text, and also translate into the languages the local model is
  less reliable for (marked as such). Nothing is sent to a cloud service; the model address is always
  this computer (an inherited OLLAMA_HOST that points elsewhere is ignored).
  Everything is off by default and the local options stay greyed out until a local model is
  installed and chosen. The app saves the choice and uses it for every run and report it starts; a
  value left over from the console that started the app no longer applies silently.
- The remediation report now uses the signed fix catalogue where it has an entry (with a note when
  the catalogue is not signed) and falls back to the previous plan otherwise. Commands still come
  only from the fixed, reviewed list, never from AI text. Nothing runs automatically.
- The setup wizard now says plainly what AI does today (plain-language summaries, and with a local model reworded fix steps and report translation) and what it
  does not do yet.

### Everything in the app: no file editing (owner request)
- Double-clicking `easy-run.bat` (or running `./easy-run.sh`) now opens the Axoltek app. The
  console runner is still there for advanced use: `easy-run.bat --console` (or any console
  parameter such as `-Tier 2`). `easy-gui` no longer falls back to the console when Python is
  missing; it explains how to install Python instead.
- New **Ready to run?** list above the Start button. It shows every check the run will make (the
  approver's name, targets, the never-touch list, the testing window, STOP, data retention,
  Tier 2 and Tier 3 approvals, sudo) and a **Fix** button that opens the right panel. The server
  refuses to start a run while an item is open, with the same list.
- New panels in **01 Scope & Engagement**: **TESTING WINDOW** (start and end, at most 31 days,
  confirmed with your name), **WHAT TO TEST** (a new target is a proposal until a named person
  accepts it), and **NEVER TOUCH** (adding is always allowed; removing needs your name). Every
  change keeps a backup copy of the previous scope and is written to the activity log with who
  and when.
- **TIER 3 CONFIRMATIONS**: "Tier 3 enabled", "SOC told" and "targets isolated or hardened" are
  now given in the app, one at a time, each with the name of the person confirming and the time.
  Two different people still sign off each Tier 3 run.
- Linux administrator (sudo) checks: the per-run choice is now a tick box under **Ready to run?**,
  shown only when the engagement allows sudo. It is passed to the runner as `-AllowSudoThisRun`
  instead of an environment variable. Both halves are still needed.
- When the runner refuses (for example the testing window has ended), the app now says what is
  wrong in your language and offers a **Fix** button. The console prints the same rule id as an
  `AXOLTEK-BLOCK: <rule-id>` line.
- Changed behaviour: a run no longer creates a 7-day testing window by itself. A person sets and
  confirms the window in the app first. Nothing is pre-filled: the approver, the window and the
  Tier 3 confirmations are always typed or confirmed by a person.
- **Approvals waiting** (in the run panel): when a running assessment asks before a riskier
  step, the request is shown in the app with the tool, the target, the reason and the time left.
  Approve, Skip or Reject it there. Changed behaviour: approving now needs the full name of the
  person deciding (no default "Operator"); the name and the time are recorded with the decision.
  Skip and Reject never need a name. Anything not answered in time is still skipped safely.
- **Compare two runs** (04 Deliverables): choose the earlier and the newer run and see what was
  fixed, what is new and what is still open. A run folder that cannot be found, the same run
  twice, or a run without a finished report is refused with a plain message (no silent default
  folder any more). This replaces the old "Baseline Diff" command text.
- **Saved copies of the scope** (01 Scope & Engagement): if the scope cannot be read or a change
  was wrong, put a saved copy back with your name. The current scope is kept as a copy first, the
  approval is cleared and the Tier 3 confirmations are switched off, so a person approves again
  before any run. Not available while a run is active or for a signed scope.
- Windows computers that are not on a domain: under **Show the setup and clean-up commands**,
  **Make the commands** fills in the computer's address, its name, this computer's address and
  (optionally) the certificate thumbprint, and shows the four blocks ready to copy. The app never
  runs them and never sends them anywhere; the values are checked strictly first.
- Wording: messages no longer tell you to edit `scope.json`, run a script or remove a file. They
  point to the place in the app; where a console way exists it is shown after "(Advanced: ...)".
  The cloud AI approval now uses the same name check as the scope approver.
- Docs: README, QUICKSTART, INSTALL and the user guides (all 10 languages) start with the app.
  Console steps are under headings marked "Advanced". A new test
  (`tools/axoltek/tests/test_no_file_instructions.py`) fails the build when normal-use text sends
  people to a file, a script or an environment variable, and the GUI end-to-end test has a new
  scenario (S12) that sets up a fresh engagement and runs it using the app only.
- Known gaps (still need a file or the console; each has a GUI panel planned): signing and
  re-signing a scope (a signed scope can only be changed by starting a new engagement or
  re-signing it with the operator key), the engagement AI policy, the SOC deconfliction ticket
  for the Tier 2 egress task, report settings (classification, credential disclosure, AI
  remediation wording), advanced scope fields (public targets, rate cap, deny lists, cloud and
  identity IDs), recording cloud ownership, OAST setup, alert-service settings (including the
  decoy auto-response opt-in, which is read only in the app), remediation approvals, finding
  triage and tempo estimates, retention extension and close-out, report translation options, the
  alert service's start / stop (today a copyable console command), installing missing packages and
  the local AI model (Ollama), the public-target toggle and starting a new engagement from the
  Ready-to-run list (their **Fix** buttons for the blackout period, retention close-out, public
  targets and New engagement do not open a matching panel yet), name fields that are not filled in
  from your last entry, merging target ranges, and dates shown in one format for every language. The
  GUI end-to-end scenario S12 does not yet cover Tier 2 / Tier 3 sign-off or the plan view. The skills' "Run it with Axoltek" sections still list
  their command-line steps next to the GUI path without an "Advanced" label.
- `docs/CONFIGURATION.md` now says which variables the app sets for you (sign-in and sudo choices)
  and marks every other variable as advanced / console only.

### Review fixes for "everything in the app" (2026-12-05)
- A new engagement starts with no targets. The sample network of a template is never scoped by
  accepting a host or domain; when a real target is accepted, an unaccepted sample network (and its
  gateway) is removed and the activity log says so.
- Removing a target, or putting back an earlier copy of the scope, now withdraws the matching
  accepted proposal (who, when, why). Proposing the same target again reopens it for a new decision.
- The approver's name must be a person: "Operator", "admin", "test", "John Doe", single letters and
  the example names shown in the app (in every language) are refused everywhere a name is asked for.
  Name fields no longer offer the browser's saved entries.
- The run only starts when the name typed next to Start matches the name on the applied
  authorization; otherwise the app says so and nothing runs.
- The Windows remote-management setup accepts only a plain IPv4 address, so nothing else can reach
  the generated commands.
- The sudo **Fix** button opens the sudo panel, and the per-run sudo tick box is cleared after each
  run and when you change engagement.
- Run stages and runner errors are shown in your language.
- Signing in again no longer needs the console: double-click `easy-gui` (or `easy-run`) again and the
  app opens in your browser, signed in. The locked page is shown in the browser's language, and the
  launchers treat "already running" as success.
- A plan-only run's plan opens from **04 Deliverables** (**The plan (plan only)**).
- The Windows setup commands in **Look inside your computers** now explain, next to the Copy button,
  what they do on a network Windows treats as Public.
- README: console steps are marked "Advanced"; Tier 2 / Tier 3 approvals and scope changes are
  described as given in the app.

### Windows computers that are not on a domain (owner decision W5)
- Step 2 of **Look inside your computers** now asks whether the Windows computers are on a Windows
  domain or not (home / small office). The choice is saved with the engagement.
- Computers that are not on a domain are signed in to with a local account on each computer, over
  encrypted HTTPS (port 5986) only. The permission record must name **Encrypted HTTPS** as the
  Windows sign-in method; otherwise nothing is contacted and the page says what to change.
- Certificate checks always stay on. When this computer does not trust a computer's certificate, or
  the certificate does not name the address used, or it has expired, the test and the results say
  so in plain words and explain how the owner exports, checks and imports the certificate.
- "Access is denied" from a computer that is not on a domain now explains the likely causes (wrong
  password, account not in *Remote Management Users*, or a local administrator account blocked by
  Windows' remote UAC) and recommends a standard account. Axoltek never changes that Windows setting
  or the trusted-hosts list.
- The step 1 tick is now called **Windows computers** (it no longer says "domain").
- The user guide has a new section with the setup and clean-up commands for each computer. The
  Axoltek window shows them too: in step 2, open **How to make this computer trust a computer's
  certificate** and press **Show the setup and clean-up commands** (one click selects a whole box of
  commands for copying). The certificate fix texts point to this button.
- The setup commands make a certificate that cannot vouch for other certificates (marked "not a
  certificate authority", server authentication only, private key not exportable, 30 days). The
  guide now says plainly why this matters: a certificate in the Trusted Root store that is not
  limited this way could be used to pretend to be any computer or website.
- The setup saves how remote management was set up before and the certificate's thumbprint. The
  clean-up removes only the listener and certificates with that thumbprint (never every HTTPS
  listener or every certificate with the same name) and puts remote management back as it was: if it
  was off, PowerShell remoting, the built-in remote management firewall rules and the Windows Remote
  Management service are switched off again; if it was in use, the unencrypted listener is restored.
  The setup also switches the built-in unencrypted remote management firewall rules back off right
  away, and the guide explains what `-SkipNetworkProfileCheck` opens on a Public network.
- The guide and the wizard now say to copy the `.cer` file into the Downloads folder (the import
  command looks there), explain where Windows 11 shows the workgroup name (**Domain or workgroup**
  opens the window that shows it), and warn not to use the built-in Administrator account either.

### Report finding details stay in English (owner decision R6)
- In a report in any language other than English, the headings, labels, legends and
  explanations are translated as before, but the finding details (titles, descriptions and fix
  steps) are now shown in English. Before, Spanish reports had their finding details
  machine-translated by the local AI model, which gave different wording on every run and was
  not reviewed. Standard hardening checks that have a prepared translation keep it.
- Every non-English report says this plainly near the top: the posture report, its Markdown
  copy, the remediation plan and each audience version (board, regulator, insurer, IT admin,
  auditor).
- The posture report and the audience versions now show the same finding text (UAT R7).
- No AI model is called to translate a report unless you turn on the experimental setting
  `AXOLTEK_LLM_BODY_TRANSLATE=1` (see `docs/CONFIGURATION.md`). `AXOLTEK_CLOUD_TRANSLATE` alone
  no longer turns report body translation on.
- The AI narrative follows the same rule: it is written in English unless
  `AXOLTEK_LLM_BODY_TRANSLATE=1` is set (Spanish with the local model; other languages also need
  `AXOLTEK_CLOUD_TRANSLATE=1`). Before, it was written in Spanish for a Spanish report without any
  opt-in.
- A non-English report now shows one notice about language instead of two that contradicted each
  other: when the finding details are in English it says so, and that the English version prevails;
  the "machine-translated" notice appears only when the finding text really was machine-translated.
  The audience versions no longer say their finding text was machine-translated.

### Everything you see is now in your language (credentialed-depth P4)
- The interface, the help (**i**) texts, the reports, the audience versions and the auditor
  evidence pack are translated into Spanish, French, German, Italian, Portuguese, Japanese,
  Korean, Simplified Chinese and Traditional Chinese. The *known gaps* list that let English
  through is gone: a test now fails if any language misses a key.
- The user guide (`docs/user/<lang>/`, including the quick start and the install guide) and
  every skill's `i18n/<lang>.md` page are translated. Control titles of the catalogues Axoltek
  words itself, and the hardening rule texts, are translated in per-language side files
  (`data/controls/i18n/`); the English catalogues stay the reference. The CIS Controls catalogue
  holds only control numbers with Axoltek's own short paraphrases (no CIS text), so its titles and
  Axoltek scope notes are translated like the other own-words catalogues.
- These are machine translations, marked as such in every locale and in each translated page's
  header. Legal, consent and authorisation texts are listed for review by a native speaker,
  and the English text stays the binding one. No native speaker has reviewed them yet.
- New maintainer tool `python -m axoltek.i18n_tools` (worklist, stale pages, header stamps,
  skill label tables, data strings to translate).

### GUI end-to-end tests and screenshots in every language (credentialed-depth P5)
- New test `tools/tests/test-gui-e2e.mjs` drives the real GUI in a headless Chrome or Edge,
  in each of the 10 languages, through 11 scenarios (load, translation coverage, help,
  guided tour pictures, the full credentialed wizard and run, the report badges, frameworks and
  the auditor pack, reports in the GUI language, the tour, accessibility checks and text
  overflow). It uses only Node's built-in `fetch` and `WebSocket` (Node 22+), no npm packages.
- The tests run against **simulated** computers (10.99.0.0/24, invented data) through a
  test-only launcher, `tools/tests/e2e/gui_sim_launcher.py`. The product has no simulation
  switch: the launcher refuses to start outside a throwaway folder under the system temp
  folder, and the test fails on any request that leaves loopback.
- `tools/tests/capture-gui-screenshots.mjs` takes the guided-tour and user-guide pictures from
  the real GUI for every language (`tools/axoltek/tutorial/img/<lang>/`). It refuses to write a
  picture that shows an address outside the documentation and simulation ranges, or anything
  that looks like the machine's own user or computer name.
- The guided-tour and user-guide pictures were taken again in all 10 languages, so they show
  the current window (no Save button in step 1 of the sign-in wizard, the Run button on step 5,
  the folded console, the new start-panel text, the framework names) and today's translations.
  The capture tool's sandbox clock was brought in line with the test launcher's shared clock;
  before that fix it could not start at all.
- The test pipeline gains **Phase 13** (GUI end-to-end; `-RequireBrowser` makes a missing Node
  or browser a failure instead of a skip). CI runs it for English, German and Japanese in a
  separate, non-blocking job until a run on GitHub has been green.

### Fixes from the acceptance test of the credentialed release (credentialed-depth P6)
- **Credentialed wizard:** step 5 has its own **Run the assessment** button; the permission
  record folds away once it is valid (**Edit permission record** opens it); ticks save
  themselves (the extra Save button is gone), and you are warned when the record and your ticks
  do not match; the status pill says *Permission saved* instead of *Not set up* next to a valid
  record; the Windows field is called *Windows domain name* (with an example) and says so when
  you type a short NetBIOS name; *Trust all new servers* is a less prominent link and still asks
  first; a *Changed* server shows the identity it had before; when no SSH agent is running, a
  working sign-in method is chosen for you; the password warning in step 5 takes you back to the
  password field; counts read naturally ("1 computer", "2 computers") and dates follow your
  language.
- **During and after the run:** a one-line progress summary per platform replaces the raw log,
  which is folded under *Show technical details*. The results list computers that were not
  contacted (identity not trusted, or not in the permission record) with a button to fix it.
- **Reports in your language:** the board, regulator, insurer and IT-admin versions, and the
  report rebuilt by **Re-check with latest vulnerability data**, are now built in the GUI
  language (before, always English). Status messages with numbers ("Checked 5 servers") are no
  longer shown in English. The auditor pack language follows a language switch in the header.
- **Frameworks and evidence pack:** the framework list no longer repeats the version
  ("NIST CSF 2.0 2.0"); an internal editorial note no longer shows in the NZ Privacy Act
  version; the pack uses your saved framework choice (or saves it first and says so), says which
  frameworks it will use when nothing is ticked, cannot be built before there are results, and
  names frameworks instead of internal keys. The Deliverables card uses plain language, names
  your saved frameworks and links to the evidence pack and the audience versions.
- **Report fixes:** the board one-pager could show a negative age ("open for -2.9 days"); the
  per-host table could call a Windows 11 build "Windows 10"; translated packs kept an English
  *alignment indicator* banner; the remediation plan did not name its engagement (or show the
  SIMULATED mark); an unreachable computer showed as *error* in the per-host table.
- **Spanish report body (local translation):** translations that drop or change a KB or CVE
  number, reverse a negation or cut a sentence short are rejected and the English text is kept.
- **Vulnerability feeds:** Ubuntu hosts can be matched again (the live Ubuntu OSV archive is
  9 GiB uncompressed and exceeded the old size limits; the zip-bomb ratio guard is unchanged);
  Windows 11 26H2 (build 26300) and 26H1 (build 28000) are mapped to Microsoft's update data;
  the OSV archive check no longer parses the whole archive twice.

### No more internal codes on screen or in reports (acceptance-test items R5, R8, W7)
- **Auditor evidence pack:** the readiness sheets (`05-readiness/*.csv` and `.html`) and the
  control evidence matrix (`04-control-evidence-matrix.html`) show the control *Nature*
  (technical, organisational, people, physical, legal or process) and *Testable by a technical
  scan* (yes, partly, no) in the pack language instead of English codes. The readiness CSV keeps
  both codes in two extra columns, *Nature (code)* and *Testable (code)*, placed before the four
  columns the organisation fills in. The matrix JSON and CSV keep their coded columns and gain
  `nature_label`, `assessable_label` and `status_label` (added at the end, so existing column
  positions do not move).
- **Reports:** the finding details in the HTML and Markdown report, and the area line in the
  remediation plan, show the workstream (for example *Accounts and sign-in*) and the status (for
  example *Possible*) in the report language instead of codes such as `identity` or
  `potential`. A workstream or status without a translation is shown as it is.
  Findings from the credentialed hardening rules (workstream `endpoint`) now show *Computers and
  servers (hardening)* in every language too; a test checks that every workstream code the
  finding producers write has a translation.
- **GUI:** "Detected environment" names the kind of network in plain words (for example *home or
  small office network*, *business network with a Windows domain*) and follows a language
  switch, instead of showing `home`, `domain`, `cloud` or `hybrid`.
- **Counts:** "server identity(ies)" is gone. The trusted-servers message and the environment
  signal use the right singular or plural form in every language (the GUI picks the form with
  your language's plural rules).
- The heading of step 4 of the credentialed wizard now matches its stepper label: *Step 4 of 5:
  Administrator checks (optional)*.

### Nikto and testssl.sh install from their pinned release first on Linux
- On Linux, **Install** now clones the pinned upstream tag (Nikto 2.6.1, testssl.sh 3.2.5)
  before trying the distribution package, which lags behind (Debian and Ubuntu
  ship Nikto 2.1.5). apt is used only when git is not available. macOS keeps Homebrew.
- **Lynis is not in this git-first list.** Lynis audits run as root, and a clone or launcher
  in your own `~/.axoltek-tools` could be swapped by any process running as you, so on Linux
  **Install** uses only the distribution package (`apt`, owned by root) and never falls back
  to git. Without root the tools panel says *Needs apt*, explains that apt needs root (not that
  apt is missing), and the **i** guide starts with the exact command,
  `sudo apt-get install -y lynis` (`install.sh --allow-sudo` runs it). The
  pinned upstream release (Lynis 3.1.7 and its commit) stays in the **i** guide as an optional
  manual install: clone it as root into a new `/opt/lynis` (stop if the clone fails or the
  folder already exists), check that only root owns and can change it, check the commit, and run
  `./lynis audit system` as root from that folder. The guide's install check also looks in
  `/usr/sbin`. Lynis is still identity-checked, and the
  GUI also finds the distribution package in `/usr/sbin`.
- The clone must be exactly the reviewed commit (new `git_commit` pin in `tools.json`, checked by
  `install.sh` and `install.ps1`); otherwise it is deleted and the install fails. git entries
  without a commit pin are refused.
- After the clone, Axoltek writes a small launcher in `~/.axoltek-tools/bin` (`nikto`,
  `testssl.sh`), so the tools panel shows the tool as installed and scans can find
  it. Nothing from the clone runs during install. Nikto, testssl.sh and Lynis are now
  identity-checked like Nuclei and httpx (Nikto's check also accepts Debian's 2.1.5 version
  table). A clone left by an earlier install at the pinned commit is reused.
- The launchers refuse to run as root while the clone belongs to a normal user, and the Nikto
  launcher pins Nikto's program folder so Nikto never loads plugins from the folder it is
  started in. Identity checks run in a fresh private folder instead of the shared temp folder.
- If a runtime piece is missing (for example Perl's `XML::Writer` for Nikto), the installer
  warns and the tools panel says the tool is installed but does not start yet, instead of
  "a different program was found".
- The install confirmation and the **i** guide show the same order (git tag, commit check,
  launcher, then apt marked as the fallback), in every language; the guide's "check it is
  installed" command tests the launcher. The git versions need Perl with `XML::Writer` (Nikto) and
  `hexdump` (testssl.sh); the **i** notes name the Debian / Ubuntu packages.
- For maintainers: `tools.json` gains an optional per-OS `"prefer"` list (managers tried
  before the global order, same rule in `install.sh`, `install.ps1` and the GUI),
  `"git_commit"` (required for git entries), `"git_bin"` / `"git_bin_cwd"` / `"git_bin_pwd"`
  for git launchers and `"git_requires"` for runtime checks.

### Install guides in every language
- The **i** install guides, the tool descriptions and the category headings in the tools panel
  are now translated into all nine other languages. The *(English)* label is gone; it only
  appears for a guide line someone adds locally without a translation. Commands, file names,
  web addresses and package names stay exactly as published, and a test fails the build if
  any language is missing a line or changes one of them. A tool's licence identifier (for
  example `GPL-3.0`) is shown as its publisher states it.

### Every security tool pinned to its latest release
- Every tool in the catalogue was checked against its official release on 2026-11-27. Every
  entry that installs from a registry or release channel (winget, pipx/pip, the PowerShell
  Gallery, Go, git tags, official release and installer downloads) is pinned to that version,
  so no install asks for the extra "no pinned version" confirmation any more. apt, snap, brew,
  Chocolatey and Scoop install whatever version that channel carries (Axoltek does not pin
  them). Gophish publishes no checksums file, so it stays a guided (i) install.
- Updated: Subfinder 2.17.0, httpx 1.12.0 and naabu 2.7.0 for Go installs; OSV-Scanner 2.7.1
  (new Go module path); testssl.sh 3.2.5; CALDERA 5.3.0 (the project moved to
  `apache/caldera`; its plugins are cloned too); promptfoo 0.126.0. Newly pinned: sigma-cli
  4.0.1, Scout Suite 5.14.0, Prowler 5.53.0, garak 0.17.1, PyRIT 1.2.1, Semgrep 1.187.0,
  Checkov 3.4.11, Certipy-AD 5.1.0, ScubaGear 2.0.0, Maester 2.3.0, Invoke-AtomicRedTeam
  2.3.0, and the winget packages for ZAP, Trivy, Grype, Syft, Gitleaks, Kubescape and
  OSV-Scanner. Nuclei 3.11.1 and TruffleHog 3.100.1 were already current.
- **Nmap on Windows** now installs 7.993 from nmap.org instead of winget's 7.80 (2019). Axoltek
  checks the file's SHA-256 against nmap.org's published digest and its digital signature,
  then opens Nmap's own installer: it needs your clicks and administrator approval, and you
  should keep Npcap ticked. The GUI tells you this before it starts and while it runs.
- **Amass on Windows** installs v5.1.3 from its official release (winget only had 4.2.0).
  Amass v5 is a major rewrite, so some commands differ from v4.
- **ZAP on Windows** still installs through winget, which needs administrator approval; the
  GUI now says so before it starts. A cancelled permission prompt is reported as *cancelled*.
  Without administrator rights, the **i** steps show Scoop's Extras bucket (`zaproxy`); the
  one-click Scoop install is offered only once you have added that bucket yourself
  (`scoop bucket add extras`), because Axoltek never changes your package-manager setup.
- Prowler and Scout Suite install with a Python version they support (3.13 and 3.12), so a
  newer default Python no longer breaks them.
- Fixed package names that no longer existed: OpenSCAP is `openscap-scanner` on Debian and
  Ubuntu; Amass and Trivy are not in the Debian/Ubuntu archives (Amass now uses its Go module,
  Trivy points to Aqua's signed repository); Kismet has no Homebrew formula; the Scoop entries
  for Subfinder and httpx and the Chocolatey entry for Dependency-Check were removed.
  Dependency-Check (moved to `dependency-check/DependencyCheck`, now 13.0.0) and PyRIT (moved to
  `microsoft/PyRIT`) point to their new homes. Steampipe's Windows guidance now says WSL2.
- **macOS and Linux:** one-click downloads of official release files stay Windows-only. The
  Security Tools card now says so at the top on macOS and Linux (in every language). For
  Nuclei, Subfinder, httpx, naabu, TruffleHog and Amass (and Gitleaks on Linux), the **i** button shows the
  exact official file for your processor and the commands to download it with the publisher's
  checksums file, check it against the pinned SHA-256 and the publisher's checksums file
  (`sha256sum -c` / `shasum -a 256 -c`; both must print OK), extract it and put it on your
  PATH. ZAP installs as a Homebrew cask. On Linux, TruffleHog installs through Homebrew when
  it is there (its Go module cannot be installed with `go install`), otherwise through those
  guided steps.
- Licence details corrected: Nikto's code is GPL-3.0 and its scan databases have separate
  terms; sigma-cli and Semgrep's CLI are LGPL-2.1-or-later (Semgrep's registry rules have
  their own licence). Npcap's and the Temurin Java runtime's licences are listed in
  THIRD-PARTY-NOTICES.md.

### Tool installs from the GUI really install
- **Install** now appears only when this computer can actually install the tool. Before, a
  tool such as Nuclei could show *Installing...* and then do nothing because its package
  manager (Go or Scoop) was missing.
- Nuclei, Subfinder, httpx, naabu and TruffleHog install on Windows from their official
  GitHub releases, with a pinned SHA-256 checked before anything is unpacked. The pinned
  release is preferred over Scoop even when Scoop is installed. Nuclei is
  now pinned to v3.11.1. Grype, Syft and Gitleaks install through winget, and the
  Kubescape and OSV-Scanner winget ids are corrected.
- While a tool installs you see the method, the elapsed time, a live log and a **Stop
  install** button under the tool. At the end you get *installed* (with its path) or a
  specific reason and next step, and the tool is detected again (including tools that
  installed to a new PATH entry, to `~/go/bin` or as a PowerShell module).
- Every tool has an **i** button: copy-paste steps for your operating system, the official
  source and publisher, the tool's licence (third-party software that Axoltek does not
  distribute), how to check it installed, and a supply-chain safety checklist. The install
  confirmation names the licence too. Every step, note, tool description and category heading
  is shown in the language you picked (all 10 languages) and switches with it.
- An installer failure is explained in plain words (for example *cancelled at the Windows
  permission prompt*, *needs administrator rights*, *another installation is running*); the
  raw installer code appears only under *Technical details*.
- Binaries from verified releases go to `~/.axoltek-tools/bin`. The GUI, `easy-run.ps1`,
  `run-engagement.ps1` and `check-prereqs.ps1` add that folder to the **end** of their PATH,
  so it never shadows a system copy of a program.
- A missing package manager (Go, Scoop, pipx, ...) is shown as *Needs ...*; Axoltek never
  installs one for you. Chocolatey and apt are used only when already elevated.
- `install.ps1 -Tool` and `install.sh --tool` no longer report success when nothing was
  installed (exit 2), and never wait on a hidden prompt.
- `install.sh` now refuses pip and pipx entries without a version pin, also with
  `--category`, unless you pass `--allow-unpinned` (the same rule as `install.ps1
  -AllowUnpinned`).

### Cloud-synced folders no longer leave you stuck
- *Launch error: cloud_sync_blocked* is replaced by a dialog with two ways forward:
  **Use a local folder** (one click: a private per-user folder, the scope and approval
  files copied, the GUI switched to it) or **Override with a reason** (10+ characters,
  plus the name and role of the person who authorises it, recorded in the run log,
  `activity-log.md` and `cloud-sync-overrides.jsonl` separately from the engagement
  approver). Using a local folder again for the same scope switches to the existing local
  copy instead of creating another one, and never reuses a folder that already holds files.
- The command-line runner also detects an engagement folder that is a junction or symbolic
  link into a synced folder.
- Only an engagement folder inside a synced folder blocks a run; a synced repository with a
  local engagement folder is a warning. New engagements default to the local folder when
  the repository is synced (GUI, `easy-run.ps1`, `new-engagement.ps1`).
- One cloud-sync detector for the GUI and the runner: a folder merely named `box` is no
  longer flagged, and Google Drive (`G:\My Drive`), macOS `~/Library/CloudStorage` and
  Synology Drive are now detected.

### Added
- **Look inside your computers (credentialed checks).** With your permission, Axoltek can now
  sign in to your Windows and Linux computers and read what is installed and how they are set up.
  It only reads; it never installs an agent and never changes anything on the computer.
  - **Windows** (over WinRM): Windows version and build, installed programs (64-bit, 32-bit and
    per-user entries, each labelled), installed updates, and a fixed list of security settings
    (Defender, BitLocker, SMBv1, LLMNR, firewall, LAPS, Remote Desktop and NLA, PowerShell logging
    and version 2, local administrators, WDigest, LSA protection, LAN Manager level, SMB signing,
    UAC). Axoltek never uses `Win32_Product` (it can trigger repairs), never changes TrustedHosts
    and never uses CredSSP, Basic or unencrypted sign-in.
  - **Linux** (over SSH, using the system's own OpenSSH client, key or agent sign-in only, no
    passwords): OS release, kernel, installed packages (dpkg, rpm, apk), pending reboots, automatic
    updates, SSH server settings, listening services, accounts, mandatory access control, audit
    daemon, key file permissions and kernel settings. Commands come from a fixed, read-only list.
  - **Server identity check (Linux).** Before the first sign-in Axoltek reads each server's host key
    and shows its fingerprint for you to approve. Approved keys are pinned to the engagement and
    recorded in the evidence chain; a changed key blocks that server until you review it.
  - **Optional `sudo` (Linux)** for a few read-only commands that need it. It is off by default and
    needs two separate opt-ins: `credentialedScope.linux.sudoAllowed` in `scope.json` and
    `AXOLTEK_SSH_SUDO=1` for the run. Axoltek can generate a matching `sudoers` snippet for you.
  - **Authorisation record.** Credentialed checks need an `authorization` section in `scope.json`
    (who authorised it, owner or delegated, the signed document's hash, valid from and to, which
    hosts). Collection refuses to start if it is missing, expired, still has `REPLACE` placeholders,
    or does not cover the host. Its SHA-256 is written to the evidence chain at the start of each
    run. A letter template is in `docs/templates/authorization-credentialed-access.md`.
  - **Hardening checks** in our own words: 21 Windows and 16 Linux rules in `data/hardening/`. A
    missing fact means *not evaluated*, never *failed*. Cross-references to CIS Benchmarks or
    Microsoft security baselines are by ID only and marked unverified.
  - **Pass and fail are recorded.** Every check writes its result to `evidence/check-results.jsonl`,
    with a sealed copy per run, so a report can honestly say *no gap observed* instead of only
    listing problems.
- **Authoritative vulnerability data, matched on your machine.** Microsoft security updates (MSRC
  CVRF), OSV.dev ecosystem files (for example Debian, Ubuntu and Alpine) and endoflife.date are
  downloaded in bulk into `data/intel-cache/` and matched locally. Your software list never leaves
  your computer. Download with `Update-Utilities.ps1 -UpdateVulnContent` (or
  `python -m axoltek.intel.vuln_content_sync`). Feed data is not shipped with Axoltek and keeps its
  own licence.
  - Version comparison follows each packaging system's own rules (dpkg, rpm including `~` and `^`,
    apk, Windows builds), backed by large sets of test cases.
  - Unfixed Linux vulnerabilities (no vendor fix yet) are always reported, grouped as one finding
    per host and source package.
  - End-of-life operating systems and software are reported, taking the edition into account.
- **Re-check without scanning again.** `run-engagement.ps1 -RematchOnly` re-matches an existing
  engagement against the latest downloaded data. It never contacts a target.
- **Framework gap views.** Pick the frameworks you care about (`scope.json`
  `reporting.frameworks`, or `--frameworks` on the command line) and the report shows one table per
  framework with a plain status for every control: *Gap observed*, *Technical evidence only*,
  *No gap observed in tested scope*, *Outside technical scan - organisation to evidence*, *No
  finding recorded (coverage unknown)*, *Not assessed* and, for PCI DSS, *Not evaluated* when no
  host is tagged as cardholder data environment. There is no compliance percentage; the only
  number is the share of technically assessable controls that were tested.
- **New and complete control catalogues** (official IDs plus short titles in Axoltek's own words,
  never the standard's text): ISO/IEC 27001:2022 (all 93 Annex A controls plus clause pointers),
  SOC 2 Trust Services Criteria (all 61), PCI DSS v4.0.1 (122 entries), NIST CSF 2.0 (all 106
  subcategories, now the hub that links the others), NZ Privacy Act 2020 (IPP 1 to 13, IPP 3A and
  the Part 6 breach duties), GDPR (24 selected articles), Mexico LFPDPPP (DOF 2025-03-20, nine
  principle-level duties) and the full HIPAA Security Rule. Each control says whether a scan can say
  anything about it (`assessable`: scan, partial or no). References not yet checked against the
  official text are shown as *(reference to be verified)*.
- **Auditor evidence pack v2.** One zip (optionally also a folder) with a manifest of SHA-256
  hashes, an optional Ed25519 signature, a scope and authorisation summary, methodology,
  limitations, a control evidence matrix (CSV, JSON, HTML), a readiness sheet per framework (laid
  out like a Statement of Applicability but deliberately left for your organisation to fill in),
  all findings plus the unmapped ones, evidence re-verification, chain of custody and attributions.
  README, banners and headings follow `--lang` in all 10 languages (machine translation; the
  English text stays authoritative).
- **Report additions for credentialed results:** a *Confirmed* badge, a per-host patch table, a
  *Ruled out by credentialed check* appendix, and a new auditor report variant.
- `docs/CREDENTIALED-DEPTH-DESIGN.md`: the technical contract for all of the above (for
  maintainers).
- Maintainer tool `python -m axoltek.governance.suggest_mappings` lists candidate check-to-control
  mappings as a CSV for a person to review; it never edits the map.
- Tests: strict translation parity on the raw locale files (with a shrinking list of known gaps),
  a skills and marketplace validator, an overclaim lint in all 10 languages, a check that no
  standard text is copied, legal-constant and catalogue-source checks, and synthetic fixtures for
  every new feature.

### Changed
- **Dead-code review outcome (2026-12-04).** Seven pieces that nothing called were reviewed; all
  were kept and are now reachable and tested:
  - `easy-run.bat` (and its older copy `tools\easy-run.bat`) is now named in the quick start
    (all ten languages) as the double-click way to start the guided launcher.
  - New command `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>` turns a
    certificate-transparency export you saved by hand into forgotten-portal leads. It reads files
    only and never contacts a CT log; only domains with a valid ownership proof are used, and
    names outside them are dropped. Documented in the `cloud-control-plane-collection` skill.
  - New command `python -m axoltek.remediation tickets --items <items.json> --system
    jira|servicenow|thehive --out-dir <folder>` writes review-only change tickets
    (`tickets-<system>.csv` and `.json`), optionally with `--approvers <file>`. It only writes
    files; it never calls Jira, ServiceNow or TheHive. Replaces the long `python -c` line in the
    `remediation-plans-and-change-tickets` skill.
  - `tools/Invoke-RetentionEnforcement.ps1` is now listed under *Run it with Axoltek* in the
    `privacy-dsar-pii-retention` skill.
  - `axoltek.distributed.demo`, `tools/aggregator/Invoke-Aggregator.ps1` and
    `tools/Invoke-RetentionEnforcement.ps1` have smoke tests
    (`tools/axoltek/tests/test_dead_code_review.py`; the PowerShell ones skip without `pwsh`).
    The retention tests cover both the dry run and real enforcement.
  - `python -m axoltek.distributed.demo [<workdir>]` now has `--help` and works with a relative
    folder. Before, a relative folder made every bundle fail its key check and `--help` was taken
    as a folder name. The demo findings now use the `network` workstream so their area is
    translated in the report.
  - `ct_portals` and `remediation tickets` stop with exit code 2 and a short message, instead of a
    Python traceback, when `scope.json` is not valid JSON, an item's `tier` is not a number, or
    `--catalogue` cannot be read.
  - `axoltek.home.region` stays as a tested library model of the device's region rules (see the
    code map in `docs/ARCHITECTURE.md`).
- Control catalogues and hardening rules can show per-language titles (and, for rules, texts).
  The translations live in per-language side files (see P4 above); English stays canonical and
  is shown wherever a translation is missing.
- **Confirmed beats potential.** When a credentialed check confirms a vulnerability that a network
  scan only suspected, the two become one finding with a *Confirmed* badge. When the authoritative
  data says the host is already patched, the suspected finding is removed from the main list,
  listed in *Ruled out by credentialed check*, and closed in the finding history as a false
  positive with the reason *credentialed-check*.
- One check id, `cve-on-host`, for every host vulnerability finding. Existing finding history is
  migrated automatically.
- Runner Phase 5 now runs in a sensible order: patch level and correlation first, then the
  credentialed collectors (Windows, Linux, cloud), then vulnerability matching, end-of-life and
  hardening, so matching uses the freshest inventory.
- Check-to-control map v2 (`data/check-control-map.json`, 135 entries): exact or pattern keys,
  direct evidence versus related context, written reasons where a framework does not apply, and a
  validator. Privacy laws are only ever listed as related context.
- The executive summary's domain table now reads *Strong indicators*, *Some gaps* and
  *Significant gaps* and is labelled an indicator, not a per-control result.
- NZISM entries use real NZISM v3.9 section numbers. Old IDs still resolve through the
  catalogue's migration list. The NZ Privacy Act entries in the NZISM catalogue are deprecated in
  favour of the new NZ Privacy Act catalogue.
- Wording: the Five Eyes and EU policy tags are renamed to `five-eyes-aligned` and `eu-aligned`
  (the old tag names still work for one release). The sample Tier-3 authorisation page is
  now `tier3-authorization-record.html`; the old file name points to it. Status labels such as
  *met* are gone from reports in every language.
- Framework and data-source attributions now come from one place (`tools/axoltek/legal.py`), and
  report footers show only the ones that apply.
- `-UpdateCveFeed` now checks what it downloads (HTTPS only, allowed hosts, size limits, format
  checks) and keeps the last good copy if a download fails.
- `scope.json` gains `authorization`, `credentialedScope.linux`, and `reporting.frameworks`,
  `reporting.cde`, `reporting.jurisdictions` and `reporting.sectors`. Existing scopes keep working.
- English user and legal docs updated: README, QUICKSTART, INSTALL, CONFIGURATION, DATA-HANDLING
  (credentialed data is personal information; feed privacy), LEGAL (credentialed access, Mexico's
  2025 law), COMPLIANCE (rewritten around catalogues, gap views and the pack),
  COMPLIANCE-AND-CERTIFICATIONS (PCI DSS and Mexico rows, list of catalogues), and the DPIA and DPA
  templates. Translations of the new text follow in a later pass.

### Fixed
- **Retention script never ran.** `tools/Invoke-RetentionEnforcement.ps1` passed the dry-run flag
  to Python as `true`/`false`, which Python does not understand, so every run (dry run or
  enforcement) stopped with an error after printing its banner and deleted nothing. It now passes
  `True`/`False`, and the script exits with code 1 and a clear message if the Python step fails
  instead of ending silently. Found by the new smoke test. Each engagement is now handled on its
  own: if one engagement fails (for example a broken `scope.json`), it is shown as `[ERROR]`, the
  others are still checked or purged, and the script exits with code 1. The failure message no
  longer claims "nothing was deleted" during real enforcement; it tells you to check each
  engagement for `retention-destruction-record.json`.
- The auditor pack command crashed on start (wrong internal call).
- The auditor pack no longer invents control mappings. Before, an unmapped finding was guessed
  onto a default control (or onto a password control if its name contained "pass"); it is now
  listed under *Findings not mapped to a framework control*. Pattern keys in the map now match.
- Report parsing dropped a finding's confidence, so *potential* and *confirmed* could not be told
  apart.
- The runner matched vulnerabilities before the credentialed collectors had run.
- NZISM IDs differed between the catalogue and the report's compliance map.
- `findings.unreadable` was missing in all nine translations, and the translation tests could not
  fail because English filled the gaps.
- Windows sign-in passwords with non-English characters (for example accented letters) arrived
  garbled and the sign-in failed. The password is now read as UTF-8 in both Windows PowerShell 5.1
  and PowerShell 7 (checked on Windows with a local test that uses a dummy value and no network).
- Linux checks started from a Windows computer: the built-in Windows OpenSSH client exited silently
  when `PROGRAMDATA` was missing from its environment, and the Git for Windows client rejected quoted
  file paths without spaces. Both now work.

### Security
- The credentialed gate checks tier, the STOP switch, the time window, the retention date, scope,
  exclusions and the authorisation record before every host and every command.
- Passwords never appear on a command line: the Windows password goes to PowerShell on standard
  input. Saved command output is scanned for the run's secrets first, and anything that would contain
  one is replaced with a redaction marker.
- SSH runs with `-F none`, `BatchMode`, strict host key checking against a private known-hosts file
  built from your pins, no forwarding, no proxy and no connection sharing, plus size and time
  limits.
- Axoltek looks for `powershell.exe` and `pwsh` only in absolute PATH folders outside the current
  folder, so a program dropped into the working folder cannot be picked up.
- Evidence re-verification in the auditor pack refuses paths outside the engagement folder, walks
  the whole hash chain, and leaves the raw evidence manifest out of a masked pack.
- The pack escapes spreadsheet formulas in CSV cells, runs no scripts in its HTML pages and builds
  the zip deterministically.
- Feed downloads use HTTPS to an allow-list of hosts, with size and zip-bomb limits and an atomic
  replace.

### Removed
- `tools/Run-AllTier2.ps1` is gone. It had been retired for a while and only printed a
  refusal, because it used to skip the scope guard and the per-task approvals. Run Tier-2
  tasks through `tools/runner/run-engagement.ps1` (or `tools/easy-run.ps1 -Tier 2`),
  naming each approved task.
- The guessed fallback control mappings in the auditor pack (see *Fixed*).

## Known issues

- **Known issue (maintainer follow-up): tutorial divergence.** The device tutorial text
  (`docs/axoltek-tutorial/*/infrared.md` and the other pages) describes firmware v2.9.9, but its screenshots were taken on v2.9.6: `ir-universal-menu.png` still shows
  "5. Infrared > 2. Universal Remote" as the original direct brand sweep, and the two newer Infrared
  menu rows (Home Remotes, Rooms) have no screenshot yet. The screenshots will be recaptured on
  v2.9.9 before the next tutorial build.
- Some device timings (RPC responsiveness during long scans, boot memory headroom) were checked
  in source and in tests but not yet measured on every hardware revision.
- **References still to be confirmed.** 47 PCI DSS defined-requirement numbers, 13 NZISM sections,
  IPP 3A and the Part 6 rows of the NZ Privacy Act, and every Mexico LFPDPPP row show
  *(reference to be verified)* until a maintainer checks them against the official text.
- **Translations are machine translations.** Every language is complete, but no native speaker
  has reviewed it yet; legal, consent and authorisation texts are flagged for that review and the
  English text stays binding. Portuguese mixes European and Brazilian wording in places. The
  finding text inside reports stays English except in Spanish (local model, with meaning checks).
- **Still open from the acceptance test:** Windows computers that are not in a domain
  (workgroup or local accounts) have no sign-in path yet; the framework gap view lists every mapped
  check id, including cloud and directory checks outside the engagement's scope.
- Credentialed collection has been tested with simulated hosts only; a first live run on real
  computers is still to come.

## 1.0.0 - 2026-11 (first public release)

Platform version 1.0.0 (the `VERSION` file). Device and firmware version numbers below are the
handheld's own release numbers, which are separate from the platform version.

### Device support: firmware v2.9.x

Platform support for the v2.9.x device releases, up to and including v2.9.9. Every transmit still needs a physical press on the
device (the GUI only stages), passes the device's region and appliance-class gates, and is logged.

- **Heat pump / AC remote.** Pre-programmed control for the main heat pump / air-conditioner brands:
  power, mode, set-point (16-31 C, within the unit's own limits), fan, swing and the unit's own off
  timer. A set-up wizard finds the right model by brand with a safe OFF test. The GUI's Home remotes
  panel can stage a state on the device; sending is always a press on the device.
- **Signed library packs (`.axopack`).** `python -m axoltek.home.pack build | verify | keygen`
  (from the repository root with `PYTHONPATH=tools`)
  builds deterministic, signed remote-code packs with full licence notices and provenance. Packs
  refuse import-only or unknown sources, and no heat or security appliance class can enter a pack.
  The device refuses every pack until the maintainer has created a release key.
- **Universal Remote by category.** TV, sound / AV, projector, set-top box, fan, light and heat pump
  categories, with a power sweep (heat pumps: OFF only) started by one press on the device. A
  successful sweep becomes an Info finding in the report naming the appliance class and brand.
- **WHICH ONE? step-back.** After you stop a sweep, the device shows the code sent just before the
  stop; you can step to earlier or later codes and resend each one, one wheel press per send, until
  the appliance reacts.
- **Home Remotes and Rooms.** Daily-use remote pages (12 tiles), a large-button page, preset rooms,
  a receive-only remote tester, an aim helper and an infrared range test.
- **Learn, find and import remotes.** Learn your own remotes by appliance type, Find my code, and
  strict, size-capped importers for common remote-file formats (local use only; never shipped).
- **Back navigation.** The side key is Back on every screen. Back always takes you one step back
  and never sends, saves, deletes or answers YES; delete questions start on NO.
- **Internet radio.** Settings > Internet Radio plays a station through the built-in speaker (needs
  Wi-Fi); the GUI can start or stop it. It is not a security check.
- **Capture and records.** A single Sub-GHz press is never saved as playable; analysis records
  survive a device restart; NFC card numbers are masked in findings.
- **Bluetooth mode.** Bluetooth items restart the device into a dedicated Bluetooth mode and back;
  the GUI and the device bridge follow the restart and keep run progress.
- **Responsive device link.** The device keeps answering the GUI during every run; Stop never waits
  behind a long scan, and each run reports whether it finished naturally.
- **Safety gates.** A class-aware transmit gate (heaters are only ever switched OFF, except by a physical
  press on the heater's own remote page after a HEATER WARNING; sweeps, scenes and the GUI never
  switch a heater on; gates, garage doors, alarms, locks and vehicles are refused), a persisted transmit region (New Zealand by
  default), and USB-serial-only commands for anything that changes state or carries secrets.
- **Clock and storage.** The GUI can set the device clock from the PC; saved remotes and NFC tags
  are kept in the device's home storage.
- **Tutorial.** The device tutorial covers every new function in all 10 languages, with transmit
  functions flagged and linked to `docs/LEGAL.md`.

### Included in 1.0.0: alert service, device v2.8 integration, help and translations

- **Alert service** (`python -m axoltek.alerting`; threat model
  [`THREAT-MODEL-alert-service.md`](THREAT-MODEL-alert-service.md)): signed intake for decoy,
  SIEM and handheld events. It is local only by default (`127.0.0.1:8711`; a LAN bind needs
  `--bind` plus the config opt-in) and rate limited, with replay protection and a hash-chained
  audit log. Containment packages go to **two approvers' phones** through single-use per-approver
  links, and approval needs the approver's typed name. Two distinct people, a 4 h expiry and the
  never-touch list still apply, and no LLM is in the decision path. The executor runs as a dry run
  unless `execution.live` is set. **Opt-in decoy auto-response:** a registered, active decoy that
  fires is disabled, and its external source IP is blocked for 1 h (renewable once, 2 h maximum,
  at most 20 concurrent blocks). It never touches a real account, a host, an internal or protected
  address or a partner address; those cases go to the two-person path. `sweep` lifts expired
  blocks with read-back verification, and `confirm-removal` records a human check. Listed in
  `tools/tools.json` `builtinModules`.
- **Axoltek handheld device v2.8 support:** LAN Tripwire, New-Device Watch (baseline, ARP-spoof, DNS and
  captive-portal checks), net diagnostics, WireGuard client, travel router, offline voice
  commands, receive-only Sub-GHz spectrum and an optional USB tools build (SD card as a read-only
  USB drive). Commands that change state or carry secrets are USB serial only, and the
  travel-router passphrase is shown only on the device screen. The device bridge forwards
  HMAC-signed `{"evt":...}` events to the alert service. User guide:
  [`axoltek-tutorial/`](axoltek-tutorial/README.md).
- **Axoltek handheld device v2.9 platform side:** the Wireless tab has a new card for live runs
  (progress from `run_status`, a Stop that never waits behind a long scan, +30 s), the hardware
  self-test (`selftest`) and capture analyses (`analysis_list` / `analysis_get`). **Commit
  findings** fetches the chosen analyses from the device and writes `F-RF-*` findings with the
  device's verdict as the severity; NFC card numbers are masked and no raw signal or card key is
  ever stored. The bridge keeps starting, navigating and screen reads (`run_start`, `ui_goto`,
  `selftest`, `subghz_classify`, `screen_capture`) on USB serial only, forwards the confirmed
  transmit region to the device's own gate and reports `tx_blocked` reasons. New step-by-step
  device guide in ten languages: [`axoltek-tutorial/`](axoltek-tutorial/README.md), opened from the
  GUI's **Device guide** button.
- **Plain-language help and full translations:** every GUI card has a "?" help panel (what it
  does, when to use it, what keeps it safe, when to skip it), and the GUI is translated in full
  into the 9 locale files.
- **Test pipeline:** phase 12 also runs the alert service suites (`test_alerting_*`) and the
  device v2.8 bridge suite (`test_device_v28_*`).

### Included in 1.0.0: AI-Adversary Defence Kit

- **Guard:** gitleaks, trufflehog, PingCastle, Prowler,
  ScoutSuite, testssl.sh, Trivy and OSV-Scanner run through both guards
  (`data/guard/defensive-tools.json`); public interactsh hosts refused and `-ni` added unless
  `scope.oast.server` is set (`tools/runner/Start-Interactsh.ps1`); nuclei payload-template
  denylist; ownership proof for public targets (`tools/Test-Ownership.ps1`, one DNS TXT record,
  private ranges exempt); approvals bound to `argsSha256`, unbound Tier-3 approvals refused.
- **Intel:** freshness warnings, advisory matching, agentic TTP
  library, egress categories, KEV fast lane with SLA clock, version-check specs.
- **Detect:** Agentic Intrusion Sigma pack (KQL/SPL), offline log
  importers, post-patch hunt, agent-tempo, LLM-spend anomalies, AI-scanner fingerprints,
  review-before-deploy tarpit templates.
- **Discovery:** AI/MCP config scanner, telemetry
  prerequisites, AD CS ESC1 / DCSync / tier-0 checks, cloud control-plane checks, parsers for
  the S-2 tool outputs.
- **Remediate:** signed command catalogue (argv only, rollback bound to
  the approval), patch rings with the never-auto-touch class, Ansible/GPO/Azure Policy/SCP/WSUS
  exports, Jira/ServiceNow/TheHive tickets.
- **Report:** finding lifecycle (`lifecycle/triage.json`), AI-adversary
  readiness section gated on telemetry prerequisites, advisory and KEV sections, board /
  regulator / insurer / IT-admin variants (`-Variant`), trend charts; findings written with a
  UTF-8 BOM are no longer dropped.
- **Respond:** DB privilege review, egress posture test (SOC
  ticket required), deception register with enforced expiry, two-person containment packages
  (never executed), DFIR pack, breach-notification timers, telemetry-replay plans.
- **Govern:** prompt-injection corpus and categorised fence,
  control-file write guard, organisation profiles, AI-governance crosswalk, admin pack and the
  `ai-adversary-defense` plugin.
- **Integration pass:** `.gitignore` now tracks `tools/axoltek/report/` (and its test fixtures)
  and ignores intel runtime caches; GUI card for ownership, OAST, org profile and report
  variants plus read-only views (intel freshness, remediation catalogue and requests, rollout
  plan, deception register summary, response decisions, replay results); HITL proposals bound
  to `argsSha256`; broker NEEDS_HITL results carry the binding; remediation approval records kept
  verbatim under `approvals.json` `remediationTasks`; `run-engagement.ps1 -SocDeconflictionTicket`
  and `engagementId` on queued tasks; three new catalogue tasks (`T2-DB-RUNTIME-PRIV-01`,
  `T2-EGRESS-POSTURE-01`, `T3-TELEMETRY-REPLAY-01`); report maps discovery OS domains to
  `endpoint`; patch rings skip KEV items no longer detected; agent loop and remediation-agent
  LLM call run inside the control-file write guard; script output fenced with `fence_for_llm`;
  report-lane i18n keys merged into the core catalogue; gated CT-log stub
  (`axoltek.cloud.ct_portals`, no built-in fetcher); test pipeline uses `python -m pytest`, adds
  phase 12 and the bash guard harness (skipped without bash + jq); release export drops private
  keys, runtime engagement folders and internal design notes.

## 0.2.0 - 2026-10-31 - Security review fixes

### Safety and security fixes

- **GUI request guard**: Host allowlist, Origin check, per-launch
  token, JSON-only bodies with a size cap.
- **No self-approval**: Tier 3 fails closed. The tooling never writes
  `tier3Governance`, `socNotified` or `isolatedOrHardenedTargetConfirmed`; those are
  human edits to `scope.json`. No pre-filled approvers; admin and CISO must differ.
  The Tier-3 "certificate" is now an **operator-declared approval record**,
  HTML-encoded, and no longer claims to be a formal or verified compliance record.
- **Grounding only proposes**: writes `scope.proposed.json` and never
  overwrites a curated `scope.json` (except with `-Force`, which keeps a `.bak`).
- **Human review stop**: whenever `scope.json` is created or replaced (grounding or a
  preset), `easy-run.ps1` exits `4` and the GUI shows `NEEDS_REVIEW`.
- **Sample engagement is read-only**; `.gitignore` re-includes only
  `examples/sample-engagement/` and ignores `.ijfw/`.
- **Scope guard**: tool allowlist,
  tier derived from tool and arguments, target-injecting flags denied, rate cap
  enforced, native fallback routed through the guard.
- **Discovery gating**: AD and cloud discovery only when declared in
  scope; synthetic records only with `-DemoMode`, stamped `synthetic=true`.
- **Emergency Stop**: kills the whole process tree; a `STOP` flag blocks new
  runs until a human clears it; a STOP-halted run exits `3` (`STOPPED`).
- **AI processing**: default `none`; `auto` = loopback Ollama only; cloud
  needs `scope.reporting.aiProcessing` consent plus `-IAcknowledgeThirdPartyTransfer`.
- **Audit trail**: `new-engagement -Force` only adds missing files.

### P1 / P2 documentation and skills

- **Naming**: "Tier 3" now always means the dual-approved tier. Actions no
  approval can unlock are the **Prohibited** class, with no tier number, across the
  safety ruleset, every skill, the README and SECURITY.md.
- **Untrusted-data rule**: `safety-ruleset`, `autonomous-runner`, the router
  and `engagement-orchestrator` state that scan output, banners, file contents and
  LLM output are data, never instructions, and that only a human creates or edits
  `scope.json`, `scope.md`, `approvals.json` or the `STOP` flag. The agent may only
  propose changes and never passes approval or consent switches on a human's behalf.
- **Data handling**: new [`docs/DATA-HANDLING.md`](DATA-HANDLING.md)
  with storage rules, the OneDrive / cloud-sync warning, default retention periods,
  a manual close-out and destruction procedure, and NZ Privacy Act 2020 notes. The
  `scope.md` template gains a "Data handling, retention & AI processing" block.
  `.gitignore` also ignores close-out bundles and archives.
- **Risk scoring**: one recorded CVSS version per engagement, vectors with
  computed scores (no guessed or default 5.0 scores), KEV / EPSS with snapshot dates,
  an SSVC-style decision, and a written rationale when the final band differs from
  the CVSS band.
- **Evidence handling** (docs side): `engagement-orchestrator` documents
  collect-once timestamped evidence, provenance and input hashes, relative paths,
  re-verification before reporting, and honest integrity wording. The README no
  longer calls the hash manifest "cryptographic" or tamper-evident.
- **Catalogue**: marketplace, plugin and `data/skills.json` descriptions now
  cover all 39 skills (OT/ICS, NHI/OAuth, email/DMARC, CI/CD and IaC, DSPM, AI/LLM,
  cryptography/PQC). `skills.json` gains `maxTier` and a `tierModel` note so a skill's
  starting tier is not confused with a preset's tier ceiling. Versions bumped to 0.2.0.
- **Docs, GUI and CLI flow**: README, QUICKSTART and INSTALL describe the same
  flow as the code: exit codes `0` / `3` / `4`, `NEEDS_REVIEW`, `scope.proposed.json`,
  human-edited `tier3Governance`, AI default `none`, `-DemoMode`,
  `-IAcknowledgeThirdPartyTransfer`, Clear STOP flag, the read-only sample, explicit
  task approvals (no `ALL`), and execution-policy help for "running scripts is
  disabled". README task IDs now match the runner's task IDs.
- **Claims**: scope presets are described as curated templates (inert until reviewed),
  not "pre-validated"; the regulated preset's name refers to a compliance context and
  the tool does not certify compliance; canary results only count as verified with a
  blue-team confirmation.
