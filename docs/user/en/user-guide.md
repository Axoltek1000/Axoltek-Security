<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Using the Axoltek window

[Back to the guide contents](index.md)

*Screenshots are being added. Until then, the pictures on this page may not show.*

This page takes you from the first start to your first report. Card names are shown in **bold**,
exactly as they appear in the window.

<!-- section: before-you-start -->
## Before you start

- Install Axoltek as described in the [install guide](../../../INSTALL.md). The
  [quick start](../../../QUICKSTART.md) has the same steps for people who prefer the command line.
- Make sure you are allowed to check the network. For your own home network, you are. For a
  business, get written permission from the owner first.
- Close other programs that use a lot of network traffic. A scan can take from a few minutes to
  an hour, depending on the size of the network and the speed profile.

<!-- section: open-gui -->
## Open the window

On Windows, double-click `easy-gui.bat` in the Axoltek folder. On macOS or Linux, run
`./easy-gui.sh` from the Axoltek folder. A small console window opens, and then your web browser
shows the Axoltek window. It runs only on your own computer; it is not a website on the internet.

`easy-run.bat` (or `./easy-run.sh` on macOS or Linux) opens the same window. Everything is entered
in the window: the approver's name, what to test, the never-touch list, the testing window and the
Tier 3 confirmations. You never need to open or edit a file. Before a run, the **Ready to run?** list
shows anything still missing, and its **Fix** button takes you to the right place. The text-only
console runner is for advanced use only (`easy-run.bat --console`).

The browser opens Axoltek through a private sign-in link. Each link works once and expires after
5 minutes, and any other browser sees a locked page. If you need a new link, press Enter in the
console window and open the link it shows. Keep the console window open while you use Axoltek.

If Axoltek is already running for this folder, a second start stops and tells you where the
running one is.

<!-- section: setup-wizard -->
## The setup wizard (first start)

The first time you open Axoltek, the **Setup Wizard** appears. You can open it again at any time
with the **Setup Wizard** button at the top of the window.

1. **0. Acceptable use (required).** Read the short rules. Tick **I have read the acceptable-use
   policy and I agree to follow it**, then press **Accept and continue**. Nothing else works until
   you accept.
2. **1. System Hardware & Local Tier.** Axoltek looks at your computer's memory and graphics card
   to suggest which local AI models it can run. You do not need to change anything.
3. **2. Verified Provider Status.** Shows which AI helpers are available. AI is optional. If you
   want private AI on your own computer, the wizard shows how to install Ollama.
4. **3. Jurisdiction & AI Model Policy Profile.** Choose the rules that apply to where you are, so
   that only suitable AI models are suggested.
5. **4. Recommended Models (Per Role).** Optional. Downloads a suggested local AI model only after
   you agree.
6. Press **Apply Configuration**, or **Close** to skip the optional parts.

![The first step of the setup wizard: the acceptable-use rules](../../../tools/axoltek/tutorial/img/en/setup-wizard-aup.png)

<!-- section: language -->
## Choose your language

Use the language list at the top of the window. The window changes language at once. Reports you
create afterwards use the same language for their headings and labels.

![The language list at the top of the window](../../../tools/axoltek/tutorial/img/en/language-select.png)

<!-- section: start-guide -->
## "Where do I start?"

The **Where do I start?** panel at the top lists common goals, for example **Check my home or
small-office network** or **Share results with management, an auditor or an insurer**. Each goal
tells you which cards to use, in order, and which cards you can ignore. You only need a few cards.

The **Guided Tour** button at the top of the window shows the same journey as a short slideshow.

![The "Where do I start?" panel with its list of goals](../../../tools/axoltek/tutorial/img/en/start-guide.png)

<!-- section: scope -->
## Step 1: Scope & Engagement

The **01 · Scope & Engagement** card records what you are checking and who allowed it.

1. Type the **Assessed Organization / Estate Name**, for example the name of your business or
   "Home network".
2. Type the **Authorized Approver Name & Title**: the person who allowed the check. For your own
   home, that is you.
3. Contact email and address are optional.
4. Tick **I confirm I am authorized to assess the organization / estate named above and accept the
   rules of engagement for this assessment.**
5. Press **Apply Authorization**. The card now shows that the scope is authorized.

Axoltek finds your network by itself. If the network is large, you can type one address range in
**Limit scan to a subnet (optional)**. A typed range is never scanned straight away: it appears
under **Pending Scope Proposals**, and you accept it first. Nothing widens the scope
automatically.

![The Scope & Engagement card with the authorization box ticked](../../../tools/axoltek/tutorial/img/en/scope-card.png)

<!-- section: tier -->
## Step 2: Execution Tier

The **02 · Execution Tier & Governance** card sets how far the check may go.

- **Tier 1 (Autonomous Read-Only Posture Scan)** only looks. It finds devices and known weaknesses
  without trying to break in. Choose Tier 1 for your first run.
- **Tier 2 (Controlled Active Validation)** adds hands-on tests, but only the tasks you tick. It is
  also needed for the signed-in checks described in
  [Looking inside your computers](credentialed-collection.md).
- **Tier 3 (Final Hardening & Purple-Team Review)** needs two different people to sign off and is
  meant for formal reviews.

**Plan only (dry run)** shows what would run without touching anything. It does not produce a
report.

![The Execution Tier card with Tier 1 selected](../../../tools/axoltek/tutorial/img/en/tier-card.png)

<!-- section: credentialed -->
## Optional: look inside your computers

A normal scan looks at your computers from the outside, like a visitor would. If you want Axoltek
to sign in and read installed updates, software and security settings, use the
**Look inside your computers (credentialed checks)** card. It has its own five-step guide:
[Looking inside your computers](credentialed-collection.md). For a home network you can skip it.

<!-- section: ai -->
## Optional: AI explanations

The **03 · AI Synthesis & CLI Sessions** card can add plain-language explanations to the report.

- **None** uses no AI. The report is still complete.
- **Local Ollama** uses a private AI model on your own computer. Nothing leaves your computer.
- The cloud choices (Anthropic Claude, Google Gemini, OpenAI ChatGPT) send findings, such as
  computer names and account names, to that company. They only work after you tick the consent box
  and press **Approve this provider for the engagement**. Your API key is never saved.

The same card has the **Scan Speed Profile**. **Standard** is recommended. **Quick** is faster but
skips some checks. **Deep** is the most thorough and the slowest.

<!-- section: run -->
## Step 3: Run the assessment

Press **Run Security Assessment**. Stay nearby during the run: Axoltek may ask you to approve a
riskier step, and a request that nobody answers within 5 minutes is skipped safely.

- **Emergency Stop** ends the run at once and closes the scan programs. It also leaves a STOP
  flag that blocks new runs until you clear it in the Scope & Engagement card.
- **Start Fresh** deletes all past runs, findings, evidence and settings. Use it only when you
  really want to start again.

![The run buttons and the speed profile](../../../tools/axoltek/tutorial/img/en/run-controls.png)

<!-- section: watch -->
## Step 4: Watch the progress

The **Execution Stepper & Live Status** card shows the current stage, a timer and a live log.
When the run ends, a summary shows how many findings there are, which actions the safety guard
blocked, and any warnings.

![The live status card during a run](../../../tools/axoltek/tutorial/img/en/stepper-live.png)

<!-- section: adaptive-defence -->
## Optional: adaptive defence

Tick **Adaptive defence (Tier 1, automatic safe checks)** just above the Run button to let Axoltek's
helpers follow up on what the scan found. They use fixed rules and no AI, unless you choose a checked
AI model on this computer in the Defence console (see below). On their own they only run read-only safe
checks and write plan files; anything riskier is listed as a recommendation for a person to decide. The
switch is off by default and is not remembered for the next run.

Open the **03 · Defence console (adaptive defence)** tab to watch them:

- **What it is doing now** is a live feed. Press **Why?** on a line to see the reason and the evidence.
- **Done and proven** lists the checks that ran and what a second check showed.
- **Audit** shows whether the activity log is still intact.
- **Pause** lets the current step finish and starts nothing new; **Resume** carries on. The red
  **STOP** button ends the whole run at once, like the emergency stop.

The report gets an **Adaptive defence** section with the same steps, round by round. The board,
insurer and regulator versions leave this detail out.

**Optional: a local AI model.** The **Defence AI settings** card in the same tab is off by default.
First open **Check an AI model**, pick a model that is already installed on this computer and press
**Check this model** (it uses made-up example data only and downloads nothing). Only a model that passed
for a job can be chosen for that job. The AI then only puts Axoltek's own safe steps in order and writes
short notes in English; every line in the feed says whether the AI or a fixed rule chose it.
**AI writes its own check scripts** stays greyed out on Gentle, and on Normal or Fast it works only while
you are at the app: when you close it, hide it or leave it idle for 10 minutes, no AI-written script runs.

![The Defence console with the live feed](../../../tools/axoltek/tutorial/img/en/defence-console.png)

To let a model that passes every job switch adaptive defence on by default on this computer, tick **Also use this check as the AI release check on this computer** before you press **Check this model**. This result is protected by a checksum, not a signature, until the owner's key setup is done.

![Defence AI settings / Check an AI model](../../../tools/axoltek/tutorial/img/en/defence-ai-settings.png)

**Needs your OK.** Steps with more risk (Tier 2 and Tier 3) never run on their own: each one becomes a card in the
**Needs your OK** list of the same tab. A card says what will happen, why, what happens if you say no, how to undo
it and who must approve. Type your full name, then press **Approve**, **Skip** or **Reject**. A card that nobody
decides in time is skipped and nothing runs. Some cards are only recommendations in this version and have no
**Approve** button. A Tier 3 step needs two different people: after you approve it, press **Send phone link**. A
one-time link goes to the second person's own phone, where they confirm with their own name; it is never shown in
the app. Without a second person the step stays a recommendation. Approved steps run during an attended run, or
when you press **Do approved steps now**. Only Tier 2 steps are run this way. Tier 3 steps are recorded as approved; only containment plans run, as described under **Live containment** below.

![Needs your OK cards](../../../tools/axoltek/tutorial/img/en/defence-approvals.png)

**Signed Tier-2 policy.** If you keep approving the same low-risk Tier 2 check, the **Signed Tier-2 policy** card
lets you allow it ahead of time. Choose what may happen, on which devices, how many times and for how many days
(at most 30), press **Show in plain words** and read the result. Then type your full name and the passphrase of
your operator key and press **Sign and save the policy**. Even then nothing Tier 2 runs while you are away from
the app, and **Withdraw the policy** turns it off again at any time.

![Signed Tier-2 policy](../../../tools/axoltek/tutorial/img/en/defence-policy-wizard.png)

**Likely next attacker moves.** After a run with adaptive defence, the **Likely next attacker moves** card shows
up to three routes an attacker could most likely take through what the assessment found. Each route is marked
**Prediction**: it is worked out from the findings, it is not something that happened. Each one shows its attack
stages, whether it is open, being closed or closed, and what Axoltek is doing about it. **Weak points shared by
several routes** lists the places where one fix closes more than one route. **Coverage of each attack phase**
shows, for every stage of an attack, how many detections, hardening steps and decoys cover it; a gap means nothing
covers that stage yet.

![Likely next attacker moves and the attack phase coverage](../../../tools/axoltek/tutorial/img/en/defence-routes.png)

**Watch mode.** Watch mode is off by default. To use it, set **Adaptive defence** to **Per run and watch between
runs** in the **Watch mode** card, then press **Start watching** and confirm. While the app is open it takes a light
look every 15 minutes, checks in-scope devices once a day with safe read-only checks, and turns anything more into a
card under **Needs your OK**. It never changes anything on its own. The **Watching** pill shows its last sign of
life; if it stops answering, the pill says so and the app ends it. **Stop watching** ends it at any time, and so do
**STOP** and the emergency stop. Under **Keep watching when the app is closed**, type your full name, press **Set up
the Windows task** and confirm: the task runs light checks only, as you and without a saved password, and **Remove
the Windows task** takes it away again. **What the watcher noticed** lists signs of automated attacks. A suggested
slow-down file for a web server can be downloaded to review; the app never applies it.

![The Watch mode card](../../../tools/axoltek/tutorial/img/en/defence-watch.png)

**Alerts and second person.** A Tier 3 step needs a second person who confirms on their own phone. In
**Alerts and second person**, type your full name and the second person's full name, press **Save** for each and
press **Show phone setup** for each person and enter the server and private topic shown there in the free ntfy app on that person's own phone. For safety the second person's code is shown only once, right after it is saved: if their phone needs setting up again, press **Make a new code** while they are with you. The two must be different people. Fill in the **Address
phones use to reach the alert service**, then press **Start the alert service**. It stops when the app closes or
when you press **Stop the alert service**; the app never starts it on its own.

![Alerts and second person](../../../tools/axoltek/tutorial/img/en/defence-alert-setup.png)

**Live containment.** Axoltek can carry out a small fixed set of containment steps in your own systems, such as turning off
an account or blocking an address for a set time. Set it up in the same tab:

1. In **Defence connectors and vault**, press **Add connector**, fill in the form and press **Save connector**. Secrets are kept encrypted on this
   computer and are never shown again. **Test connection** makes one read-only check.
2. In **What active defence may do (scope)**, choose the allowed kinds of action and addresses and press **Save scope permissions**.
3. In **Approvers and their devices**, press **Enrol a device** for each approver. The enrolment link goes only to that approver's own phone app; this computer shows only a 6-digit pairing code. On their own phone the approver opens the link, types the pairing code and their full name, then adds the key to an authenticator app. Nobody can do this for someone else from this computer. Keep the setup code of each approver's alert channel private: whoever has it could also enrol that person's first phone.
4. In **Live mode**, type your full name and LIVE, then press **Turn on live mode**. The change is recorded. **Turn off live mode** works at
   once. Until then every plan only makes a dry-run report and changes nothing.

![Defence connectors and vault](../../../tools/axoltek/tutorial/img/en/defence-connectors.png)

![Approvers and their devices](../../../tools/axoltek/tutorial/img/en/defence-approver-devices.png)

![Live mode](../../../tools/axoltek/tutorial/img/en/defence-live-mode.png)

When an alert matches a fixed playbook, a **Containment plan** appears, named after the kind of alert. Both approvers join the **War room** with the code from their own phone. The first approver presses **Approve with my device code** at this computer; then **Send phone link to the second approver** sends a one-time link to the second person's own phone, where they read the plan and confirm with their own code. After two different people have approved on two different phones, press **Run approved plan**. **What happened** shows every step and its check, and **Prepare undo** makes a new plan that needs two approvals again. The AI never approves or runs a step.

![War room](../../../tools/axoltek/tutorial/img/en/defence-war-room.png)

![What happened](../../../tools/axoltek/tutorial/img/en/defence-timeline.png)

**Two things are called "war room".** The **War room** card under **Containment plan** (above) is the meeting
itself: both approvers join it with the code from their own phone, and while it is open a plan can run. The
**War room** card near the bottom of the Defence console is the **live war room**: the shared screen for one incident
where you read the cards, talk and decide. You use both: join the meeting, then decide in the live war room.

**Three buttons send something to a phone, and each does one job.**

* **Enrol a device** (Approvers and their devices) sends a person's enrolment link once, to pair their phone.
* **Invite the second approver by phone** / **Send phone link to the second approver** (the meeting and the plan)
  invite the second person to join and to confirm that plan.
* **Send war-room link to a phone** (live war room) lets the second person see and use the live war room on their
  phone or tablet. It works only on their own enrolled phone, only on the same network, and stops when the war room
  closes.

**Use the live war room.**

1. Open the **Defence console** tab. In **War room**, keep **Open** selected and type your full name.
2. Press the incident. The drawer opens with every card for that incident.
3. Read the card from the top. The clock line counts **up** from the first warning ("Time since the first warning:
   12 min") and reminds you that attackers often move on within about 29 minutes. It is a reminder, not a timer:
   nothing happens by itself when it runs out. A second line says how long the meeting stays open without activity.
4. Read **What is happening**, **In everyday terms**, **What happens if we approve**, **Risk if we act now**,
   **Risk if we wait** and **Can it be undone?**.
5. To bring in the second approver, choose them under **Send war-room link to a phone** and press the button.
6. Each approver presses **Approve (Go)** or **Reject (No-Go)** on their own device, with the code from their own
   authenticator app. After the first **Approve (Go)** the card says "Waiting for a second person" and the other
   approvers get a short notice (no link, no details). Nothing runs until a second, different person on a second,
   different device has approved. **Reject (No-Go)** stops the plan and changes nothing.
7. When you are done, type your full name, tick the box and press **Close war room**. The phone links stop working;
   the record is kept.

![A war-room card in plain language](../../../tools/axoltek/tutorial/img/en/warroom-card.png)

![The clock line at the top of a card](../../../tools/axoltek/tutorial/img/en/warroom-countdown.png)

![In everyday terms](../../../tools/axoltek/tutorial/img/en/warroom-analogy.png)

![The war room at phone width](../../../tools/axoltek/tutorial/img/en/warroom-phone.png)

**The kinds of card.**

* **A safety step is suggested**: a card with **Approve (Go)** and **Reject (No-Go)**. It needs two people.
* **For a person to check** (advice): a check found something that no automatic step should touch, such as a network
  gate that went silent. The card says **What happens now** and what to look at; there is nothing to approve.
* **Watching for a second sign**: only one source has seen it so far. Axoltek keeps watching and proposes a step only
  when a second, independent source agrees.
* **Reworded by the local AI**: the AI helper put the card in simpler words. The facts, steps and targets are the
  same as in the original card; press **What did the AI see?** to see exactly what the AI was given.
* **The war-room record was changed outside Axoltek**: the record of this incident no longer matches its seal (like
  a torn seal on an envelope). Updates stop so that nobody decides on a changed record. Approvals are still checked
  separately. Close the war room and ask whoever looks after this computer to check what changed.

**Warning checks.** The **Warning checks** card lists nine checks by their plain names, for example "Copied sign-in
used twice" or "Unapproved remote-control tools", and how many findings each had in the last 24 hours. Press **Check
now** after you import logs. Under **Sensitivity** you can change thresholds, tick the remote-control tools your team
really uses (those are not reported), change when old connection secrets are reported and import your own list of
risky drivers. Type your full name, tick the confirmation and press **Save check settings**. The checks look for known
patterns in the records you gave them: they can miss attacks and can raise false alarms, like a smoke alarm that
cannot smell every fire and sometimes goes off for toast.

**Axoltek's own safety check.** Axoltek can itself be a target, like the lock on a safe. The card **Axoltek's own
safety check** looks at how Axoltek is set up on this computer: who the control panel and the model server answer, the
store for connection secrets, how old saved secrets are, and whether two approvers and a backup are ready. Each line
shows **OK**, **Needs a look**, **Problem** or **Not checked**, with what to do. Press **Check again** after a change.

**AI helper.** The **AI helper** card shows which local model suits this computer (for example "an everyday computer
(small AI models)") and your AI policy, and why. Tick **Use the AI helper in the war room**, and choose **Reword cards
in simpler words** and **Answer questions**, type your full name and press **Save AI helper settings**. The AI helper
runs on this computer, explains and answers, and never approves or runs anything. An answer can be wrong: it is
labelled, and you decide. If an answer contains a link, an e-mail address, a request for a code or password, or
instruction-like text, Axoltek shows the plain facts instead. With no model installed, cards keep their built-in text.

![AI helper](../../../tools/axoltek/tutorial/img/en/warroom-ai-helper.png)

**If something does not work.**

* *The phone link does not open*: the phone must be on the same network and must be the enrolled phone of that
  approver. Links also stop when the war room closes, when the approver is removed, or after they expire. Send a new
  link.
* *Approve (Go) is refused*: the code from the authenticator app may be old (wait for the next one), or you are the
  same person or using the same device as the first approval. A second, different person on a different device must
  approve.
* *The card says "Watching for a second sign" for a long time*: only one source saw it. Import more logs or wait for
  a second alert; you can still act yourself outside Axoltek if you are sure.
* *The AI helper says no model is available*: install the suggested model from the **AI helper** card, or keep going
  without it; everything works with the built-in text.
* *The safety check shows Problem*: follow the line under it, then press **Check again**.

**Import logs.** In **Import logs**, choose a log file exported from a firewall, a web server, Windows or a cloud
service, keep **Find out automatically** or pick its kind, and press **Import**. Files up to 64 MB are read by
Axoltek's fixed readers only: nothing in them is run or handed to an AI as instructions, and a file that is not a
recognised log is refused. Watch mode and the next run look at what was imported.

![Import logs](../../../tools/axoltek/tutorial/img/en/defence-log-import.png)

**Fix catalogue key.** Before Axoltek runs any fix on this computer, you, the owner, make your own key and sign
the list of fixes it may use. Until you do, the **Fix catalogue key** card says it is waiting for your key ceremony,
and fixes stay plans, exports and tickets. Press **Step 1: read the list of fixes** and read every fix with its
command, its check before and after and its undo step. Then type your full name, type a passphrase of at least 12
characters twice, tick that you have read the list and press **Make the key and sign the list**. The card then shows
the fingerprint of your key. Keep the passphrase somewhere safe, such as a password manager: Axoltek does not save
it. If the list of fixes changes later, read it again and sign it again. **Withdraw the key** stops every fix at once.

![The Fix catalogue key card](../../../tools/axoltek/tutorial/img/en/defence-ceremony.png)

**Fixes that ran.** A fix from your signed list runs only on this computer, only after it was approved under
**Needs your OK** and only when you press **Do approved steps now**. **Fixes that ran** then lists the check before,
the fix, the check after and, if something went wrong, the undo, each with its result, who approved it and whether
the re-check found the problem fixed. **Undo this fix** does not undo anything by itself: it makes a new card that
must be approved like the fix itself.

![Fixes that ran](../../../tools/axoltek/tutorial/img/en/defence-exec.png)

**Response drafts.** When two separate warnings point at the same device, Axoltek drafts a response package for
the people who handle it: a containment guide, a pack for investigators and the deadlines for reporting a breach. It
is released only when two different people approve it under **Needs your OK**. Axoltek never cuts a device off by
itself.

![Response drafts](../../../tools/axoltek/tutorial/img/en/defence-response.png)

**Decoys.** Axoltek can suggest decoys, such as a fake file or a fake account, near the routes an attacker would
most likely take. A decoy is released only after two people approve it, and a person places it: press **I placed
it** once you have. Every decoy has an end date, and **Remove** takes it off the list.

![Decoys](../../../tools/axoltek/tutorial/img/en/defence-decoys.png)

**Prove detections fire.** **Run the sample attacks** plays a few made-up attacks through Axoltek's detection
rules inside the app and shows, for each attack stage, which ones were detected, partly detected or missed. Nothing
is sent over the network.

![Prove detections fire](../../../tools/axoltek/tutorial/img/en/defence-replay.png)

**Script safety box.** AI help is off by default. When you turn it on, scripts the AI writes to check something
run only while you are using the app. In this version Axoltek cannot lock AI-written scripts in a box enforced by
the operating system, so they always run only while you are at the app. **Check the safety box** shows which of
these limits this computer can enforce; today it answers "Not available here", and nothing on this computer is
changed. **Let AI check scripts run when I am away** can only be ticked after a check has passed, so it stays off in
this version.

![Script safety box](../../../tools/axoltek/tutorial/img/en/defence-sandbox.png)

The report also shows the closed loop: what was found, approved, done, checked again and is still open, the
response packages, the decoys, the sample attacks that were detected and the state of these safeguards. Every
version of the report shows counts only, with no device names or addresses.

The report also shows the likely next attacker moves (as predictions), the coverage of each attack phase, how fast
the defence answered and what the watcher noticed. The board, insurer and regulator versions name only the attack
stages of each route, with no device names or addresses.

**Live containment: what to expect and its limits.** A containment plan appears only when two different detectors on the scope's detector list send signed alerts of the same known kind about the same account, address or device within 24 hours, or when an adaptive defence watch pass finds two independent signals. One person approves at this computer with the code from their own enrolled phone. The plan then shows "Waiting for the second approver" until a second, different person approves on their own phone over the same network. After five wrong codes, codes for that person pause for 15 minutes; after ten, only a correct code on that person's own phone unlocks them. Removing a sign-in name from an approver asks first, and the removed name still counts for 30 days. Block expiry, block removal and the counter-move watch run only while the alert service is running on this computer. The vault that keeps connector secrets works on Windows only. If a device isolation is not confirmed in time, nothing is undone on its own and a new plan with the network fallback can be approved.

Limits you should know: two approvers who agree with each other can approve anything in scope; someone holding an approver's unlocked phone can approve as that person; a step already sent to a remote service finishes there even after STOP; changes to the engagement folder by the same Windows user are detected, not prevented; and the watch sees only what each connector is allowed to read.

<!-- section: reports -->
## Step 5: Open your reports

When the run has finished, open the **04 · Deliverables & Executive Hub** card. Start with the
**Interactive HTML Dashboard** and the **Remediation Plan (Tier 1 & 2)**. The page
[Reading your reports](reports.md) explains every report.

![The Deliverables card after a run](../../../tools/axoltek/tutorial/img/en/deliverables-card.png)

<!-- section: patch -->
## Check this computer's updates

The **Patch & Update Status** card checks how up to date the computer you are using is. Press
**Check my patch status now**. It only reads; nothing is installed or changed. Anything out of date
is added to your report.

<!-- section: run-again -->
## Fix, then check again

1. Open the **Remediation Plan**. It lists fixes in priority order, with plain-language steps.
2. Make the fixes, or ask your IT provider to make them.
3. Press **Run Security Assessment** again.
4. Open **Baseline Diff & Validation**. It shows how to compare the new run with the previous one.

<!-- section: stop -->
## When you are finished

Close the browser tab. Your results stay in the engagement folder on your computer until you
delete them. Keep that folder private: it describes your network.
