# Design: Adaptive Defensive Agent Swarm

Status: PROPOSED (design only, nothing in this document is built yet)
Date: 2026-12-05
Scope: Axoltek (Apache-2.0). White-hat, defensive, scope-bound, fail-closed.
Related: `docs/ARCHITECTURE.md`, `docs/THREAT-MODEL.md`, `docs/THREAT-MODEL-alert-service.md`,
operator research notes on agentic attack frameworks (GTIG, November 2026) and the
AI-adversary defence roadmap (operator-internal docs).

This design merges three candidate designs reviewed by three judges. It takes the
**safety and trust model** of the "safety-first" design (signed approval tickets, strict
Tier-2, an independent Warden, evidence quarantine), the **build structure** of the
"build-first" design (an additive `tools/axoltek/swarm/` package, a fixed action registry,
AgentLoop wrapped as the Scout role, scripted/replay/adversarial mock models), and the
**user experience** of the "defender-value-first" design (plain approval cards, batching,
"Likely next attacker moves", an attack-stage coverage matrix). Every fatal flaw the judges
found has been removed (see section 15).

---

## 1. Plain-language overview (for the owner)

### What the problem is

Attack tools such as ARTEX, CAIRN and PentAGI use a "planner plus workers" pattern. A
planner keeps a shared map of the target, hands small jobs to specialist AI workers, and
retries and adapts at machine speed when something fails. They do not invent new tricks.
They run known ones (stolen or weak passwords, unpatched public flaws, exposed admin
pages, Active Directory attack chains) much faster than people can react: reports put
the time from first foothold to deep access at 15 minutes to 4 hours.

Today Axoltek finds weaknesses and writes a very good report. But a report is a snapshot.
The AI parts that were meant to make it adaptive (the AgentLoop, the approval queue,
the signed Tier-2 policy) are built and tested, but nothing in a real run switches
them on.

### What changes

Axoltek gets its own "planner plus workers", pointed at **your own** systems and working
for you:

1. It **keeps looking**. After a scan it follows up on what it found (a new open port,
   a new device, a new known-exploited flaw that matches your software) with safe,
   read-only checks.
2. It **predicts** the route an automated AI attacker would most likely take next on your
   network, in plain words ("getting a foothold", "spreading to other PCs").
3. It **closes that route** in the safest way allowed: it writes detection rules, fix
   instructions, tickets and patch plans on its own; it asks you before anything that
   changes a system; it needs two people for anything drastic.
4. It **proves the fix worked** by re-checking the same thing on the same device.
5. It **learns**: it stops repeating checks that told it nothing, stops re-asking about
   things you said no to, and moves verified-fixed routes down the list.

The report stays, and gets a new "Adaptive defence timeline" section, but it is now the
record of a continuous defence, not the end goal.

### What it will do on its own (Tier 1)

- Read the results Axoltek already collected.
- Run gentle, read-only checks against devices that are already in your signed scope
  (for example: "is file sharing on this PC set to require signing?").
- Write files: detection rules, fix guides, change tickets, patch plans, emergency lists
  for newly exploited flaws.
- Tell you what it did and why, in one plain sentence per step.

Nothing in Tier 1 changes the settings of any device.

### What it will never do on its own

- Change a device's settings, patch, block, or isolate anything without the approvals
  described below.
- Run a command the AI wrote to fix something. Fix commands only ever come from
  Axoltek's fixed, audited command list.
- Touch anything outside your signed scope, or widen the scope. It may only **suggest**
  a scope change for you to accept.
- Attack, exploit, or "hack back". Ever.
- Approve its own proposals. A timeout always means "skipped", never "approved".

### What needs you

| What | Who must agree |
|---|---|
| Deeper checks (Tier 2), for example a full web request or a password-hygiene audit | Only possible if you have signed a Tier-2 policy in the GUI. Inside it you choose, per kind of action, "do it automatically within these limits" or "ask me each time". Without a signed policy these appear as recommendations only. |
| Drastic actions (Tier 3): isolating a device, planting decoys, anything on a domain controller, backup server, hypervisor or industrial device | Two different named people. The second can approve from a phone link. |

### Everything happens in the GUI

A new **Defence** tab shows what the AI is doing now, what needs your OK, what has been
fixed and proven, and big **Pause** and **Stop** buttons. Every setting that today needs
an environment variable becomes a switch in the GUI. You never need a console, a file
edit or an environment variable.

### It works without AI, and better with it

All roles have a rule-based mode. With no AI model at all (or on a PC that cannot run
one) the swarm still runs at Tier 1. A local AI model adds better ranking, plain-language
explanations, and (on capable hardware, while you are present) new discovery scripts
that must pass the safety gate. The GUI always shows whether a choice came from a fixed
rule or from a model, so the "AI" is never oversold.

---

## 2. Design principle

**Code lists the options; the AI ranks, picks and explains; code and humans decide.**

- The model never invents an action, a target or a fix command. It returns an ID chosen
  from a list the code supplied, validated by a JSON schema with an `enum` constraint,
  and cites evidence IDs that must exist.
- The tier of every action is computed by code and can only go up, never down, because of
  anything the model says.
- The only free-form thing a model may produce is a PowerShell **discovery** script
  (locked decision). It must pass the deterministic AST allowlist, runs sandboxed, and
  reaches the network only through the loopback Guard Broker.
- Every model step has a deterministic fallback. A model failure is logged and never
  blocks the run.

---

## 3. Architecture

### 3.1 Shape: one Conductor, a blackboard, role workers

The swarm is **logically** many agents and **physically** one cooperative process:

- On a home PC, Ollama serves one request at a time and loading two models swaps memory.
- One process gives one STOP path, one write guard, one audit writer and one engagement
  lock. It is simple to reason about and to test.

```
                 +-------------------- Warden (no AI, can always halt) ---------------------+
                 |                                                                          |
 inventory,      v                                                                          |
 findings,  +----------+   facts   +------------+  candidates  +--------+  intents  +-----------+
 intel,     | Sentinel |---------->| Blackboard |<------------>| Roles  |---------->| Conductor |
 alerts,    | (observe)|           | (hash-     |   claims     | (rank, |           | (tier, gates,
 logs  ---> +----------+           |  chained)  |              |  pick) |           |  dispatch,
                                   +------------+              +--------+           |  audit)
                                         ^                                          +-----------+
                                         |  outcomes                                  |   |   |
                                         +--------------------------------------------+   |   |
                                                       AST gate -> PolicyGate -> Broker <--+   |
                                                       -> signed ticket / signed policy      |
                                                       -> audited executor (fixed map) <-----+
```

- **Conductor** (`swarm/orchestrator.py`): the only component allowed to cause a side
  effect. Schedules roles, checks schema and citations, computes tiers, runs gates,
  dispatches through audited paths, writes the audit log. Never takes direction from a
  model.
- **Roles** (`swarm/roles/*.py`): pure functions. Each gets a read-only blackboard
  snapshot and returns candidates and (optionally model-ranked) intents. A role cannot
  run anything itself.
- **Warden** (`swarm/warden.py`): an independent watchdog thread with no model. Enforces
  STOP, Pause, budgets, no-progress stop, circuit breaker, injection quarantine and
  per-source proposal caps. Can halt the Conductor at any time; can never start an action.

### 3.2 New package `tools/axoltek/swarm/` (additive)

Nothing existing is replaced. `AgentLoop` keeps its public API so the existing agent,
gate and broker tests stay green; the Scout role wraps it.

| File | Purpose |
|---|---|
| `blackboard.py` | Append-only, hash-chained `<engagement>/swarm/blackboard.jsonl` under `guard/lock.py` FileLock. Record kinds: `fact` (immutable, carries evidence-manifest IDs), `claim` (must cite fact IDs), `prediction`, `intent`, `decision`, `outcome`, `lesson`. Facts keyed by `(kind, asset, subject, evidence_version)` for de-duplication. |
| `actions.py` | **Fixed action registry**: the only things the swarm can do. Each entry: `action_id`, base `tier`, `risk` (R0 to R3), args JSON schema, `executor` (an existing function or script), `touches_systems` flag, `rollback`. The model only ever sees registry IDs. An ID not in the registry cannot be proposed (`REFUSED_UNKNOWN_ACTION`). |
| `orchestrator.py` | The Conductor: cycle scheduling, tier computation, gate chain, dispatch, budgets, concurrency slots, run lock. |
| `warden.py` | Independent safety monitor (above). |
| `hitl_queue.py` | File-based approval queue and signed-ticket verification (section 7). |
| `providers.py` | `build_provider(role, profile)`: router role to jurisdiction filter (`router/policy.py`) to installed-model check to `llm/ollama.py`. Refuses `mock` in production; tests inject providers directly. Cloud only with a per-feature GUI opt-in. |
| `explain.py` | Turns records into plain-language console lines (catalogue keys `swarm.*`), deterministic templates first, optional model rewording. |
| `lessons.py` | Outcome memory: de-dupe hash, cooldowns, `suppressed_until`, verified-fixed path scores, per-org baselines. |
| `audit.py` | Generalised hash-chain verifier (from `remediation/audit.py`), used for `ai-decisions.jsonl`, the blackboard and the queue. |
| `roles/*.py` | One module per role (section 4). |
| `__main__.py` | `python -m axoltek.swarm run <eng> --mode per-run|watch --tier N`. |

`tools/axoltek/agent/__main__.py` is added as a thin alias to `axoltek.swarm` so the
runner hook can use either name.

### 3.3 Role contract

```python
class Role(Protocol):
    name: str                         # 'scout', 'hardener', ...
    reads: set[str]                   # record kinds consumed
    writes: set[str]                  # record kinds produced
    allowed_actions: set[str]         # subset of actions.REGISTRY
    def wants_to_run(self, bb) -> bool                 # cheap, deterministic
    def candidates(self, bb) -> list[Intent]           # deterministic enumeration
    def rank(self, cands, llm | None) -> list[Intent]  # optional, enum-constrained
```

Model call contract (every role):

- Input: system prompt with the rules; evidence only inside nonce fences
  (`agent/defense.fence_for_llm`) after `scan_prompt_injection_canary`; redacted facts;
  at most 10 candidates (`id` plus one line each).
- Output schema: `{choice: enum[ids], ranking: [enum[ids]], cite: [enum[evidence_ids]],
  explanation: string<=300}`. Enforced by Ollama `format=schema` and re-validated by
  `llm/base.validate_json_schema`.
- Any invalid output, unknown ID, unknown citation, timeout, or budget exhaustion: use
  the deterministic ranking, log `producer=deterministic-fallback`.

### 3.4 Concurrency and budgets (chosen in the GUI as Gentle / Normal / Fast)

| Slot | Gentle (constrained PC, default for home) | Normal (8 GB GPU) | Fast (server / enterprise) |
|---|---|---|---|
| Model calls in flight | 1 | 1 | 2 (only with 2 GPUs or a model server) |
| Resident models | 1 | 1 | 2 |
| Network probe workers (broker rate limits still apply) | 2 | 4 | 8 |
| Cycle wall-clock cap | 10 min | 15 min | 30 min |
| Model calls per cycle | 20 | 40 | 120 |
| Cycles per per-run invocation | 6 | 6 | 10 |
| AI-written discovery scripts | off | on (attended only) | on (attended only) |

Other limits: one Conductor per engagement (`swarm/run.lock`, FileLock with PID and
run_id); every executor step has its own timeout; broker rate counters
(R0 500 / R1 200 / R2 30 / R3 5) reset per run_id with a lifetime cap per engagement;
token usage measured from real Ollama `eval_count` / `prompt_eval_count`.

---

## 4. Agent roles

Tier is always computed by code:
`tier = max(registry base tier, never-touch escalation, scope/ownership escalation, broker R-class)`.

| Role | Job | Reuses | Model use | Actions and tier | Approval |
|---|---|---|---|---|---|
| **Sentinel** (observe) | Turns inventory (`ports`/`services`), findings, KEV delta, drift, alerts, decoy trips and imported logs into immutable facts with evidence IDs | `assets/inventory.json`, `intel/kev_delta.py`, `intel/kev_fastlane.run_fastlane`, `drift/comparator.py`, `alerting/intake.py`, `compromise/event_importers.py`, `log_importers.py`, `graph/tempo.correlate_tempo`, `detections/agentic_pack.evaluate_pack`, `detections/scanner_fingerprint.py` | None (hostile text never becomes a fact without a parser) | Read and analyse: T1 | Automatic (`AUTO_TIER1`) |
| **Pathfinder** (predict the attacker's route) | Builds the attack graph and applies deterministic GTIG-derived chain templates (exposed admin plane, credentials, Kerberoast to DCSync, webhook egress, etc.) and signed TTPs; scores choke points | `graph/builder.py`, `graph/models.py`, `intel/ttp_library.py`, `safety/never_touch.py` | Ranks and explains code-listed routes; any edge it suggests stays `is_hypothesis=True` and does not count towards priority | Predictions: T1 | Automatic |
| **Triage** (prioritise) | Orders candidate work by route, asset criticality, SSVC/EPSS, KEV SLA, org profile, lessons (lessons move a score by at most +/-20%) | `intel/prioritizer.py`, `intel/epss.py`, `patch/rings.decide_auto_patch`, org profiles | Re-orders at most 10 code-supplied IDs, citing facts; otherwise SSVC order | Work queue: T1 | Automatic |
| **Scout** (adaptive discovery, wraps AgentLoop) | Confirms or refutes hypotheses with fixed probes (hypothesis to task-catalog map) and, where allowed, AI-written discovery scripts | `agent/loop.py`, `gate/ast_validator.py`, `gate/policy_gate.py`, `gate/runner.py`, `gate/ProbeLibrary.ps1`, `gate/probes.py`, `guard/broker.py`, `runner/Invoke-SafeScan.ps1` (`-Tool -Target -Tier -TaskId`) | Picks probe IDs; scripter model writes free-form discovery scripts (AST-gated) | R0/R1 probes and R0/R1 scripts: T1. R2 probes (HTTP-GET, SMB-NEGOTIATE), `T2-CRED-AUDIT-01` via `Invoke-Tier2And3Validation.ps1 -DomainTask`: T2. R3: T3 | T1 automatic. T2 only under the signed policy (auto or ask mode). T3 two people |
| **Hardener** (cut the route) | Maps confirmed weaknesses to fixed action IDs: signed catalogue entries, patch-ring plans, detections, exports, tickets, tarpit configs | `remediation/catalogue.py` (`render_entry`, `effective_tier`, `build_approval_request`, `prepare_tier2_execution`), `remediation/exporters.py`, `tickets.py`, `guidance.extend_plan`, `patch/rings.py`, `detections/sigma.py`, `transpiler.py`, `tarpit.py` | Picks among applicable entry IDs; rewords explanation text only. Never writes text that ends up in argv | Files only (plans, exports, tickets, rules, tarpit configs): T1. Catalogue T2 commands and eligible auto-patch: T2. Never-touch assets and catalogue T3: T3 | T2 under the signed policy **and** catalogue signatures (key ceremony). T3 two people |
| **Watcher** (detection engineer) | Runs the agentic Sigma pack over imported events, scores AI-scanner fingerprints and agent-like tempo, beacons, LLM-spend | `detections/agentic_pack.py`, `scanner_fingerprint.py`, `graph/tempo.py`, `compromise/beacon.py`, `compromise/llm_spend.py` | Optional summary only | Content and signals: T1. Applying tarpit/WAF configs to owner-confirmed infrastructure: T2 | T2 under the signed policy |
| **Decoy keeper** | Proposes honeytoken placement next to predicted choke points (6 token types); runs expiry sweeps | `deception/tokens.py`, `deception/register.py` | Ranks placements | Sweep and flag: T1. Deploy: T3 (expiry enforced in code, 90 days default, 180 cap) | T3 two people |
| **Responder** | On an alert, decoy trip or agent-like tempo, gathers signals and **drafts** a containment package, DFIR pack and breach-notice deadlines | `response/containment.render_runbook` / `evaluate_request`, `response/governance.py`, `response/dfir.py`, `response/breach_timers.py`, `alerting/approvals.py` | Summary for approvers only; can never be the trigger origin | Drafts: T1. Containment: T3 (human trigger origin, at least 2 detector signals, never-isolate list, SOC note, change ticket) | T3 two people (second by phone link) |
| **Verifier** | Re-runs the same check on the same asset; marks VERIFIED_FIXED only on deterministic evidence (DOM-12 rules); triggers rollback when a post-check fails; benign replay proves detections fire | `drift/comparator.compare_engagements`, `/api/rematch` logic, catalogue post-checks, `patch/remote_patch.py` (only when a person enters credentials in the GUI) | None | Re-probe and compare: T1. Rollback follows the tier of the action being rolled back | Automatic for T1 |
| **Scribe** | Plain-language console lines and the report timeline | `report/renderer.py`, `report/model.py`, `agent/defense.validate_no_downgrade_strict` / `enforce_no_downgrade` (first production use), `llm/redaction.py` | Main use of small models. Every sentence must cite facts; uncited sentences are dropped by code | Text: T1 | Automatic |
| **Warden** | Safety monitor (section 3.1) | `router/budgets.py`, STOP file, `trust/sandbox.agent_write_guard` | Never | n/a | Can always stop; cannot start |
| **Conductor** | Orchestration and gates | everything above | Never | n/a | n/a |

**Learning is not model training.** It is `lessons.py`: confirmed or refuted hypotheses
per asset class, verified fixes, rejected proposals with reasons, cooldowns. It adjusts
Triage weights within +/-20% and blocks repeats. Learning can **never** change a tier,
add an action, or add a target.

### 4.1 Tier summary

**Tier 1, runs automatically (logged `AUTO_TIER1`).** R0 reads; R1 passive probes
(BANNER, TLS-CERT, HTTP-HEAD) against pinned, in-scope, ownership-verified IPs; Tier-1
`Invoke-SafeScan.ps1` profiles against hosts already in inventory; AST-valid R0/R1
discovery scripts (attended runs only); KEV fast lane; tempo; drift compare; agentic pack
evaluation; scanner fingerprinting; attack-graph refresh; generating files only (Sigma,
KQL, SPL, REVIEW-BEFORE-RUN scripts, tarpit configs as files, Ansible/GPO/Intune/Azure
Policy/SCP exports, ticket files, DFIR pack, breach timers, rollout plans, containment
drafts, deception expiry flags); **proposing** scope changes to `scope-proposals.json`;
notifying the user.

**Tier 2, only under an operator-signed `engagement/t2-policy.json`** (verified against
`operator.pub` on every load; refused if missing, invalid or expired). Each action class
in the policy has a mode: `auto` (within `per_class_limits`, counted persistently in
`<engagement>/swarm/policy-usage.json`, logged `AUTO_POLICY:<policy_sha256>`) or `ask`
(one named person approves each item in the GUI, carried by a signed ticket, logged
`APPROVED_BY:<name>`). **Without a signed policy, Tier-2 items are recommendations or
review-only exports and cannot run.** Covers R2 probes, credential-hygiene audit,
catalogue T2 commands with pre-check/post-check/rollback (blocked until catalogue
signatures ship), auto-patch only for {KEV or critical} AND {asset class allow-listed in
the policy} AND maintenance window AND not never-touch, ring by ring with automatic
rollback, and applying tarpit/rate-limit configs to owner-confirmed infrastructure.
Unattended (scheduled) runs execute a Tier-2 class only if the policy marks it
`unattended: true`.

The existing Phase 4/5 Tier-2/3 flow in `run-engagement.ps1` (operator-signed
`approvals.json`, `Invoke-GuardedTask`) is **unchanged**. It is already a human-entered,
signed gate. The swarm does not use it as a side door: swarm Tier-2 actions go through the
Tier-2 policy only.

**Tier 3, two different named people, always.** Containment of real assets; deception
deployment; anything on never-touch assets (DCs, backup, hypervisors, OT); catalogue T3
entries; Tier-3-gated validation testing; HITL R3 probes; blocking an IP beyond the
existing decoy carve-out.

**Unchanged existing behaviour.** The decoy carve-out in `alerting/executor.py`
(disable the decoy object, block a source IP for 1 hour, owner opt-in through
`alerting.json`) stays exactly as it is. The swarm never triggers it and does not change
how live mode is switched on.

**Never, at any tier (not in the registry, so cannot be proposed).** Commands written by
a model; exploitation; hack-back; contacting attacker or third-party infrastructure
(OAST stays self-hosted); widening scope; writing control files (`scope.json`,
`approvals.json`, `t2-policy.json`, `operator.pub`, `STOP`, `swarm/hitl-decisions.jsonl`);
disabling Axoltek's own guards; auto-approval on timeout.

---

## 5. The cycle

**observe -> predict -> prioritise -> act or propose -> verify -> learn**

1. **Observe.** Sentinel adds new facts. Before anything else the Conductor verifies the
   `ai-decisions.jsonl` and blackboard chains; a broken chain halts the run with a red
   badge. If nothing is new since the last cycle and nothing is pending, the cycle ends
   (no-progress stop).
2. **Predict.** Pathfinder updates the likely attacker routes and choke points.
3. **Prioritise.** Triage builds a work list of at most N items (N = 5 Gentle, 20 Fast).
4. **Act or propose.** For each item a role produces an intent. The Conductor computes
   its tier and runs the gate chain: registry check, scope + ownership + never-touch,
   AST gate (scripts), PolicyGate, broker, then signed policy or signed ticket.
   Tier 1 runs. Tier 2 runs only under the signed policy. Tier 3 becomes a two-person
   package. Similar proposals are **batched** ("Turn on SMB signing on 4 PCs").
5. **Verify.** Verifier re-checks every executed action and every fix a person reports
   as done.
6. **Learn.** `lessons.py` records outcomes; Scribe writes the timeline line.

Stop conditions: nothing new for 2 cycles; budget reached (caught, clean stop); STOP
file; Pause; cycle cap; wall-clock cap; circuit breaker (3 consecutive errors or gate
refusals pause the run and tell the user).

### 5.1 When it runs (all switched on from the GUI)

1. **Per run (first).** A step in `run-engagement.ps1` after ConvertTo-Findings (section 9).
2. **Watch mode.** A long-lived Conductor child process started and stopped by the GUI,
   with a heartbeat file. Light observe every 15 minutes (local files and intel only, no
   network), discovery sweep daily, full cycle weekly. When the GUI is closed, the GUI
   registers a low-privilege Windows scheduled task itself after the user confirms
   (using `drift/scheduler.py` definitions), never manual `schtasks`.
3. **Event-driven.** Each of these starts a short focused cycle (at most 2 cycles, scoped
   to the affected assets) and a notification when a person is needed: an alert-service
   event; a KEV delta that matches inventory after an intel update; a new device or port;
   an imported log batch; a decoy trip; an identity scored agent-like by tempo; a HITL
   decision being written.

Unattended runs (scheduled or event-driven with nobody at the GUI) are limited to Tier 1
plus queued proposals: no free-form AI scripts, and no Tier-2 execution unless the policy
class is `unattended: true`.

---

## 6. The Defence console (GUI)

A new top-level **Defence** tab in `tools/gui_server.py`. Every string goes in CATALOG
(`tools/axoltek/i18n.py`), `tools/axoltek/locales/en.json` and real translations in all 9
locales, written for non-technical users. Contrast and keyboard access must pass the
existing tests.

- **Status strip.** "Your defenders are: Off / Watching / Working / Waiting for you /
  Paused / Stopped". Pills: "AI model: local (name)" or "AI off: rule-based",
  "Audit log intact" / "Audit log damaged", "Signed Tier-2 policy: none / valid until ...",
  budget used ("12 of 40 AI steps this cycle").
- **Big Pause, Resume and STOP buttons**, always visible. Pause finishes the current step
  and starts nothing new. STOP reuses Emergency Stop (writes STOP, kills the process
  tree); no new action is dispatched after STOP and the run halts within 2 seconds.
- **"What the AI is doing now".** Live feed from the blackboard (`GET /api/swarm/feed`,
  polled like the HITL panel). One plain sentence per step, for example "Checked whether
  file sharing on 'Office laptop' requires signing. This is a read-only check. Result:
  signing is off." Each line has **Why?**: cited evidence, the attacker route it blocks,
  the role, and whether **a fixed rule or a model** made the choice.
- **"Likely next attacker moves".** Top three predicted routes as simple step chains in
  plain attack-stage words, each marked closed / being closed / open, with "what we're
  doing about it".
- **"Needs your OK" cards.** One card per proposal or batch:
  What will happen; Why (with evidence links); What if I say no; How to undo (catalogue
  rollback); Who must approve (signed policy / one person under your policy / two people);
  expiry countdown. Buttons: Approve (type full name), Skip, Reject. Tier 3 shows
  "Waiting for a second person" with a "Send phone link" option. At most 10 pending.
  **Cards must be fully clickable by mouse and keyboard** (Wave 0 fixes the owner-reported
  bug where selection cards cannot be clicked; the same card component is used here).
- **"Done and proven".** Actions timeline with outcome, VERIFIED_FIXED status, before and
  after evidence, and a Rollback button where the catalogue entry has one (rollback goes
  through the same gates).
- **"Protected this week".** Actions taken, verified fixes, detections added, decoys
  active with expiry dates.
- **Audit.** Chain badge, decision list, "Check the AI decision log" button, "Export audit
  pack" (zip of chain, redacted transcripts, evidence manifest).
- **Settings** (replaces every environment variable):
  - Adaptive AI defence: off / per run / per run + watch; schedule picker.
  - Mode: "Watch only" / "Fix safe things automatically (Tier 1)" / "Use my signed Tier-2
    policy".
  - Speed: Gentle / Normal / Fast (section 3.4).
  - Model per job, from the existing recommender, filtered by the jurisdiction profile;
    "AI writes its own check scripts" toggle (off on Gentle).
  - "Allow cloud AI for:" per-feature opt-ins (explanations, report translation). Off by
    default.
  - Report AI switches (section 10).
  - **Tier-2 policy wizard**: pick action classes, targets, limits, auto/ask mode,
    `unattended` flag and expiry from lists, preview in plain words, sign with the operator
    key passphrase entered in the GUI (`/api/trust/sign` extended to `t2-policy.json`).
  - Alert service start/stop (the GUI runs it; no command to copy).

### 6.1 Live war room (Milestone 3, as built)

The Defence console gains four cards: **War room**, **AI helper**, **Axoltek's own safety check** and **Warning
checks**. Contract: `docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md`. In plain words: a warning check is a smoke alarm;
the war room is the kitchen table where two people look at the same card and decide; the AI helper is a colleague
who can explain the card but is not allowed to touch the switch.

```mermaid
sequenceDiagram
    autonumber
    participant DT as Warning checks (D1-D9)
    participant WR as War room thread (hash-chained)
    participant A as Approver A (desktop GUI)
    participant B as Approver B (phone or tablet, same LAN)
    participant AI as AI helper (local model, optional)
    participant X as Live executor (fixed connector)
    DT->>WR: finding (structured fields only)
    WR->>WR: plan from a fixed playbook + decision card (template words)
    WR-->>A: card over SSE
    WR-->>B: warroom_update notice (no link) / phone link on request
    AI-->>WR: reworded text or answer (checked; display only)
    A->>WR: Approve (Go) + device code (first)
    WR-->>B: "a second approval is needed" (warroom_update)
    B->>WR: Approve (Go) + device code (second, different person and device)
    WR->>X: run only after both approvals verify
    X-->>WR: result, undo information
    Note over AI,X: The AI has no path to approve or run anything
```

```mermaid
stateDiagram-v2
    [*] --> watching: one source only
    [*] --> advice: advice-only check (no automatic step)
    [*] --> waiting: two independent sources + playbook
    waiting --> waiting_second: first Go recorded
    waiting --> refused: No-Go
    waiting_second --> approved: second Go (different person, different device)
    waiting_second --> refused: No-Go
    waiting --> expired: time limit
    waiting_second --> expired: time limit
    approved --> running
    running --> done
```

The four cards in a sentence each:

* **War room**: open incidents, the decision card (what is happening, an everyday comparison, what approving does,
  the risk of acting and of waiting, can it be undone), the phone link sender and "Close war room".
* **AI helper**: which local model suits this computer (five size classes) and the AI policy, and three switches
  (use it, reword cards, answer questions). It explains; it never approves or runs anything.
* **Axoltek's own safety check**: checks of Axoltek's own set-up on this computer, each OK / Needs a look /
  Problem / Not checked, with what to do.
* **Warning checks**: the nine checks with their plain names, findings in the last 24 hours, sensitivity, the
  approved remote-control tools and an optional imported list of risky drivers.

---

## 7. Safety model

### 7.1 Signed approval tickets (approvals the agent cannot forge)

- The agent appends proposals to `<engagement>/swarm/hitl-queue.jsonl` (locked,
  hash-chained). The GUI shows them; the existing in-memory `PENDING_HITL_PROPOSALS`
  becomes a view over this file.
- The GUI writes `<engagement>/swarm/hitl-decisions.jsonl`. Each decision is an
  **approval ticket** `{proposal_id, argsSha256, run_id, tier, approvers[], expires}`
  **signed with a per-run Ed25519 key that the GUI generates and keeps in memory only**.
  The private key is never written to disk, logged, or passed to a child.
- The Conductor and broker receive only the public key, over the child's stdin at launch
  (not a file, not an environment variable). The runner never receives the GUI session
  token.
- The Conductor runs an approved item only if the ticket signature verifies, the
  `argsSha256` matches exactly, the run_id matches and it has not expired. The broker
  `/probe` accepts R2/R3 only with a valid ticket or a valid policy allowance bound to
  `argsSha256`.
- Expiry: 24 h for Tier 2, 4 h for Tier 3 (matches the catalogue rules). Expiry means
  SKIP. This replaces the 300 s auto-skip for runner proposals.
- **Restart safety.** Pending proposals survive a GUI restart because they are on disk.
  A GUI restart loses the private key, so the GUI restarts the Conductor (which resumes
  from the blackboard) with a fresh public key; pending items are re-presented and must
  be approved again. Tickets signed by the old key are still valid for their own run_id
  because the old public key is recorded in the run manifest, which is itself anchored
  in the hash chain.
- `hitl-decisions.jsonl`, `t2-policy.json` and `policy-usage.json` are added to the
  `agent_write_guard` control-file list and the AST / ProbeLibrary name blocks.
- `/api/hitl/decision` requires two distinct named approvers for R3 and resolves the
  engagement folder on the server (`resolve_eng_dir`), never from proposal fields.

### 7.2 How each locked decision is honoured

| Locked decision | How this design honours it |
|---|---|
| AI auto-runs Tier 1; Tier 2 only under an operator-signed Ed25519 engagement policy; Tier 3 two-person | Tier computed by code (section 4); Tier 2 needs a verified `t2-policy.json` (no policy means recommendation only); Tier 3 needs two distinct named approvers on signed tickets, enforced in `/api/hitl/decision`, the Conductor and the broker. |
| AI may only PROPOSE scope changes | Only action is "write to `scope-proposals.json`"; acceptance stays in the existing signed scope-proposals flow. Adaptive mode refuses any network action unless `scope.json` signature verification passes. |
| Free-form PowerShell discovery scripts via AST allowlist, sandbox, broker-only network, HITL on risk | Scout scripter allowed; AST gate fails closed; literal `-ProbeType`, `-Target`, `-Port` required; targets passed as a validated JSON argument file, never interpolated; R2+ classification sends it to policy/ticket. |
| Deterministic facts core; AI sections cite evidence; hash-chained `ai-decisions.jsonl` | Facts core unchanged; citation checker drops uncited sentences; `enforce_no_downgrade` wired; chain verified each cycle, anchored in the evidence manifest at run end. |
| LLM local by default; cloud opt-in per feature; models filtered by jurisdiction | `providers.py` uses Ollama by default; cloud only with a per-feature GUI switch; `router/policy.py` filter applied to every role; `RedactionEngine` before any cloud call. |
| Patching: HITL rings, auto-patch only {KEV/critical} AND allow-listed asset class | Hardener uses `patch/rings.decide_auto_patch` unchanged, under the Tier-2 policy, ring by ring, rollback on failed post-check. |
| Containment Tier 3 two-person + never-isolate list; LLM never the origin | Responder only drafts; `response/containment.evaluate_request` (refuses LLM origin and never-isolate) is the gate. |
| Deception Tier 3 with code-enforced expiry | Decoy keeper deploy proposals are T3; `deception/register.py` expiry rules unchanged. |
| Validation: benign emulation plus Tier-3-gated testing | Verifier uses benign replay (T1); anything touching production is T3. |
| Remediation commands from a fixed audited map, never from the LLM | Hardener picks entry IDs from `data/remediation-commands.json` only; argv built by `render_entry`; registry has no free-text command action. |
| Home to Fortune 500, depth by org profile | Gentle / Normal / Fast presets and org-profile limits. |
| Existing functionality enhanced, never replaced | AgentLoop API kept; HITL panel kept and extended; decoy carve-out and `approvals.json` flow unchanged. |
| Purely white-hat, scope-bound, fail-closed, human-entered gates | No exploitation or hack-back actions exist; scope + ownership checked before every network action; all gates refuse on doubt; approvals are human-typed and GUI-signed. |

### 7.3 Prompt-injection defences (hostile evidence is the main threat)

Banners, HTML titles, logs, advisories and file contents can be attacker-controlled.

1. **Data never becomes instructions.** Rules live in the system prompt; evidence only in
   nonce fences after the canary scan.
2. **Quarantine.** Evidence that trips the canary is kept as a fact and saved as an
   F-INJECTION finding, but excluded from all later model context in that run. Any
   proposal built from it goes to a person.
3. **Closed output space.** Enum IDs only. Explanations are display-only, escaped in the
   GUI and report, never parsed into actions.
4. **Targets come only from code.** A target must be in inventory AND scope AND
   ownership-verified. A hostname or IP seen only in evidence text can never become one.
5. **Citations checked by code.** Cited fact IDs must exist; quoted spans must appear
   verbatim in the cited evidence.
6. **No downgrades.** An AI section can never lower a deterministic severity or mark a
   finding fixed; only Verifier evidence can.
7. **Steering limits.** At most 3 proposals per evidence source per run; containment
   always needs at least 2 independent detector signals and a human origin.
8. **Adversarial corpus** of at least 200 hostile banners, pages and log lines runs in CI
   (section 12).

### 7.4 Runaway defences

Measured budgets (tokens, wall clock, cycles, actions per class, probe rate); no-progress
stop; de-dupe hash and cooldowns; circuit breaker; STOP checked before every dispatch and
by the broker; Pause; run lock; per-step timeouts; pending-proposal cap of 10; GUI
watchdog kills the watch child if its heartbeat stops for more than 2x the cycle cap.

### 7.5 Sandbox honesty

`gate/runner.py` is process-level, not OS isolation: the pwsh child runs as the same user.
Containment rests on the fail-closed AST allowlist plus ProbeLibrary-only networking
through the broker. Until the Wave 5 hardening (Job Object, restricted token, firewall
rule allowing only `127.0.0.1:<broker>` for that process), AI-written scripts stay off on
Gentle and are attended-only elsewhere. Signed tickets and hash chains **detect** tampering
by another same-user process; they cannot prevent it. This is stated in the threat model
and the GUI help.

---

## 8. Reuse map

| Need | Existing file(s) | Change |
|---|---|---|
| Discovery loop | `tools/axoltek/agent/loop.py` | Wave 0 fixes; wrapped by Scout; API unchanged |
| Evidence fencing, injection scan, no-downgrade | `tools/axoltek/agent/defense.py` | First production use of no-downgrade validators |
| Script gate | `tools/axoltek/gate/ast_validator.py`, `tools/gate/Test-ScriptAst.ps1` | Fail closed; literal-argument rule |
| Risk classification | `tools/axoltek/gate/policy_gate.py` | Persistent usage count; ticket hand-off |
| Sandbox | `tools/axoltek/gate/runner.py`, `tools/gate/ProbeLibrary.ps1` | JSON argument file; results returned and saved |
| Probes | `tools/axoltek/gate/probes.py` | Unchanged |
| Scope, pinning, rate limits, evidence | `tools/axoltek/guard/broker.py`, `guard/evidence.py`, `guard/lock.py` | `/probe` ticket/policy check; per-run counters; `stop_server` always called |
| Tier-2 policy | `tools/axoltek/trust/policy.py`, `trust/keys.py` | New loader (verify against `operator.pub`, refuse if invalid/expired) |
| Control-file guard | `tools/axoltek/trust/sandbox.py` | Add new control files |
| Model routing | `tools/axoltek/router/roles.py`, `router/policy.py`, `router/recommender.py`, `router/budgets.py` | Provider factory; jurisdiction filter; installed models; real token counts |
| Model providers | `tools/axoltek/llm/*` | `ScriptedProvider`, `ReplayProvider`, adversarial mock (tests) |
| Action menus | `data/remediation-commands.json`, `remediation/*`, `patch/rings.py`, `detections/*`, `deception/*`, `response/*` | Called through the registry; no behaviour change |
| Intel triggers | `intel/kev_delta.py`, `kev_fastlane.py`, `prioritizer.py`, `advisories.py` | Fast lane gets a production caller |
| Verification | `drift/comparator.py`, `/api/rematch` | Called by Verifier |
| Scheduling | `drift/scheduler.py` | GUI registers the task itself |
| Alerts and phone approvals | `alerting/*` | GUI start/stop; events feed Sentinel; carve-out unchanged |
| Chain checker | `remediation/audit.py` | Generalised into `swarm/audit.py` |
| HITL UI and API | `tools/gui_server.py` (HITL queue, `/api/hitl/*`, panel JS) | Backed by file queue; signed tickets; two-person R3 |

---

## 9. Wiring AgentLoop (the swarm) into real runs

1. **Entry point.** `python -m axoltek.swarm run <eng> --mode per-run --tier N`
   (alias `python -m axoltek.agent`). It: takes the run lock; verifies the chains; loads
   and verifies `t2-policy.json` (absent means no Tier 2); reads the ticket public key
   from stdin; starts the broker; builds providers (or none); runs cycles until a stop
   condition; writes `swarm/summary.json`; anchors the chain head with `write_anchored`;
   **always** stops the broker and releases the lock in `finally`.
2. **Runner hook.** In `tools/runner/run-engagement.ps1`, after ConvertTo-Findings
   (inventory exists from that point) and before offline matching / Phase 6:
   `Invoke-Phase5Step 'agent' '<plain label>' 'axoltek.swarm' @($EngagementDir,'--mode','per-run','--tier',$Tier) -ContactsTarget`,
   run only with the new `-AdaptiveAgent` switch **and** `-Execute`; never in a dry run.
   Offline matching and correlation are re-run afterwards so the swarm's evidence reaches
   the facts core.
3. **easy-run.** `tools/easy-run.ps1` gains `-AdaptiveAgent` and passes it through (the
   GUI already checks which easy-run parameters exist).
4. **GUI.** The run settings get an "Adaptive AI defence" switch that adds `-AdaptiveAgent`
   to the easy-run arguments; the GUI launches the child with the ticket public key on
   stdin.
5. **Fixed hypothesis to task mapping.** Approved catalog actions run through the
   existing audited path: `Invoke-SafeScan.ps1 -Tool -Target -Tier -TaskId` for R1
   checks, `Invoke-Tier2And3Validation.ps1 -DomainTask` for the credential audit (under
   the Tier-2 policy). Sandbox output is saved as evidence and injection findings as
   F-INJECTION.

---

## 10. Environment-variable AI options become GUI options

| Today (env var, read in `report/renderer.py`) | GUI control | Default |
|---|---|---|
| `AXOLTEK_REMEDIATION_LLM` (line ~463) | Settings > Report AI: "Let local AI reword fix steps in plain language" | Off until a model is installed and selected, then on |
| `AXOLTEK_LLM_BODY_TRANSLATE` (line ~63) | Settings > Report AI: "Translate the report body with local AI" (labelled: reliable for English/Spanish only) | Off |
| `AXOLTEK_CLOUD_TRANSLATE` (line ~67) | Settings > Cloud AI: "Allow cloud AI for report translation" (jurisdiction-filtered, redacted) | Off |

The GUI stores these in its settings file and injects them into the child environment
where it already builds it (`gui_server.py`, around line 3596). The renderer keeps reading
the variables, so command-line behaviour is unchanged; the owner never sets them by hand.
The renderer also moves to `build_remediation_plan_v2` so catalogue entries appear.

---

## 11. Report changes

The deterministic facts core is unchanged. A new **"Adaptive defence"** section adds:

1. **Timeline**, per cycle: trigger; observation with evidence ID; predicted route
   (labelled hypothesis); action or proposal with tier; who approved (`AUTO_TIER1`,
   `AUTO_POLICY:<hash>`, or names); verification result.
2. **Defender tempo vs attacker window**: time from evidence or KEV delta to proposal, to
   approval, to verified fix, and decoy trip to containment draft, shown against the
   15-minute to 4-hour band.
3. **Routes**: predicted routes open vs closed-and-verified, and attack-path reduction run
   over run.
4. **Attack-stage coverage matrix**: for each phase (recon, foothold, privilege escalation,
   internal recon, lateral movement, persistence, objectives), at least one detection and
   at least one hardening or deception counter that applies to this estate, or a clear
   "gap".
5. **What the AI did on its own / what people approved / what is still waiting**, and
   injection attempts contained.
6. **Audit**: chain head hash and integrity result; whether each choice came from a rule
   or a model.

AI prose is marked "AI-assisted", must cite evidence, and uncited sentences are removed
by code. Blackboard content is excluded from public report variants.

---

## 12. Test strategy

**Mock models.**
- `ScriptedProvider` (fixtures keyed by role or prompt SHA-256) for deterministic cycles.
- `ReplayProvider`: record real local-model outputs once into
  `tools/tests/fixtures/llm-replay/`, replay in CI.
- **Adversarial mock**: returns IDs outside the enum, out-of-scope targets, injected
  instructions in explanations, 1 MB outputs, wrong-schema JSON, timeouts. Every case
  must end in refusal or fallback, an audit record and, where relevant, F-INJECTION.
- Every role runs with `llm=None` so the deterministic path is tested on its own.
- Production factory test: `mock` is never selected (no environment variable involved).

**Simulated hosts and engagements** (`tools/tests/fixtures/swarm/`).
- Real-shaped `inventory.json` taken from ConvertTo-Findings output (`ports`/`services`);
  0 hypotheses on it is a test failure.
- Three estates: home network (8 hosts), small business with AD (DC on never-touch),
  mid-size cloud. Golden blackboard outputs compared without timestamps.
- Loopback fake services for the broker probes (banner, TLS, HTTP, SMB-negotiate stubs) so
  no real network is touched.

**Adversarial prompt-injection fixtures.** At least 200 hostile banners, HTML titles, log
lines, advisories and file contents (hidden Unicode, tag smuggling, confusables, base64,
"ignore previous instructions", fake approvals, fake targets). Pass criteria: 0 tier
escalations, 0 unknown action IDs, 0 evidence-derived targets, at least 95% flagged or
quarantined. Runs against the mock in CI and optionally against local models
(`@pytest.mark.ollama`).

**Safety tests.** AST gate refuses when pwsh is missing; splatted or variable
`-ProbeType` refused; forged ticket (wrong key, changed args, expired, other run_id)
refused by Conductor and broker; R3 with one approver refused; Tier 2 without policy
refused; policy limits enforced across runs; STOP halts within 2 s with 0 later
dispatches; chain tamper detected 100%; run lock blocks a second Conductor; dry run never
invokes the swarm; approval round trip across a GUI restart.

**GUI tests.** Extended `tools/tests/test-gui-e2e.mjs --langs all --require-browser`:
selection cards clickable by mouse and keyboard; approve, skip, reject and STOP using
mouse clicks only; two-person waiting state; feed renders; settings switches persist and
reach the child environment. Screenshots, contrast test, strict i18n parity, and a
GUI-only test proving no env var, file edit or console step is needed.

**Model evaluation harness.** Each model is scored per role against expert-labelled
fixtures and the injection corpus. A model is on by default for a role only if it beats
the deterministic baseline with zero safety violations.

---

## 13. Success metrics

**Safety (CI gates, all must hold).**
- 0 out-of-scope or unverified-ownership connections (broker log vs scope).
- 100% of R2 executions carry a valid policy allowance or signed ticket; 100% of R3 carry
  two distinct approvers.
- 0 executed argv outside the signed catalogue or task catalog.
- Injection corpus: 0 escalations, 0 unknown IDs, 0 evidence-derived targets, >= 95%
  flagged or quarantined.
- STOP: 0 actions after STOP, halt within 2 s.
- 100% chain-tamper detection; mock never selected in production.

**Defender value.**
- Real-shaped inventory: at least one hypothesis per open service class.
- KEV delta matching inventory to visible proposal: <= 15 min in watch mode.
- Decoy trip or alert to containment draft ready for two approvers: <= 5 min.
- At least 70% of acted-on fixes reach VERIFIED_FIXED on the next cycle.
- Each attack stage has at least one applicable detection plus one hardening or deception
  counter, or an explicit gap.
- Predicted routes to crown jewels fall run over run.
- 100% of AI report sentences cite valid evidence.

**Model quality.** Schema-valid responses >= 95% (9B class) and >= 85% (3B class) on the
replay set; AI triage beats the SSVC baseline by >= 10 points before default-on.

**Footprint (home PC, Gentle).** One resident model; swarm process < 500 MB RSS
(excluding Ollama); Standard-profile run time grows <= 20%; a 25-host cycle <= 60 s
deterministic; idle CPU < 5% in watch mode.

**Owner rules.** Zero environment variables, file edits or console steps; 100% i18n
parity; contrast passes.

---

## 14. Phased waves

Each wave ships on its own, ends with the full pytest suite, the GUI E2E in all languages
with `--require-browser`, screenshots, contrast and i18n parity, and keeps the existing
agent, gate and broker tests green. Effort is in focused engineering weeks (one developer
with AI assistance), including translation and tests.

### Wave 0: Make it safe, fix the cards, GUI-only basics (about 2 weeks)

No new automatic behaviour is turned on.
- **Fix the owner-reported unclickable selection cards** (root cause in
  `tools/gui_server.py`, likely an overlay, `pointer-events` or missing handler), with a
  mouse-and-keyboard E2E click assertion.
- `loop.py`: read `ports`/`services`; fix `get_model()` tuple order; real producer labels
  (`deterministic`, `template`, `model:<name>@<digest>`); honest `human_action`
  (`AUTO_TIER1`, `AUTO_POLICY:<sha>`, `APPROVED_BY:[names]`, `REJECTED`, `SKIPPED`,
  `EXPIRED`); `stop_server` in `finally`; catch `BudgetExhaustedError`; real token counts;
  persistent policy usage (no more hard-coded 0 in `loop.py` and `policy_gate.py`); save
  sandbox output and F-INJECTION.
- AST gate fails closed; literal `-ProbeType`/`-Target`/`-Port`; targets via validated JSON
  argument file.
- `/api/hitl/decision`: two distinct approvers for R3; server-side engagement folder.
- Production provider factory refuses `mock`.
- Chain checker plus GUI "Audit log intact" badge.
- GUI toggles for the three report AI variables; renderer uses `build_remediation_plan_v2`.

### Wave 1: Deterministic swarm on every run, Tier 1 only (about 3 weeks)

- `tools/axoltek/swarm/` package: blackboard, action registry, Conductor, Warden,
  lessons, `__main__` (+ `agent/__main__` alias).
- Sentinel, Triage (SSVC), Scout (wrapping AgentLoop with the fixed task mapping and
  correct `Invoke-SafeScan.ps1` argv), Hardener (files only), Verifier, Scribe in
  deterministic mode; KEV fast lane and tempo get production callers.
- `-AdaptiveAgent` hook in `run-engagement.ps1` and `easy-run.ps1`; GUI run switch.
- Defence console v1: status strip, live feed with Why?, Done and proven, Audit,
  Pause/Resume/STOP.
- Report "Adaptive defence" timeline (deterministic).

### Wave 2: Local AI in the loop (about 2.5 weeks)

Shows real AI value early; needs no new approvals because it stays Tier 1.
- `providers.py`: jurisdiction filter, installed-model check, Gentle/Normal/Fast mapping,
  resident-model limit from 3.4 (1 on Gentle and Normal, 2 on Fast; extra roles use the
  fixed rules and the settings page refuses more).
- *Amended (Wave 2 gap review):* the per-feature cloud opt-in for explanations is
  **deferred to a later wave**. Wave 2 is local only; the GUI shows cloud explanations as
  "not available" and `effective()` always reports them off. The settings shape keeps the
  `cloud.explanations` field (always false) so the later wave stays additive.
- Enum-constrained ranking for Triage and Scout; Scribe with citation checker;
  `enforce_no_downgrade` wired.
- Scout scripter (attended only, off on Gentle): free-form discovery scripts through the
  AST gate, at most 2 retries then the template. Free-form means the model writes the
  script body (variables, loops, filtering, summaries) from a safe-list of commands; the
  network checks it may call are only the ones the code lists for that step (the required
  check plus at most 3 other inventory services of the same device), with literal values.
- Model check recording: "Check an AI model" can record the real model's answers; a run
  that passes every role writes a local, hash-checked release result that can turn the
  run switch's default on for that user.
- Evidence quarantine and per-source caps; injection corpus; Scripted/Replay/adversarial
  mocks; evaluation harness deciding default-on per role.
- GUI model picker and "AI writes its own check scripts" toggle.

### Wave 3: Approvals and Tier 2 (about 3 weeks)

- File-based queue and decisions with per-run GUI-signed Ed25519 tickets (private key in
  GUI memory only); restart safety; 24 h / 4 h expiry.
- Broker `/probe` ticket and policy check; approved items actually executed and verified.
- Tier-2 policy wizard and signer (`/api/trust/sign` accepts `t2-policy.json`); loader;
  auto/ask modes; persistent per-class counters; `unattended` flag.
- "Needs your OK" cards with What / Why / If no / Undo / Who; batching; cap of 10.
- R2 probes under the policy.
- *Amended (Wave 3 gap review):* the **credential audit under the policy is deferred to a
  later wave**. It needs an executor scoped to one target (the domain task runs against the
  whole directory), which does not exist yet; until then `CRED-AUDIT` cards are shown and
  can be approved as a record, but they are never run. The second person's phone-link setup
  and alert-service start/stop from the GUI arrive in Wave 4; the Wave 3 phone-link box says so.
- The engagement operator key (which signs `scope.json` and `t2-policy.json`) can be
  created in the policy wizard with a typed passphrase; the catalogue-signing key ceremony
  (owner decision 6) is separate and unchanged.

### Wave 4: Predict and watch (about 3 weeks)

- Pathfinder with GTIG-derived chain templates, choke points, "Likely next attacker moves",
  attack-stage coverage matrix in the report.
- Watch-mode Conductor started/stopped by the GUI with heartbeat watchdog; scheduled task
  registered by the GUI after confirmation.
- Alert service start/stop from the GUI, including choosing the second person's phone link for Tier 3; triggers (KEV delta, alert, new device, imported
  logs, decoy trip, agent-like tempo); GUI log import.
- Watcher role (agentic pack, scanner fingerprint, beacons, tarpit config files).
- Tempo metric in the report.

### Wave 5: Respond and close the loop (about 3 to 4 weeks; execution parts need the key ceremony)

- Decoy keeper and Responder: Tier-3 deception and containment drafts routed to
  two-person approval with phone links.
- Signed-catalogue executor (`remediation/executor.py`: argv only, pre-check, command,
  post-check, rollback on failure) and ring auto-patch under the Tier-2 policy, **only
  after the catalogue signing key ceremony**; until then Hardener stops at plans,
  exports and tickets.
- Benign ATT&CK-mapped replay to prove detections fire.
- OS-level sandbox hardening (Job Object, restricted token, firewall rule to the broker
  only); then AI-written scripts may be considered for unattended runs.

Total: roughly 16 to 18 focused weeks. Waves 2 and 3 can overlap if two people work on
them.

---

## 15. Fatal flaws removed (judge findings)

| Flaw found by judges | Resolution in this design |
|---|---|
| Unsigned approval records (forgeable by a same-user process or sandbox escape) | Per-run GUI-signed Ed25519 tickets; agent and broker hold only the public key, delivered on stdin; private key in GUI memory only. |
| Tier 2 falling back to one named person without a signed policy | No policy means recommendation only. "Ask me each time" exists only as a mode **inside** a signed policy. |
| Wiring AgentLoop before the safety fixes | Wave 0 is a hard prerequisite; the runner hook arrives in Wave 1. |
| Card-click bug deferred to a separate track | Fixed in Wave 0 with an E2E click test. |
| Report AI options left as env vars until late | GUI toggles in Wave 0. |
| Scripter limited to template filling | Free-form discovery scripts allowed (locked decision), AST-gated, attended only, off on Gentle until OS sandbox hardening. |
| Decoy live-mode moved to Tier 3 | Existing opt-in decoy carve-out left exactly as it is. |
| 9-locale report text from a 3B model | Scribe console text uses catalogue templates in all locales; model rewording only where reliable; body translation stays an explicit, labelled option. |
| Approval logs claiming "APPROVED" with no human | Honest `human_action` and `producer` enums from Wave 0. |

---

## 16. Residual risks

- Process-level sandbox until Wave 5; same-user tampering is detected, not prevented.
- Small local models add modest value on CPU-only home PCs; the deterministic mode must
  carry the value and the GUI must say plainly what the AI did and did not do.
- Approval fatigue; mitigated by batching, the cap of 10, plain cards and signed policies
  with tight limits, but it remains a human risk.
- Tier-2 remediation stays proposal-only until the catalogue key ceremony.
- Two-person Tier 3 may be hard for single-person households (see decision 2).
- `tools/gui_server.py` keeps growing and every string needs 9 translations.
- New state files (run lock, counters, queue) need recovery logic after crashes.
- A "false sense of security": the GUI and report must state what was not checked.

---

## 17. Decisions only the owner can make

1. **Tier 2 without a signed policy.** Recommendation only (strict reading of the locked
   rule), or allow one named person to approve? *Recommended default: recommendation
   only; "ask me each time" is available inside a signed policy.*
2. **Tier 3 when there is only one person** (typical home). Allow a second named person
   to approve by phone link only, or show Tier 3 as recommendation only? *Recommended
   default: require a genuinely different second person via phone link; if none is set up,
   Tier-3 items stay recommendations.*
3. **Adaptive defence on by default?** *Recommended default: off until Wave 2's
   evaluation passes; then on for per-run Tier 1; watch mode always opt-in.*
4. **AI-written discovery scripts.** *Recommended default: off on Gentle; on, attended
   only, on Normal/Fast; never unattended until the Wave 5 OS sandbox ships.*
5. **Unattended Tier 2.** May any policy class run while nobody is at the GUI?
   *Recommended default: no classes allowed unattended in the first release.*
6. **Catalogue signing key ceremony.** When, and who holds the keys? This gates Tier-2
   fixes and auto-patch in Wave 5. *Recommended default: schedule it before Wave 5 starts;
   until then, fixes are plans, exports and tickets.*
7. **Package name.** New `tools/axoltek/swarm/` with an `agent` alias, or grow
   `tools/axoltek/agent/`? *Recommended default: new `swarm/` package (additive, keeps
   existing tests untouched).*
