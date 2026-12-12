<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Adaptive defensive swarm, Wave 3: interface contract (lane A / lane B)

Design: `docs/DESIGN-ADAPTIVE-DEFENSIVE-SWARM.md` (sections 4.1, 5, 6 "Needs your OK", 7.1, 7.2, 7.4, 7.5, 12, 13,
14 "Wave 3", 15, 16). Builds on `SWARM-WAVE1-CONTRACT.md` and `SWARM-WAVE2-CONTRACT.md`; everything there still
holds unless changed here. Both lanes code to this file. A change to anything here is made in this file first and
told to the other lane.

Wave 3 limits (both lanes, owner decisions of 2026-12-05):
- **Tier 2 without a signed policy = recommendation only** (decision 1). The AI never runs it. It is queued as a card;
  a named person may still approve it in the GUI, and that approval is a **signed ticket**.
- **Tier 2 under a signed v2 policy**: class mode `auto` runs within limits (`AUTO_POLICY:<sha>`); mode `ask` queues a
  card for one named person. Every Tier-2 execution (any path) needs an **attended** run (`--attended`) **and** a fresh
  owner presence at dispatch. The `unattended` flag exists in the schema but **every class is refused unattended**
  in this release (decision 5): the wizard cannot set it, the loader reads it as `false`.
- **Tier 3 = two genuinely different named people**, the second **only by phone link** (decision 2). Two names typed in
  one GUI session are no longer an approval. No second approver set up = recommendation only.
- **No catalogue command / auto-patch execution** (decision 6). `CATALOGUE-T2-COMMAND`, `CATALOGUE-T3-COMMAND`,
  `AUTO-PATCH`, `CONTAINMENT`, `DECOY-DEPLOY` are queued as **recommendation-only cards** (no Approve button); their
  plans / exports / ticket files are still written by Hardener as in Wave 1. Code and tests never sign the catalogue.
- Executable in Wave 3: `PROBE-HTTP-GET` and `PROBE-SMB-NEGOTIATE` (R2 broker probes) only. `CRED-AUDIT` is a
  recommendation-only card (the fixed `T2-CRED-AUDIT-01` task reads only the computer running the app, so it could
  not check the device a card names). **Tier 3 is approval-only**: a full two-person ticket marks the item
  `APPROVED_LATER` ("approved, not run in this version") and unlocks nothing (8.3).
- Every approval path (new queue, legacy `/api/hitl/*`) ends in a signed ticket; the consumer refuses anything else.
  No auto-approval on timeout: expiry means SKIP (`EXPIRED`).
- Adaptive defence stays off by default (decision 3); watch mode stays refused; AI rules from Wave 2 unchanged; the AI
  may only propose scope changes.
- During development and tests nothing touches the OS, a real network, a real key folder or a real phone: every
  executor, notifier and key location is injectable; tests use temp folders, loopback fakes and an outbox notifier.

## 1. Ownership (no overlap)

| Lane A (core) | Lane B (GUI, runner, report, i18n, docs) |
|---|---|
| `tools/axoltek/trust/**` (new `tickets.py`, `t2policy.py`; `policy.py`; `sandbox.py` names) | `tools/gui_server.py` (only lane B) |
| `tools/axoltek/swarm/**` (new `hitl_queue.py`, `consumer.py`, `cosign.py`; `orchestrator.py`, `executors.py`, `views.py`, `report_view.py`, `explain.py`, `fixtures*.py`, `__main__.py`) | `tools/axoltek/i18n.py` (only lane B) |
| `tools/axoltek/guard/broker.py` (`/probe` ticket + allowance check) | `tools/axoltek/locales/*.json` incl. `en.json` (only lane B) |
| `tools/axoltek/gate/policy_usage.py`, `gate/policy_gate.py` | `tools/axoltek/report/**` |
| `tools/axoltek/agent/loop.py` (ticket hand-off, legacy proposals into the queue) | `tools/runner/run-engagement.ps1`, `tools/easy-run.ps1` |
| `tools/axoltek/alerting/service.py` (only the two `/v1/cosign/<token>` routes, 3.5) | `tools/tests/test-gui-e2e.mjs` (S17), `capture-gui-screenshots.mjs`, `test-gui-contrast.mjs`, `tools/tests/e2e/**` |
| `tools/tests/fixtures/swarm/**` | `docs/**` except this file (CHANGELOG, CONFIGURATION, user guide, THREAT-MODEL), screenshots |
| tests `tools/axoltek/tests/test_wave3_core_*.py` | tests `tools/axoltek/tests/test_wave3_gui_*.py` |

Neither lane edits the other's files. Lane B needing a lane A change (or the reverse) asks for it. The cross-lane
test `test_wave3_integration.py` is written last, by agreement.

## 2. Files on disk

JSON UTF-8 no BOM; JSONL one object per line with `\n`; timestamps ISO-8601 UTC with `Z`. `<eng>` = engagement folder.
Chains use the Wave 1 rule (`prev_entry_sha256` = SHA-256 hex of the previous stripped line, `""` first).

| Path | Writer (always through lane A code) | Agent-protected |
|---|---|---|
| `<eng>/t2-policy.json` | GUI via `t2policy.sign_and_write` (3.2) | yes (already listed) |
| `<eng>/swarm/hitl-queue.jsonl` | Conductor and GUI via `hitl_queue` (3.3), FileLock `hitl-queue.jsonl.lock` | yes, guarded-writer exemption for `axoltek.swarm.hitl_queue` only |
| `<eng>/swarm/hitl-decisions.jsonl` | GUI via `hitl_queue.decide` / `finalize_cosigned` (signed tickets) | yes (already listed); no exemption: the agent process never writes it |
| `<eng>/swarm/cosign.json` | GUI (`request_cosign`) and alert service (`confirm`), FileLock | yes |
| `<eng>/swarm/policy-usage.json` | `PolicyUsageStore` (unchanged format, v2 policies counted by their sha) | yes (unchanged) |
| `<eng>/swarm/archive/t2-policy-<ts>.json` | `t2policy.revoke` | no |

Lane A adds `hitl-queue.jsonl` and `cosign.json` to `trust/sandbox.SWARM_STATE_FILENAMES` (agent write guard + AST /
ProbeLibrary name blocks), not to `CONTROL_FILENAMES`.

### 2.1 `t2-policy.json` v2 (`schema: "axoltek.t2-policy/2"`)

```json
{
  "schema": "axoltek.t2-policy/2",
  "issued_at": "2026-12-06T09:00:00Z", "expires_at": "2026-12-20T09:00:00Z",   // at most 30 days, at least 1 hour
  "operator": "Alex Example",                       // typed full name of the signer (never a placeholder)
  "engagement_id": "example-eng",                   // scope.json engagementId, "" if none; must match at load
  "classes": {
    "PROBE-HTTP-GET":      {"mode": "auto", "limit": 10, "unattended": false},
    "PROBE-SMB-NEGOTIATE": {"mode": "ask",  "limit": 5,  "unattended": false},
    "CRED-AUDIT":          {"mode": "ask",  "limit": 1,  "unattended": false}
  },                                                // keys only from POLICY_CLASSES; limit 1..50
  "allowed_targets": ["192.0.2.10", "192.0.2.0/28"],// each inside scope.json; IPv4 / CIDR only
  "key_fingerprint": "sha256:...",                  // operator key that signed it (must match <eng>/operator.pub)
  "signature": "base64..."                          // Ed25519 over canonical_json(all fields except "signature")
}
```

Policy sha (`AUTO_POLICY:<sha>`, usage counter) = SHA-256 hex of the canonical signed body. A v1 policy
(`axoltek.t2-policy/1`) still verifies and is read as every class `mode: "auto"`, `unattended: false` (AgentLoop
behaviour unchanged); the GUI only ever writes v2.

### 2.2 Queue record (`schema: "axoltek.swarm.queue/1"`, `swarm/hitl-queue.jsonl`)

```json
{
  "schema": "axoltek.swarm.queue/1", "seq": 3, "id": "Q-000003-1a2b3c4d", "ts": ts,
  "kind": "proposal|status",
  // kind "proposal":
  "run_id": "...", "source": "swarm|agent-loop", "card_id": "C-1a2b3c4d",   // items of a batch share card_id
  "action_id": "PROBE-HTTP-GET", "asset": "192.0.2.10",
  "args": {"port": 80, "probe_type": "HTTP-GET"},                          // canonical args (3.1 args_sha256)
  "argsSha256": "...", "tier": 2, "risk": "R2",
  "approval_path": "policy_ask|person|two_people|recommendation",
  "executable": true, "not_executable_key": null,                       // e.g. "swarm.refuse.ceremony_pending"
  "card": {"what": {key,params}, "why": {key,params}, "if_no": {key,params}, "undo": {key,params}, "who": {key,params}},
  "cites": ["R-..."], "evidence_ids": ["ev-..."],
  "created_at": ts, "expires_at": ts,                                    // created + 24 h (tier 2) / 4 h (tier 3)
  // kind "status":
  "item_id": "Q-...", "status": "EXPIRED|DONE|FAILED|REFUSED|SKIPPED|REJECTED", "ticket_id": "T-..." | null,
  "reason_key": "swarm.refuse.*" | "swarm.ticket.*" | null, "outcome_record": "R-..." | null,
  "prev_entry_sha256": "..."
}
```

`approval_path`: `policy_ask` (signed policy, mode ask: one named person), `person` (no policy: one named person may
approve, decision 1), `two_people` (tier 3), `recommendation` (not executable: no Approve button). Batch: items with the
same `action_id`, tier and reason share one `card_id` (max 20 items; tier 3 never batched). **At most 10 pending cards**
(a batch counts as one); an 11th becomes a plain feed recommendation (`swarm.msg.queue_full`), not a card.

### 2.3 Ticket / decision record (`schema: "axoltek.swarm.ticket/1"`, `swarm/hitl-decisions.jsonl`)

```json
{
  "schema": "axoltek.swarm.ticket/1", "seq": 1, "ticket_id": "T-<16 hex>",
  "kind": "decision|first_approval",            // first_approval = tier-3 part 1, never executable on its own
  "item_id": "Q-...", "card_id": "C-...", "run_id": "<run that proposed the item>", "engagement_id": "example-eng",
  "action_id": "PROBE-HTTP-GET", "asset": "192.0.2.10", "argsSha256": "...", "tier": 2,
  "decision": "APPROVE|REJECT|SKIP",
  "approvers": [{"name": "Alex Example", "via": "gui", "at": ts},
                {"name": "Sam Example", "via": "phone-link", "approver_id": "a2", "cosign_id": "CS-...", "at": ts}],
  "issued_at": ts, "expires_at": ts,             // issued + 24 h (tier 2) / 4 h (tier 3)
  "key_id": "<16 hex fingerprint of the GUI session key>",
  "sig": "base64 Ed25519 over canonical_json(all fields except sig and prev_entry_sha256)",
  "prev_entry_sha256": "..."
}
```

One ticket per item (a batch decision writes one per item, same approvers). Tickets are **single use**: the consumer
writes a queue `status` record with `ticket_id`; a ticket id already used is refused (`swarm.ticket.used`).

### 2.4 Session ticket key (never on disk)

The GUI creates one `SessionSigner` (3.1) per GUI process, holds it in memory only, and gives **only its public key**
to each swarm child as **one stdin line** at launch: `AXOLTEK-TICKET-KEY v1 <key_id> <public_b64>\n`. The Conductor
records `{"key_id","public_b64"}` in its `run` start record (`data.ticket_key`, chained). **Execution trusts only the
stdin key of the current process.** A ticket signed by another key (an earlier GUI session) still verifies for the
audit view against chained run records, but is not executed: its card shows "approve again"
(`needs_reapproval: true`, `swarm.ticket.unknown_key`). Pending cards survive a GUI restart (they are on disk).

### 2.5 Additive changes to earlier shapes

- `status.json` / `summary.json` gain `"queue": {"pending_cards": int, "waiting_second": int, "cap": 10}`,
  `"policy": {"state": "none|valid|expired|invalid", "sha256": str|null, "expires_at": ts|null}`,
  `"ticket_key": {"key_id": str|null}`, and `counts` gains `queued`, `approved_done`, `policy_done`, `expired`,
  `ticket_refused`.
- Blackboard `decision` / `outcome` records for executed tier-2/3 items carry `human_action`
  `AUTO_POLICY:<sha>` or `APPROVED_BY:<name>[ + <name>]` and `data.ticket_id` / `data.policy_sha`; outcomes carry
  `data.verified: bool`.
- `report_view.adaptive_section` totals gain `approved_by_people`, `auto_policy`, `waiting`, `expired`; item
  `approved` may now be `APPROVED_BY:...` / `AUTO_POLICY:...` / `EXPIRED`.

## 3. Python API lane B imports from lane A

Wave 1 section 3 rules hold: `eng` already resolved by `resolve_eng_dir`; **never raise** (errors return
`{"ok": False, "error": <code>}`); lazy import, calm "not available" shape if the import fails; no network, no
subprocess (except 3.5 `request_cosign`, which sends one notification through the injectable sender).

### 3.1 `axoltek.trust.tickets`

```python
TICKET_SCHEMA = "axoltek.swarm.ticket/1"
EXPIRY_S = {2: 86400, 3: 14400}
STDIN_PREFIX = "AXOLTEK-TICKET-KEY v1"

class SessionSigner:                          # private key lives only inside this object
    @classmethod
    def generate(cls) -> "SessionSigner"
    key_id: str                               # 16 hex
    public_b64: str
    def stdin_line(self) -> str               # the 2.4 line, with "\n"
    def sign(self, body: dict) -> str         # base64 signature of canonical_json(body)
    # no export of private bytes; __repr__ hides the key; pickling / copy raise TypeError

def args_sha256(action_id: str, asset: str | None, args: dict) -> str
# sha256 hex of canonical_json({"action_id","asset","args"}); probe args are {"port": int, "probe_type": "HTTP-GET"}
def parse_stdin_key(line: str) -> dict | None           # {"key_id","public_key"} or None (malformed)
def verify_ticket(ticket: dict, *, trusted: dict, item: dict, used: set, now=None) -> tuple[bool, str]
# trusted = {key_id: Ed25519PublicKey}; returns (ok, reason_key) with reason_key in swarm.ticket.*:
# ok, malformed, unknown_key, bad_signature, args_mismatch, run_mismatch, item_mismatch, tier_mismatch,
# expired, used, rejected, one_approver, same_person, no_phone_confirm
```

Tier-3 rule in `verify_ticket`: exactly 2 approvers, names different after case/space/accents folding, first `via: gui`,
second `via: phone-link` with a `cosign_id` that `cosign.verify_confirmation` accepts.

### 3.2 `axoltek.trust.t2policy`

```python
SCHEMA_V2 = "axoltek.t2-policy/2"
POLICY_CLASSES = ("PROBE-HTTP-GET", "PROBE-SMB-NEGOTIATE", "CRED-AUDIT", "CATALOGUE-T2-COMMAND", "AUTO-PATCH")
EXECUTABLE_CLASSES = ("PROBE-HTTP-GET", "PROBE-SMB-NEGOTIATE")      # CRED-AUDIT: later wave (8.3)
MODES = ("auto", "ask"); MAX_DAYS = 30; MAX_LIMIT = 50

def wizard_choices(eng) -> dict
# {"ok": True, "classes": [{"id", "label_key", "executable": bool, "reason_key": str|None}],
#  "targets": [{"value": "192.0.2.10", "label": str}],   # in-scope inventory IPs and scope CIDRs only
#  "signed_engagement": bool,                           # <eng>/operator.pub exists
#  "unattended_available": False, "max_days": 30, "max_limit": 50}
def validate_draft(draft: dict, *, eng, now=None) -> dict
# draft = {"operator", "days", "classes": {id: {"mode","limit","unattended"}}, "targets": [str]}
# {"ok": True, "policy": <unsigned 2.1 doc>, "describe": [{key,params}]}   # plain-language preview lines
# {"ok": False, "error": "bad_value"|"name_required"|"no_classes"|"unknown_class"|"not_executable_yet"
#   |"unattended_not_available"|"target_not_in_scope"|"expiry_too_long"|"no_operator_key", "field": str}
def sign_and_write(eng, policy: dict, private_key) -> dict
# re-validates; key fingerprint must match <eng>/operator.pub; writes atomically; re-loads and verifies.
# {"ok": True, "sha256": str, "expires_at": ts} | {"ok": False, "error": "key_mismatch"|"no_operator_key"|"io_error"|"bad_value"}
def load_policy(eng, now=None) -> tuple["LoadedPolicy | None", str]     # (policy, reason_key swarm.policy.*)
def policy_summary(eng, now=None) -> dict
# {"ok": True, "state": "none|valid|expired|invalid", "reason_key": str|None, "sha256": str|None,
#  "operator": str|None, "issued_at", "expires_at",
#  "classes": {id: {"mode", "limit", "used": int, "unattended": False}}, "targets": [str]}
def revoke(eng, by: str) -> dict             # moves the file to swarm/archive/; {"ok": True} | io_error | none
```

`LoadedPolicy` (lane A internal) exposes `.sha256`, `.mode(cls)`, `.limit(cls)`, `.allows_target(ip)` and
`.as_tier2_policy()` for `PolicyUsageStore` / `evaluate_policy_allowance`. Load refuses: bad signature, key not
`operator.pub`, expired, `engagement_id` mismatch, unknown class, target outside scope. Refused = no policy.

### 3.3 `axoltek.swarm.hitl_queue`

```python
PENDING_CAP = 10

def list_items(eng, *, signer_key_id: str | None, now=None, include_done: bool = False) -> dict
# {"ok": True, "cap": 10, "pending_cards": int, "chain": {"ok": bool, "reason": str},
#  "cards": [Card]}   (expired items are marked EXPIRED first, via expire())
# Card = {"card_id", "items": [{"item_id","asset","argsSha256","status"}], "action_id", "tier", "risk",
#         "approval_path", "executable", "not_executable_key", "card": {what,why,if_no,undo,who},
#         "created_at", "expires_at", "expires_in_s": int, "source": "swarm"|"agent-loop",
#         "state": "pending|waiting_second|approved|done|failed|rejected|skipped|expired|refused",
#         "first_approver": str|None, "cosign": {"state": "none|sent|confirmed|expired|refused", "approver_name": str|None},
#         "needs_reapproval": bool, "decided_by": [str], "evidence_ids": [...], "cites": [...]}
def decide(eng, card_id: str, decision: str, *, approver: str, signer, now=None) -> dict
# decision APPROVE|REJECT|SKIP. APPROVE needs a real typed name (Wave 0 approver rules) and executable=True.
# tier 2 APPROVE -> one signed ticket per item: {"ok": True, "state": "approved", "ticket_ids": [...]}
# tier 3 APPROVE -> signed first_approval: {"ok": True, "state": "waiting_second"}
# REJECT / SKIP (any tier, name optional, "gui" if none) -> signed decision: {"ok": True, "state": "rejected"|"skipped"}
# errors: not_found, not_pending, expired, name_required, not_executable, same_person, io_error, chain_broken
def finalize_cosigned(eng, *, signer, now=None) -> dict
# For each waiting_second card whose cosign is confirmed and verified: writes the final 2-approver ticket.
# {"ok": True, "finalized": [card_id]}  (idempotent; never adds a human act, both acts are already recorded)
def submit_external(eng, proposal: dict) -> dict
# Legacy /api/hitl/submit-proposal: strips server-only fields, binds argsSha256, computes tier/approval_path in code.
# {"ok": True, "item_id": str, "card_id": str, "needs_two": bool} | duplicate_id | bad_value | queue_full | io_error
def expire(eng, now=None) -> dict              # {"ok": True, "expired": [item_id]}
```

### 3.4 Consumer and Conductor (lane A internal; lane B relies on behaviour)

`swarm/consumer.py` runs at every cycle start and before the run ends, and is the whole of `apply` (5). For each
approved item: verify the ticket (3.1, trusted = stdin key only), the item chain, `argsSha256` recomputed from `args`,
then the full gate chain again (registry, scope + ownership + never-touch, STOP, Pause, attended + owner present for
tier >= 2, executable, broker with the ticket), dispatch through the fixed executor, save evidence, write `decision` +
`outcome` (`human_action` `APPROVED_BY:...`), verify (`data.verified`), write the queue `status`. Policy `auto` items go
through `PolicyUsageStore.check_and_consume` (no broker allowance exists; 8.3). Any doubt = not run, card stays
or becomes `refused` with a `swarm.refuse.*` / `swarm.ticket.*` reason. Unattended runs only queue.

`guard/broker.py`: `GuardBroker(..., ticket_verifier=None)`. `authorize(proposal, args_sha256=..., ticket=...)` is
in-process only (the consumer): an R2 proposal of tier 2 is approved only with a Tier-2 ticket that verifies for
`args_sha256(<PROBE-...>, target, {"port","probe_type"})` (APPROVE, unused). R3 is never approved by a ticket. The HTTP
`/probe` route ignores any `ticket` / `allowance_id` field and always answers `NEEDS_HITL` for R2 / R3. STOP and rate
caps unchanged. Legacy proposals reach the queue only through the GUI submit endpoint
(`/api/hitl/submit-proposal` -> `submit_external`, `source: "agent-loop"`), or through one opt-in path in
`agent/loop.py`: `AgentLoop(queue_hitl=True)` (off by default; no production caller turns it on in this release, the
swarm Conductor queues its own items) hands an R2 / R3 `NEEDS_HITL` result to the same `submit_external` (fixed
mapping, `source: "agent-loop"`, labels can only raise the tier). With `queue_hitl` off a `NEEDS_HITL` result is only
logged, as before. Queued items are executed only through the consumer.

Defence in depth (gap review): `AgentLoop(..., tier2_check=None)` and `PolicyGate(..., present_check=None)` use a signed
Tier-2 policy only while that check returns `True` (attended run, owner present now). Missing, `False` or an exception:
the policy is not used and not counted, and the step needs a person. The Conductor passes `consumer.present`.

### 3.5 `axoltek.swarm.cosign` (second person by phone link)

```python
def list_second_approvers(eng, *, first_approver: str) -> dict
# {"ok": True, "approvers": [{"id","name","channel_kind"}],     # alerting.json approvers whose name differs
#  "service": {"configured": bool, "public_base_url_set": bool}} # no network; lane B adds its own running probe
def request_cosign(eng, card_id: str, *, approver_id: str, send=None, now=None) -> dict
# Card must be tier 3 and waiting_second. Mints one single-use token (hash only stored in swarm/cosign.json),
# link TTL = min(card expiry, alerting linkTtlMinutes), sends it ONLY to that approver's channel.
# {"ok": True, "cosign_id": str, "expires_at": ts, "channel_kind": str}   # the link is never returned
# errors: not_found, not_tier3, not_waiting, no_second_approver, same_person, service_not_set_up, send_failed, expired
def cosign_status(eng, card_id: str) -> dict   # {"ok": True, "state": "none|sent|confirmed|expired|refused", "approver_name"}
def verify_confirmation(eng, cosign_id: str, *, card_id: str) -> bool
def render_get(eng, token: str, lang: str = "en") -> str      # alert service page; never confirms
def confirm(eng, token: str, form: dict, now=None) -> str     # typed name must equal the registered approver; CSRF
```

`alerting/service.py` gains `GET`/`POST /v1/cosign/<token>` calling `render_get` / `confirm` (same bind, netguard,
attempt limits as `/v1/approve`). Default `send` uses `alerting.notify.Notifier` with the approver's channel; tests and
E2E inject `fixtures.OutboxSender(path)` (writes the message to a sandbox file, sends nothing).

### 3.6 `axoltek.swarm.views` / `fixtures` (additions)

- `get_status(eng)`: 2.5 fields. `get_feed` / `get_why`: new message keys (section 6); `get_why` gains
  `"approval": None | {"path", "ticket_id", "approvers": [str], "policy_sha": str|None, "verified": bool}`.
- `fixtures.make_demo_run(eng, "approvals")`: finished run plus a queue with 1 `person` tier-2 card, 1 `policy_ask`
  card, 1 batch of 3, 1 tier-3 `two_people` card (agent-loop R3 probe), 1 `recommendation` card (ceremony pending),
  1 expired, 1 done with `APPROVED_BY`. RFC 5737 addresses, example names.
- `fixtures.make_demo_policy(eng)`: throwaway operator key (temp, never `~/.axoltek`), `operator.pub` in that sandbox
  engagement, a valid v2 policy. `fixtures.make_demo_alerting(eng)`: two example approvers. `fixtures.OutboxSender`,
  `fixtures.confirm_cosign_from_outbox(eng, outbox, name)` (simulated phone, tests and E2E only).

## 4. HTTP endpoints (lane B adds to `gui_server.py`)

Wave 1/2 rules: `resolve_eng_dir(..., allow_examples=True)`; POSTs inside the session-token / CSRF guard; lane A errors
become `error_key: apr.api.<error>` / `t2w.api.<error>`; never raise to the browser. New routes in
`SWARM_APPROVAL_GET_ROUTES` / `SWARM_APPROVAL_POST_ROUTES` (earlier route sets stay pinned).

| Method, path | Calls |
|---|---|
| GET `/api/swarm/queue?eng=` | `hitl_queue.finalize_cosigned(eng, signer=SIGNER)`, then `list_items(eng, signer_key_id=SIGNER.key_id)` |
| POST `/api/swarm/queue/decide` `{engagementDir, cardId, decision, approver}` | `hitl_queue.decide(...)` |
| GET `/api/swarm/queue/second-approvers?eng=&cardId=` | `cosign.list_second_approvers(eng, first_approver=card.first_approver)` + existing alert-service running probe |
| POST `/api/swarm/queue/cosign` `{engagementDir, cardId, approverId}` | `cosign.request_cosign(...)` |
| POST `/api/swarm/apply` `{engagementDir}` | launches `python -m axoltek.swarm apply <eng> --ticket-key-stdin --attended --speed <s>` (stdin = `SIGNER.stdin_line()`, then closed); refused while a run / maintenance is active or STOP exists; tracked for Emergency Stop |
| GET `/api/swarm/policy?eng=` | `t2policy.policy_summary(eng)`, `t2policy.wizard_choices(eng)` |
| POST `/api/swarm/policy/preview` `{engagementDir, draft}` | `t2policy.validate_draft(draft, eng=eng)` |
| POST `/api/trust/sign` `{engagementDir, filename: "t2-policy.json", draft, passphrase, signerName}` | `validate_draft` -> existing key pick by `operator.pub` fingerprint -> `load_private_key` -> `t2policy.sign_and_write`. Passphrase never logged, stored or sent to a child. Old `scope.json` / `approvals.json` behaviour unchanged |
| POST `/api/swarm/policy/revoke` `{engagementDir, by}` | `t2policy.revoke(eng, by)` |
| `/api/hitl/pending`, `/api/hitl/submit-proposal`, `/api/hitl/decision` (existing) | become views over the queue: `list_items` (source agent-loop, old field names kept), `submit_external`, `decide`. The 300 s auto-skip is removed (24 h / 4 h expiry). `operator2` is no longer an approval: tier 3 answers `{"ok": true, "state": "waiting_second"}` and the card offers "Send phone link" |
| POST `/api/run-assessment` (existing) | adaptive execute run: if `easy_run_supports("TicketKeyStdin")` add `-TicketKeyStdin`, Popen with `stdin=PIPE`, write `SIGNER.stdin_line()`, close stdin. Otherwise the run starts without a key (approvals wait for "Do approved steps now") |

`SIGNER = SessionSigner.generate()` once per GUI process (lazily). Card UI: What / Why / If no / Undo / Who, expiry
countdown, Approve (typed full name) / Skip / Reject, mouse and keyboard; `recommendation` cards have no Approve;
`waiting_second` shows "Waiting for a second person" + "Send phone link" (the link is never shown in the GUI);
`needs_reapproval` shows "Approve again". "Do approved steps now" button calls `/api/swarm/apply`. Policy wizard in
Defence settings: classes, targets, mode, limits, expiry from lists, `unattended` shown disabled with its reason,
plain-language preview, passphrase field, sign.

## 5. CLI and runner switches

```
python -m axoltek.swarm run   <eng> ... (Wave 2 flags) [--ticket-key-stdin]
python -m axoltek.swarm apply <eng> --ticket-key-stdin [--attended] [--speed s] [--no-network]
```

`--ticket-key-stdin`: read exactly one line from stdin (5 s timeout). Missing / malformed = no key: nothing approved is
executed (`swarm.msg.no_ticket_key`), the run continues tier 1 + queueing. `apply` = lock, chain checks, policy load,
broker, consumer only (no observe / new proposals), verify, summary; same exit codes (Wave 1 section 4) with `2` also
for "no key". Without `--attended` nothing tier >= 2 runs.

**run-engagement.ps1** (lane B): `[switch]$TicketKeyStdin` (Advanced, the app sets it). Read the line once at script
start (`[Console]::In.ReadLine()`, only with the switch) into a script variable; in step 4d add `--ticket-key-stdin`
and pipe that line to the swarm child (`Invoke-Phase5Step` gains `-StdinLine`). Never written to a file, log or
environment variable. **easy-run.ps1**: `-TicketKeyStdin` passed through only with `-AdaptiveAgent` on an execute run;
easy-run does not read stdin itself (run-engagement runs in the same process and reads it).

## 6. Message keys and i18n ownership

Lane A appends to `explain.MESSAGE_KEYS` / `MESSAGE_PARAMS` (lane A test: every emitted key listed; lane B test: every
listed key has English + 9 real translations):

- `swarm.msg.`: `queued` {asset, action_key, tier}, `batch_queued` {count, action_key}, `queue_full`,
  `approved_done` {asset, action_key, names}, `policy_done` {asset, action_key}, `approved_verified` {asset, action_key},
  `ticket_refused` {asset, reason_key}, `expired` {asset, action_key}, `no_ticket_key`, `policy_loaded` {expires},
  `policy_refused` {reason_key}, `waiting_second` {asset, action_key}, `reapproval_needed` {asset}.
- `swarm.ticket.`: every `verify_ticket` reason (3.1).
- `swarm.refuse.`: add `unattended`, `owner_away`, `ceremony_pending`, `later_wave`, `policy_limit`, `policy_class`,
  `policy_target`, `ticket_invalid`, `queue_full`, `not_executable`, `no_ticket_key`.
- `swarm.card.`: `what.<action>`, `why.<reason>`, `if_no.<action>`, `undo.<action>` for every registry tier-2/3 id,
  `who.policy_ask`, `who.person`, `who.two_people`, `who.recommendation` (exact list in `MESSAGE_KEYS`).
- `swarm.policy.`: `state.{none,valid,expired,invalid}`, `mode.{auto,ask}`, `err.<validate_draft error>`,
  `refused.<load reason>`, `describe.*` (preview lines), `unattended_off` (why the box is disabled).
- `swarm.cosign.`: `state.<state>`, `err.<request_cosign error>`, `page.*` (phone page text; rendered by lane A
  through `axoltek.i18n`).

| Prefix | Content decided by | Used for |
|---|---|---|
| `swarm.*` | lane A (list above + earlier waves) | feed, Why?, cards, policy preview, phone page, report timeline |
| `apr.*`, `help.apr_*.{title,what,when,safe,skip}` | lane B | "Needs your OK" cards chrome, buttons, phone-link dialog, "Do approved steps now", `apr.api.*` errors |
| `t2w.*`, `help.t2w_*.{title,what,when,safe,skip}` | lane B | Tier-2 policy wizard, signer, revoke, `t2w.api.*` errors |
| `dfc.*` (new keys only) | lane B | status pills "Signed Tier-2 policy: none / valid until ...", queue counts |
| report `adapt.*` (new keys) | lane B | approvals summary line (by people / by policy / waiting / expired) |

Every new control gets an (i) help entry in the five-part format. Plain wording, no overclaims: say a signed policy
is needed for anything automatic at Tier 2, that nothing Tier 2 runs while you are away, that two different people
are needed for Tier 3 with the second on their phone, that fix commands are not run yet (only plans), and that
signatures detect tampering by other programs on this PC but cannot prevent it (design 7.5).

## 7. Tests

- Lane A `test_wave3_core_*.py`: signer (no private export, no pickle), args hash, ticket verify matrix (wrong key,
  changed args, other run_id, expired, reused, rejected, one approver for T3, same person twice, no phone confirm);
  v2 policy validate / sign / load / refuse (expired, wrong key, other engagement, unknown class, out-of-scope target,
  `unattended: true` read as false); usage limits across runs; queue chain, cap 10, batching, expiry; consumer runs
  only ticketed / policy items, only attended + present, never catalogue / patch / containment / decoy; broker `/probe`
  R2/R3 with and without ticket / allowance; legacy agent-loop proposals through the queue; cosign mint / confirm /
  single use / attempt limit via `OutboxSender`; restart: pending survive, old-key tickets not executed; STOP halts
  with 0 dispatches; golden blackboards for earlier scenarios unchanged. Fake executors only.
- Lane B `test_wave3_gui_*.py`: endpoints + error keys, `SessionSigner` never serialised (no key bytes in responses,
  logs, settings, child env or argv), stdin delivery argv/Popen, legacy `/api/hitl/*` wrappers (no `operator2`
  approval), `/api/trust/sign` for `t2-policy.json` with a temp key folder, runner/easy-run `-TicketKeyStdin` present
  and dry-run guarded, report approvals line + public exclusion, i18n parity incl. new `MESSAGE_KEYS`, help entries,
  no-file-instructions lint.
- E2E `S17` (`--langs all --require-browser`) on `make_demo_run(eng, "approvals")` + `make_demo_policy` +
  `make_demo_alerting` with `OutboxSender`: cards render with What / Why / If no / Undo / Who; approve / skip / reject
  by mouse and by keyboard; recommendation card has no Approve; two-person waiting state, "Send phone link", simulated
  phone confirm -> finalised; policy wizard preview and sign (sandbox key, test passphrase constant); cap and expiry
  text. Screenshot ids `defence-approvals`, `defence-policy-wizard`; contrast for both.

## 8. Implementation notes and deviations

(Each lane records its own here, as in Waves 1 and 2.)

### 8.1 Lane A (core): notes and deviations

- **Tier 3 never runs.** A valid two-person ticket (GUI first approval plus a confirmed phone link) is verified in full and the item gets the queue status `APPROVED_LATER`. The blackboard gets a `RECOMMENDED` decision with `APPROVED_BY:[...]` and the new message key `swarm.msg.approved_later`. Nothing is dispatched. In `list_items`, `APPROVED_LATER` is its own final card state `approved_later` (see 8.3; it leaves the open list).
- **`verify_ticket(..., cosign_check=None)`.** This extra keyword argument confirms the phone-link record (`cosign.verify_confirmation`). Without it, a Tier-3 ticket is refused with `no_phone_confirm`.
- **Stricter approver names.** `tickets.is_real_name` refuses bare role, system and tool words ("admin", "root", "system", "AI", "gui", "owner" and similar), in addition to the governance rules. The only non-person label a ticket may carry is `gui`, on a REJECT or SKIP made without a typed name (`tickets.NO_NAME_LABEL`).
- **New message keys.** `swarm.msg.approved_later` and `swarm.msg.approved_waiting` were added: an approved step is waiting for the owner to be present, for the time window, for "no network" to be lifted, or for a rate limit. Lane B owns their translations.
- **Status counts.** `queued`, `approved_done`, `policy_done`, `expired` and `ticket_refused` were added to `counts`. `status.json` also gains `queue`, `policy` and `ticket_key{key_id}`, as in section 2.5. `run_started` data carries `ticket_key` (public half only) and `apply_only` only when they are set, so the goldens are unchanged.
- **Signed policy, `auto` mode.** This path goes through `AgentLoop.evaluate_and_log`, which runs the guard broker and `PolicyUsageStore.check_and_consume` with the real persistent count. It writes an ai-decisions record with `AUTO_POLICY:<sha>` and the usage anchor. There is no separate broker allowance on this path (the unused `grant_allowance` side door was removed, 8.3). Limits hold across runs (tested).
- **`apply`.** It reads the inventory first (`Sentinel.observe`, for never-touch flags and host names), then runs only approved items through the full gate chain again. It never plans new steps.
- **Report view.** `adaptive_section()` gains a separate `approval_totals {approved_by_people, auto_policy, waiting, expired}` instead of extending `totals`, because the Wave 1 view test pins the exact `totals` key set. `auto_done` excludes steps run by people or by the policy.
- **Legacy submissions (`submit_external`).** A tool that is not one of the fixed probe or cred-audit mappings (for example a scanner name) becomes a `CATALOGUE-T2-COMMAND` recommendation card: not executable, ceremony pending. It becomes `CATALOGUE-T3-COMMAND` when any rule raises it to Tier 3. Such cards never carry the submitted command text, only `{tool, args_sha256}`.
- **`alerting/notify.py`.** Additive changes only: the `cosign_request` event class, the `CS-` package id and the `/v1/cosign/<token>` link pattern. `/v1/cosign/` sits behind the same netguard and rate limit as `/v1/approve/`, and its GET page never confirms anything.
- **Queue chain.** Like the blackboard, an edit to the newest line of `hitl-queue.jsonl` or `hitl-decisions.jsonl` cannot be seen from the chain alone. Execution does not depend on it: every ticket is Ed25519-signed by the session key, and the consumer recomputes `argsSha256` from the item's own fields. An edited item or ticket is therefore refused (tested).
- **Not executable until the owner acts.** Catalogue and patch actions stay recommendation-only until the owner's key ceremony in the GUI. Containment and decoy actions stay recommendation-only until a later wave. `unattended` is always refused by the policy wizard and loader.

### 8.2 Lane B (GUI, runner, docs): notes and deviations

- **No lane A module.** When `axoltek.swarm.hitl_queue` cannot be imported, the old in-memory approvals
  panel stays as it was, except that a Tier 3 item there is refused with `hitl.api.phone_required`: two
  names typed in one app session are no longer an approval. The new `/api/swarm/*` routes answer 503 with
  `apr.unavailable` / `t2w.unavailable`.
- **Phone page served by the alert service.** `cosign.request_cosign` sends a link that only works while
  the alert service runs, so the GUI checks it first (`service_not_running`, 409) before calling lane A.
  `APR_COSIGN_SEND` and `APR_SERVICE_PROBE` in `gui_server.py` are test seams (the E2E launcher points them
  at an outbox file on loopback); they are `None` in normal use.
- **`/api/swarm/apply`** also needs the usage agreement (same AUP gate as Run) and refuses while a run or a
  maintenance job is busy (`busy_run`, `busy_maintenance`). The ticket key goes on stdin only.
- **Operator key from the GUI (gap review).** When `<eng>/operator.pub` is missing the wizard shows
  `t2w.need_operator_key`, which points to the "Create the operator key" box in the same card. The box takes the
  person's name and a typed passphrase (twice, at least 10 characters), warns that the scope is signed and no longer
  changes from the app, asks for confirmation and calls `/api/trust/init-keys` with `guiCreate: true`. That mode
  needs a real name, a readable `scope.json` and no run in progress; it never writes an unencrypted key and never
  rotates an existing one. The passphrase fields are always cleared. This is the engagement's operator key (it signs
  `scope.json` and `t2-policy.json`). Owner decision 6 is about the catalogue-signing key for the fix-command list,
  which is a different key and stays the owner's own ceremony; an earlier note here wrongly used decision 6 to keep
  this key out of the GUI.
- **Old Tier-3 "second name" field removed** from the older approvals panel (`hitl-name2`); the older
  `/api/hitl/*` routes read and write the new queue when lane A is present (`waiting_second` after the
  first approval, 409 `not_pending` for a second approve in the same session).
- **Legacy tests.** The older HITL tests now force the in-memory path with an autouse fixture, so they keep
  testing that path; the queue path is covered by `test_wave3_gui_console.py` and E2E S14/S17.
- **Screenshots.** `SHOTLIST.json` / `docs/user/SHOTS.json` gain `defence-approvals` and
  `defence-policy-wizard`, with a `demo-approvals` setup step that seeds synthetic cards
  (`fixtures.make_demo_run(..., "approvals")`, `make_demo_alerting`, `make_demo_policy` with a throwaway
  key) in the sandbox only.
- **Card re-render.** A card whose state changed is always rebuilt, and keyboard focus moves to its first
  button, so a focused card never keeps a stale state.
- **E2E clock.** Helpers that write queue or phone-link data install the GUI launcher's simulated clock;
  otherwise their records look expired to the GUI.
- **User-docs token check.** `hard_tokens` in `test_user_docs_i18n.py` no longer treats "OK" as an
  untranslatable token: it is the ordinary word in the translated label "Needs your OK".
- **Open item.** The older approvals panel still shows **Approve** on a `waiting_second` item; the server
  refuses it (409), but the button could be hidden.

### 8.3 Integration (both lanes): notes and fixes

- **Cross-lane test.** `tools/axoltek/tests/test_wave3_integration.py` drives one story through the real GUI
  handlers and the real swarm core with fake probes only: a normal run queues cards; a named person approves a
  Tier-2 card in the GUI (signed ticket); a Tier-3 card waits for a second person, who confirms on a simulated
  phone (outbox test double) and the GUI finalises it; "Do approved steps now" builds the documented `apply`
  argv and hands over only the public key line, which is fed to the swarm CLI parser and `read_ticket_key`; with
  the owner heartbeat set through the GUI route, exactly the approved Tier-2 probe runs once and Tier 3 never
  runs; the report shows the approvals line. It also checks the legacy `/api/hitl/*` routes feed the same queue
  (`operator2` never recorded as an approver), that nothing runs without the owner heartbeat, and that the
  runner switch reaches the swarm child. Every child launch in that file is replaced by a fake.
- **Fix: report approvals line.** The renderer read the approvals counts from `totals`, but lane A writes them to
  `approval_totals` (8.1), so the line never appeared for a real run. The renderer now reads `approval_totals`
  (falling back to `totals` for older or hand-made sections).
- **Fix: "Do approved steps now" button.** It was enabled by a Tier-3 card in state `approved` (= approved for a
  later release, `APPROVED_LATER`), although nothing at Tier 3 runs. It is now enabled only by an approved Tier-2
  card.
- **Behaviour to know.** The GUI queue list shows open and approved cards only (`include_done=False`); finished,
  skipped, rejected and expired cards leave the list and stay in the files and the Why? view. The report's
  approvals line counts the latest swarm run only (Wave 1 rule: the report shows the latest run), so a later
  `apply` that runs nothing shows `0` approved by people for that run.

### 8.3 Review fixes (2026-12-06)

- **Claim before run.** The consumer writes a `CLAIMED` status line (under the queue lock, with the ticket id) before
  it dispatches. If that line cannot be saved nothing runs and the card stays approved. Only `DONE` / `FAILED` with
  the same ticket may follow `CLAIMED`. A claimed item without a final line shows as card state `interrupted`
  ("stopped before finishing"): it never runs again and its ticket cannot be reused. `os.replace` on Windows is
  retried briefly on `PermissionError`. `propose` keeps `STATUS_HEADROOM` (1000) lines free so status lines always fit.
- **Tier 3 is approval-only.** `make_ticket_verifier` and `GuardBroker.authorize` accept tier 2 only. A two-person
  ticket gives `APPROVED_LATER` (card state `approved_later`), never a broker approval.
- **Ticket checks.** `verify_ticket(..., engagement_id=...)`: the ticket's signed engagement id must equal the one in
  `scope.json`. The verifier also re-checks never-touch and owner presence.
- **Phone link.** The request is bound to the current first-approval ticket (`first_ticket_id`); the confirmation
  carries an HMAC with the alert service key, must be later than the first approval, and a cosign id is used once.
  The confirm POST is refused when the browser carries the app's session cookie (same browser as the GUI).
  Link lifetime: `packages.cosignLinkTtlMinutes` (default 15, at most 60). Names that mix scripts are refused and look-alike
  letters (Cyrillic / Greek) count as the same person.
- **Never-touch from cycle 1.** `SwarmContext.never_touch` and `submit_external` read the inventory record directly
  (fail closed) instead of an empty cache.
- **CRED-AUDIT** is not executable (no default launcher; never dispatched).
- **Declined steps.** A step rejected (30 days) or skipped (1 day) is not proposed again during that cool-down.
- **Signed policy `ask` limit.** At most `limit` claimed `policy_ask` items per class since the policy was issued;
  more are refused with `swarm.refuse.policy_limit`.
- **Counts.** `pending_cards` counts unexpired `pending` / `waiting_second` cards only; expiries written by the GUI
  during a run are counted in the run's totals. `apply` paused past its wall clock ends with `wall_clock`.
- **GUI.** A queue read error shows `apr.read_error` (never "Nothing waiting"); the count pill is computed from the
  cards; the policy form is turned off without an operator key; the legacy panel hides Approve for a step that cannot
  run or waits for a second person.

### 8.4 Gap review fixes (2026-12-06)

- **Presence in the core (defence in depth).** `AgentLoop(tier2_check=...)` and `PolicyGate(present_check=...)`
  refuse a policy-approved R2 step (answer `NEEDS_HITL`, policy not counted) unless the check returns exactly `True`
  now; a missing, false, non-boolean or failing check counts as "not present". A gate handed to the loop cannot
  weaken the loop's rule. The Conductor passes `consumer.present` (attended run, owner present).
- **List full.** At the cap (`PENDING_CAP`, 10 cards) the "Needs your OK" card shows a translated note
  (`apr.queue_full`); the run's own refusal is `swarm.msg.queue_full`. E2E S17 fills the queue and checks both.
  The note uses the new `open_cards` count from `list_items` (cards waiting for a person, for a second person, or
  approved and waiting to run), the same rule `propose` uses to refuse; the "N waiting" pill still counts only
  cards that need a decision.
- **Second person setup.** Choosing the second person's phone link and starting the alert service from the app
  come in Wave 4 (with alert-service start and stop). The phone-link box says so plainly (`apr.phone_later`) instead
  of pointing the user at files or a console.
- **Credential audit under the policy** is deferred (see the design, section 14, Wave 3): it needs a target-scoped
  executor that does not exist yet. `CRED-AUDIT` stays not executable.
- **E2E S17** decides cards with real mouse clicks (CDP `Input.dispatchMouseEvent`) and by keyboard (Tab to the
  button, then Enter or Space), creates the operator key through the wizard and checks the cap text. The contrast
  test also measures every approvals card state and the wizard rows in light and dark themes.