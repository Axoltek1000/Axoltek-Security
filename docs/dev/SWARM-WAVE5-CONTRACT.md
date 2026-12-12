<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Adaptive defensive swarm, Wave 5: interface contract (lane A / lane B)

Design: `docs/DESIGN-ADAPTIVE-DEFENSIVE-SWARM.md` (sections 4 Responder / Decoy keeper / Hardener / Verifier / Watcher,
4.1, 6 "Needs your OK" and "Done and proven", 7.1, 7.2, 7.5, 11, 12, 13, 14 "Wave 5", 15, 16). Builds on
`SWARM-WAVE1..4-CONTRACT.md`; everything there still holds unless changed here. Both lanes code to this file. A change
to anything here is made in this file first and told to the other lane.

Wave 5 limits (both lanes, owner decisions of 2026-12-05):
- **Nothing executes before the owner's catalogue key ceremony (decision 6).** The ceremony is done by the owner in
  the GUI (section 3.1). Code and tests never perform it on the real key store; tests and E2E use a throwaway root in a
  temp folder only. Until it is `active`, catalogue and patch cards stay `recommendation` with
  `swarm.refuse.ceremony_pending` (Wave 3 behaviour, unchanged) and the Hardener stops at plans, exports and tickets.
- **Execution trust comes from the ceremony key only.** The executor loads the catalogue with the ceremony public key
  and the ceremony signature file as the ONLY trust inputs. `operator.pub`, `$AXOLTEK_CATALOGUE_PUBKEY`,
  `data/keys/remediation-catalogue.pub` and a `.sig` next to the repo catalogue never enable execution (they may still
  show "signed" on the existing `/api/remediation/catalogue` page). The ceremony never writes into the repository.
- **Argv only, from the signed catalogue only.** Commands are `RenderedCommand` argv from `catalogue.render_entry`
  (shell never used; the LLM never picks, edits or words argv). Pre-check, command, post-check, rollback on failure.
- **Tier 2:** only under a verified `t2-policy.json` (auto or ask), attended `apply` only (decision 1 and 5; no class
  may be `unattended`). Without a policy a Tier-2 card is a recommendation; a named person may still decide it in the
  queue as a record (Wave 3 rule), but it does not run.
- **Tier 3:** two genuinely different named people, the second by phone link / signed ticket (decision 2); otherwise a
  recommendation. Containment and decoy deployment are **packages for people**: approval releases the reviewed files
  (runbook, DFIR pack, decoy plan); Axoltek never isolates a device or places a decoy itself. The Wave 4 decoy
  carve-out in `alerting/executor.py` is untouched.
- **Local computer only.** In Wave 5 a catalogue or patch command runs only when the card's asset is the computer
  running the app (`executor.is_local_target`). Any other device gets the plan, export and ticket
  (`swarm.refuse.remote_target`). Remote execution stays deferred (needs the GUI credential flow of
  `patch/remote_patch.py`).
- **AI-written scripts (decision 4):** off on Gentle; attended-only on Normal/Fast; unattended only if the OS sandbox
  check (3.7) is `verified` AND the owner switched "Let AI check scripts run when I am away" on (default off) AND
  the AI release gate passed. AI stays off by default until the owner records a real-model check.
- **Nothing in development or tests touches this PC's OS.** Command execution, the sandbox backends and the sandbox
  canary child are injectable; tests and E2E pass fakes (`FakeExecBackend`, `FakeSandboxBackends`). No real firewall
  rule, service, task, registry key or account is created; no real network is probed (loopback test doubles only).

## 1. Ownership (no overlap)

| Lane A (core) | Lane B (GUI, report, i18n, docs) |
|---|---|
| `tools/axoltek/swarm/**`: new `responder.py`, `decoy_keeper.py`, `exec_results.py`, `head_anchor.py`, `replay.py`, `os_sandbox.py`; existing `orchestrator.py`, `roles.py`, `actions.py`, `consumer.py`, `executors.py`, `hitl_queue.py`, `views.py`, `report_view.py`, `explain.py`, `ingest.py`, `watcher.py`, `triggers.py`, `ai_config.py`, `fixtures*.py`, `__main__.py` | `tools/gui_server.py` (only lane B) |
| `tools/axoltek/remediation/executor.py` (new); `remediation/catalogue.py` additive only | `tools/axoltek/i18n.py` (only lane B) |
| `tools/axoltek/trust/ceremony.py` (new); `trust/sandbox.py`, `trust/t2policy.py` (additive) | `tools/axoltek/locales/*.json` incl. `en.json` (only lane B) |
| `tools/axoltek/agent/audit_anchor.py` (additive `record_chain_head`), `gate/runner.py` (additive sandbox hook) | `tools/axoltek/report/**` (`_adaptive.html.j2`, `_adaptive.md.j2`, renderer) |
| reuse, additive edits only if unavoidable (record in 8.1): `patch/rings.py`, `response/**`, `deception/**`, `detections/**`, `compromise/llm_spend.py`, `alerting/**` | `tools/tests/test-gui-e2e.mjs` (S19), `capture-gui-screenshots.mjs`, `test-gui-contrast.mjs`, `tools/tests/e2e/**`, `SHOTLIST.json`, `docs/user/SHOTS.json` |
| `data/swarm/**` (new `replay/*.json` + `replay.schema.json`), `tools/tests/fixtures/swarm/**` (incl. `catalogue/`, `usage/`) | `docs/**` except this file (CHANGELOG, CONFIGURATION, user guide, THREAT-MODEL), screenshots |
| `tools/axoltek/tests/conftest.py` (new guards, 7) and tests `tools/axoltek/tests/test_wave5_core_*.py` | tests `tools/axoltek/tests/test_wave5_gui_*.py` |

No runner change: `run-engagement.ps1` / `easy-run.ps1` gain no switch. The cross-lane `test_wave5_integration.py` is
written last, by agreement. `data/remediation-commands.json` is not edited by either lane.

## 2. Files on disk

Wave 3 rules: JSON UTF-8 no BOM, ISO-8601 UTC `Z`, atomic writes (`stateio.atomic_write`). All engagement files are
written by lane A code only. Added to `trust/sandbox.SWARM_STATE_FILENAMES` (agent write guard + AST / ProbeLibrary
name blocks): `exec-results.jsonl`, `decoys.json`, `replay.json`, `response-index.json`. The agent write guard also
refuses any path under `ceremony.default_root()` and `os_sandbox.default_root()`.

| Path | Writer | Read by |
|---|---|---|
| `<eng>/swarm/exec-results.jsonl` (hash chain, head anchored) | `exec_results.append` (executor, apply only) | `views.get_exec`, Verifier, `report_view` |
| `<eng>/swarm/exec/<result_id>-<step>.txt` (output, <= 256 KB, redacted) | `guard.evidence.write_anchored(kind="swarm-exec-output")` | Why?, audit pack |
| `<eng>/swarm/response-index.json` + `<eng>/swarm/response/RSP-<8hex>/{package.json, containment.md, dfir-pack.json, breach-timers.json}` | Responder | `views.get_response`, file download |
| `<eng>/swarm/decoys.json` (proposals; placed tokens live in the existing `deception` register) | Decoy keeper | `views.get_decoys` |
| `<eng>/swarm/replay.json` | `replay.run` | `views.get_replay`, `coverage.build`, `report_view` |
| `<eng>/swarm/imports/IMP-*.jsonl` with family `usage` | `ingest.import_log` (kind `llm-usage`) | Watcher |
| `~/.axoltek/catalogue-trust/` : `catalogue-signing.key` (passphrase-encrypted PEM, owner-only), `catalogue-signing.pub`, `remediation-commands.json.sig`, `ceremony.json` | `ceremony.perform / resign / revoke` (GUI only) | `ceremony.status`, `ceremony.load_for_execution` |
| `~/.axoltek/sandbox/sandbox-check.json` | `os_sandbox.run_check` | `os_sandbox.status` |
| `~/.axoltek/audit-anchors/<id>.json` section `swarm_chains` | `head_anchor.record` | `head_anchor.check` |

### 2.1 `exec-results.jsonl` (`schema: "axoltek.swarm.exec/1"`)

```json
{"schema": "axoltek.swarm.exec/1", "seq": 1, "result_id": "X-1a2b3c4d", "run_id": "...", "item_id": "Q-...",
 "card_id": "C-...", "ticket_ids": ["T-..."], "action_id": "CATALOGUE-T2-COMMAND|CATALOGUE-T3-COMMAND|AUTO-PATCH|CATALOGUE-ROLLBACK",
 "entry_id": "...", "asset": "192.0.2.10", "tier": 2, "human_action": "AUTO_POLICY:<sha>|APPROVED_BY:[names]",
 "argv_sha256": "...", "rollback_sha256": "...|null", "catalogue_sha256": "...", "ceremony_key": "sha256:...",
 "ring": "ring0|null", "rollback_of": "X-...|null",
 "steps": [{"step": "precheck|command|postcheck|rollback", "rc": 0, "timed_out": false, "started_at": ts,
            "ended_at": ts, "output_evidence_id": "ev-...", "stdout_sha256": "...", "stderr_sha256": "..."}],
 "outcome": "succeeded|precheck_failed|failed_rolled_back|failed_manual_rollback|refused|stopped",
 "refuse_key": "swarm.refuse.*|null", "verified": "VERIFIED_FIXED|STILL_OPEN|null", "at": ts,
 "prev_entry_sha256": "...", "entry_sha256": "..."}
```

`precheck` rc != 0 = nothing changed (`precheck_failed`). Command rc != 0 or post-check rc != 0 or timeout ->
`patch.rings.rollback_decision` (rollback only when its argv hash equals the approved `rollback_sha256`; else
`failed_manual_rollback`). STOP / PAUSE checked before every step (`stopped`). `verified` is filled later by the
Verifier as an appended `{"kind":"verify","result_id",...}` line, never by editing.

### 2.2 `response-index.json` (`schema: "axoltek.swarm.response/1"`)

```json
{"schema": "axoltek.swarm.response/1",
 "items": [{"response_id": "RSP-1a2b3c4d", "created_at": ts, "trigger": {"kind": "alert|decoy_trip|agent_tempo|llm_spend", "at": ts},
            "assets": ["192.0.2.10"], "signals": [{"source": "alert|decoy|tempo|llm_spend|agentic_pack", "evidence_id": "ev-..."}],
            "independent_signals": 2, "runbook_id": "...", "never_isolate": false,
            "state": "draft|waiting_two_people|released|refused|expired", "card_id": "C-...|null",
            "refuse_key": "swarm.respond.one_signal|swarm.respond.never_isolate|null",
            "files": ["containment.md", "dfir-pack.json", "breach-timers.json"], "trip_to_draft_s": 41}]}
```

A card is queued only with >= 2 independent detector signals and an asset not on the never-isolate list. The origin
recorded for `containment.evaluate_request` is the first human approver, never the detector or a model.

### 2.3 `decoys.json` (`schema: "axoltek.swarm.decoys/1"`)

```json
{"schema": "axoltek.swarm.decoys/1", "generated_at": ts,
 "proposals": [{"proposal_id": "DP-1a2b3c4d", "token_type": "<deception.tokens.TOKEN_TYPES>", "near": {"asset", "route_id", "choke_score"},
                "expires": "YYYY-MM-DD", "state": "proposed|waiting_two_people|released|placed|expired|retired",
                "card_id": "C-...|null", "register_entry_id": "DC-...|null"}],
 "sweep": {"at": ts, "active": 0, "expiring_soon": 0, "expired": 0}}
```

Expiry from `deception/register.py` (90 days default, 180 cap). Hostnames / paths come from inventory and scope only.

### 2.4 `replay.json` (`schema: "axoltek.swarm.replay/1"`)

```json
{"schema": "axoltek.swarm.replay/1", "run_at": ts, "scenarios_sha256": "...",
 "items": [{"scenario_id": "RPL-...", "techniques": ["T1046"], "phase": "<pathfinder.PHASES>", "title": {key, params},
            "expected": ["agentic-..."], "fired": ["agentic-..."], "state": "fired|missed|partial"}],
 "totals": {"fired": 0, "partial": 0, "missed": 0}}
```

Scenarios: `data/swarm/replay/*.json` (`axoltek.swarm.replay-scenario/1`, original wording, ATT&CK technique IDs only,
synthetic RFC 5737 events). Run in-process through `detections/agentic_pack.evaluate_pack` and the swarm rules: no
process, no network, no OS change. Tier 1 (`REPLAY-BENIGN`).

### 2.5 `ceremony.json` (`schema: "axoltek.catalogue-ceremony/1"`, user store, not engagement)

```json
{"schema": "axoltek.catalogue-ceremony/1", "owner_name": "Alex Example", "performed_at": ts, "key_fingerprint": "sha256:...",
 "catalogue_sha256": "...", "catalogue_version": "...", "entries_reviewed": 42,
 "history": [{"event": "performed|resigned|revoked", "at": ts, "by": "Alex Example", "catalogue_sha256": "..."}],
 "revoked_at": null, "sig": "<ed25519 over canonical body by the ceremony key>"}
```

### 2.6 Additive changes to earlier shapes

- `actions.REGISTRY` new ids: `RESPOND-DRAFT` (1, R0, file), `DECOY-PROPOSE` (1, R0, file), `DECOY-SWEEP` (1, R0),
  `REPLAY-BENIGN` (1, R0), `WATCH-LLM-SPEND` (1, R0), `CATALOGUE-ROLLBACK` (tier of the original result, touches).
- `hitl_queue.classify(action_id, tier, policy=None, asset=None, attended_auto_ok=False, *, ceremony_active=False,
  local_target=False)`: `CATALOGUE-T2-COMMAND` / `AUTO-PATCH` / `CATALOGUE-T3-COMMAND` / `CATALOGUE-ROLLBACK` become
  executable only when `ceremony_active and local_target` (else `ceremony_pending` / `remote_target`); `CONTAINMENT`
  and `DECOY-DEPLOY` become `two_people` + executable (= release the package). `CRED-AUDIT`, `TARPIT-APPLY` stay
  `later_wave`. Defaults keep Wave 1-4 goldens unchanged.
- Cards gain `detail`: `{"kind": "catalogue", "entry_id", "title", "stage", "argv", "precheck", "postcheck",
  "rollback", "rollback_method", "maintenance_window": bool, "catalogue_version"}` | `{"kind": "containment",
  "response_id", "runbook_id", "signals": int}` | `{"kind": "decoy", "proposal_id", "token_type", "expires"}`. Argv is
  display data (escape it); it is never sent back by the browser.
- Approved Tier-3 package cards end `DONE` with outcome `package_released` (no new status). Approved executable
  catalogue / patch items run only in `apply --attended`; a per-run pass leaves them `approved` and logs
  `swarm.exec.wait_apply`.
- `t2policy`: `CATALOGUE-T2-COMMAND`, `AUTO-PATCH` move from "not executable yet" to allowed in the wizard only when
  `ceremony.status()["state"] == "active"`; `unattended` stays refused for every class.
- `views.get_status` gains `ceremony: {"state"}`, `sandbox: {"state"}`; `get_audit` gains `heads: {name: state}`,
  `heads_intact: bool`; `get_done` items gain `exec: {"result_id", "outcome", "verified", "rollback_available"}`.
- `views.get_watcher` / report `watcher` gain `llm_spend_spikes: int`; trigger kind `llm_spend` added to
  `TRIGGER_KINDS`; ingest `KINDS` gains `"llm-usage"` (family `usage`, parsed only by `compromise/llm_spend.import_usage`).
- `report_view` tempo item `trip_to_draft` is now filled from `response-index.json`.

## 3. Python API lane B imports from lane A

Wave 1 section 3 rules hold: `eng` already resolved by `resolve_eng_dir`; **never raise** (errors return
`{"ok": False, "error": <code>}`); lazy import with a calm "not available" shape; no network and no subprocess except
the injected callables named below. Names are checked with `trust.tickets.is_real_name`; two people with
`tickets.name_key`.

### 3.1 `axoltek.trust.ceremony` (owner's catalogue key ceremony; GUI only, no CLI)

```python
STATES = ("not_done", "active", "catalogue_changed", "revoked", "damaged")
MIN_PASSPHRASE = 12
def default_root() -> Path                     # Path.home() / ".axoltek" / "catalogue-trust"
def review_list(*, catalogue_path=None) -> dict
# {"ok": True, "catalogue_sha256", "version", "errors": [str], "entries": [{"id", "title", "tier", "stage", "os",
#  "command", "precheck", "postcheck", "rollback_method", "rollback", "requires_maintenance_window", "domain_wide"}]}
def status(root: Path, *, catalogue_path=None) -> dict
# {"ok": True, "state", "owner_name", "performed_at", "key_fingerprint", "catalogue_sha256",
#  "current_catalogue_sha256", "catalogue_version", "execution_enabled": bool}   # enabled only when state == "active"
def perform(root: Path, *, owner_name: str, passphrase: str, passphrase_again: str, reviewed_sha256: str,
            confirm: bool, catalogue_path=None, now=None) -> dict
# allowed when state in (not_done, revoked). Validates the catalogue, generates an Ed25519 key, saves it encrypted,
# signs the catalogue (signature saved in root, never in the repo), writes ceremony.json.
# {"ok": True, "state": "active", "key_fingerprint", "catalogue_sha256"}
# errors: confirm_required, not_real_name, weak_passphrase, passphrase_mismatch, already_done, catalogue_invalid,
#         catalogue_changed (reviewed_sha256 != current), io_error
def resign(root, *, owner_name, passphrase, reviewed_sha256, confirm, catalogue_path=None, now=None) -> dict
# state catalogue_changed -> active with the same key. errors: + not_done, revoked, wrong_passphrase, not_owner
def revoke(root, *, by: str, confirm: bool, now=None) -> dict   # deletes the signature; {"ok", "state": "revoked"}
# errors: not_done, confirm_required, not_real_name, io_error
def load_for_execution(root: Path | None = None, *, catalogue_path=None) -> tuple[LoadedCatalogue | None, str]
# (catalogue, "") only when active and the signature verifies with the ceremony key ONLY; else (None, reason_key)
# reason_key in swarm.refuse.{ceremony_pending, ceremony_changed, ceremony_revoked, ceremony_damaged}
```

`root` is **required** for every writer (no default). The GUI passes `default_root()`; tests pass a temp folder.
Passphrases are never logged, returned, stored in settings or passed to a child.

### 3.2 `axoltek.remediation.executor`

```python
ExecBackend = Callable[[list[str], str | None, float], tuple[int, str, str]]   # (argv, stdin, timeout_s) -> (rc, out, err)
STEP_TIMEOUT_S = 300
OUTCOMES = ("succeeded", "precheck_failed", "failed_rolled_back", "failed_manual_rollback", "refused", "stopped")
def is_local_target(asset_ip: str, local_addresses: Iterable[str]) -> bool
def approval_from_ticket(item: dict, tickets: list[dict], rendered) -> dict   # approvals.json shape for prepare_tier2_execution
def run_prepared(eng, prepared: dict, *, item: dict, human_action: str, backend: ExecBackend,
                 stop_check: Callable[[], bool], now=None) -> dict          # appends 2.1; returns that record
def subprocess_backend(argv, stdin, timeout_s) -> tuple[int, str, str]     # real: shell=False, no window, kill tree on timeout
def propose_rollback(eng, result_id: str, *, by: str, now=None) -> dict
# queues a CATALOGUE-ROLLBACK card (same tier and approval path as the original); {"ok": True, "card_id"}
# errors: not_found, no_rollback, already_rolled_back, not_real_name, chain_broken, queue_full
```

`backend` has no default. Only `swarm.executors.Executors` (lane A) builds `subprocess_backend`, and only in
`apply --attended` with an active ceremony. `prepare_tier2_execution` stays the single refusal point (signature,
audit stage, maintenance window, rollback render, approval match).

### 3.3 `axoltek.swarm.views` (additions)

```python
def get_exec(eng, limit: int = 100) -> dict
# {"ok": True, "available": bool, "items": [2.1 records newest first, outputs as evidence ids only],
#  "totals": {"succeeded", "rolled_back", "manual_rollback", "refused", "verified_fixed"}, "chain": "intact|changed|none"}
def get_response(eng) -> dict      # {"ok": True, "available": bool, "items": [2.2 items newest first]}
def response_file(eng, response_id: str, name: str) -> dict
# {"ok": True, "path": abs path, "media_type"} | errors not_found, bad_name   (name must be one of 2.2 files)
def get_decoys(eng, now=None) -> dict   # {"ok": True, "available": bool, "proposals": [...], "sweep": {...}}
def get_replay(eng) -> dict        # {"ok": True, "available": bool, "items": [...], "totals": {...}, "run_at"}
```

### 3.4 `axoltek.swarm.responder` / `decoy_keeper` / `replay`

```python
# responder (Conductor calls draft on triggers alert / decoy_trip / agent_tempo / llm_spend)
def draft(eng, *, trigger: dict, run_id: str, now=None) -> dict   # {"ok", "response_id", "card_id"|None, "signals": int}
# decoy_keeper
def propose(eng, *, run_id: str, now=None) -> dict                # {"ok", "proposals": int}; at most 3 open proposals
def sweep(eng, now=None) -> dict                                  # {"ok", "active", "expiring_soon", "expired"}
def mark_placed(eng, proposal_id: str, *, by: str, now=None) -> dict
# person confirms in the GUI that they placed a released decoy -> deception.register.mark_deployed
# errors: not_found, not_released, not_real_name, expired, io_error
def retire(eng, proposal_id: str, *, by: str, now=None) -> dict    # errors: not_found, not_real_name, io_error
# replay
def run(eng, *, now=None) -> dict      # {"ok", "scenarios", "fired", "partial", "missed"} | scenarios_invalid, io_error
```

### 3.5 `axoltek.swarm.head_anchor` (Wave 4 deferral 10)

```python
CHAINS = ("hitl-queue.jsonl", "hitl-decisions.jsonl", "exec-results.jsonl")
def record(eng, name: str) -> bool          # after every append (hitl_queue, exec_results); never stops the writer
def check(eng, name: str) -> dict           # {"state": "intact|changed|none", "entries", "anchored_entries"}
def check_all(eng) -> dict                  # {"ok": True, "chains": {name: state}, "all_intact": bool}
```

A newest-line edit, truncation or deletion after this computer recorded a head is `changed` (red badge; the
Conductor halts like a broken chain). Same limit as Wave 2 anchors: same-user tampering is detected, not prevented.

### 3.6 `axoltek.swarm.ai_config` (addition)

```python
def scripts_policy(*, speed: str, attended: bool, sandbox_state: str, owner_unattended_opt_in: bool,
                   release_gate_passed: bool) -> dict     # {"allowed": bool, "reason_key": "swarm.scripts.*"|None}
```

Gentle -> never; attended -> Wave 2 rule; unattended -> only `sandbox_state == "verified"` and opt-in and gate.

### 3.7 `axoltek.swarm.os_sandbox` (OS-level hardening for AI-written scripts)

```python
CHECKS = ("job_object", "restricted_token", "network_broker_only", "no_write_outside")
STATES = ("never", "verified", "partial", "unavailable", "stale")
VALID_DAYS = 7
class Backend(Protocol):
    name: str
    def available(self) -> bool
    def wrap(self, popen_kwargs: dict) -> dict          # adds job / token / network limits to a child launch
def default_root() -> Path                               # Path.home() / ".axoltek" / "sandbox"
def real_backends() -> dict[str, Backend]               # Windows only; refuses under pytest (conftest guard)
def run_check(*, backends: dict[str, Backend], root: Path, launcher, broker_port: int, now=None) -> dict
# launches one canary child through the backends; it tries a non-broker loopback connect and a write outside its
# work folder. pass = blocked. {"ok", "state", "checks": {name: "pass|fail|unavailable"}, "checked_at"}
def status(root: Path, now=None) -> dict                 # {"ok", "state", "checks", "checked_at", "valid_until"}
def firewall_plan(*, broker_port: int) -> dict           # {"ok", "rule_name", "argv": [...]}  shown, never auto-run
```

`verified` needs every check `pass`. The Job Object and restricted token change nothing persistent. The network
check needs a per-program firewall rule: Wave 5 only **shows** it (`firewall_plan`, Advanced); if no backend enforces
it the state is `partial` and scripts stay attended-only. `gate/runner.ScriptSandboxRunner` accepts
`os_sandbox=backends` (default None = Wave 2 behaviour).

### 3.8 `axoltek.swarm.fixtures` (additions)

- `make_demo_run(eng, "respond")`: finished run with `exec-results.jsonl` (succeeded + VERIFIED_FIXED,
  failed_rolled_back, refused remote_target), one released and one waiting containment package (2 signals), a
  one-signal draft (no card), `decoys.json` (proposed, released, placed with expiry), `replay.json` (fired, partial,
  missed), an `llm-usage` import with one spike, queue cards with each `detail` kind. RFC 5737 / 1918, example names.
- `make_demo_ceremony(root, *, state="active"|"catalogue_changed"|"revoked", catalogue_path=None)`: throwaway key,
  synthetic passphrase; **refuses a root outside `tempfile.gettempdir()`**.
- `FakeExecBackend(outbox_path=None, rc={"precheck": 0, "command": 0, "postcheck": 0, "rollback": 0})`: records argv,
  runs nothing. `FakeSandboxBackends(result="verified"|"partial")`, `FakeCanaryLauncher`.
- Synthetic fixture catalogue `tools/tests/fixtures/swarm/catalogue/remediation-commands.json` (harmless
  `example-tool` argv) and `tools/tests/fixtures/swarm/usage/llm-usage.csv`.

### 3.9 `report_view.adaptive_section` additions

```python
"executions": {"succeeded", "rolled_back", "manual_rollback", "refused", "verified_fixed": int},
"respond":    {"drafts", "waiting_two_people", "released", "refused": int, "trip_to_draft_s": int|None},
"decoys":     {"active", "expiring_soon", "expired": int},
"replay":     {"phases": [{"phase", "fired", "missed": int}], "totals": {...}},
"trust":      {"ceremony": state, "sandbox": state, "heads_intact": bool},
```

`public=True`: counts and phase words only (no assets, argv, names, entry ids, token locations).

## 4. HTTP endpoints (lane B adds to `gui_server.py`)

Wave 1-4 rules: `resolve_eng_dir(..., allow_examples=True)`; POSTs inside the session-token / CSRF guard; lane A
errors become `error_key: <prefix>.api.<error>`; never raise to the browser; 503 + `<prefix>.unavailable` when a lane A
module is missing. New route sets `SWARM_RESPOND_GET_ROUTES` / `SWARM_RESPOND_POST_ROUTES` (earlier sets stay pinned).
Every POST that changes trust or runs something needs the usage agreement (AUP gate) and `confirm: true`.

| Method, path | Calls |
|---|---|
| GET `/api/swarm/ceremony` | `ceremony.status(CEREMONY_ROOT or default_root())` |
| GET `/api/swarm/ceremony/review` | `ceremony.review_list()` |
| POST `/api/swarm/ceremony/perform` `{ownerName, passphrase, passphraseAgain, reviewedSha256, confirm}` | `ceremony.perform(root, ...)`; refused while a run / apply / watch pass holds the lock (`cer.api.busy`); response `no-store`; passphrase fields cleared client side |
| POST `/api/swarm/ceremony/resign` `{ownerName, passphrase, reviewedSha256, confirm}` | `ceremony.resign(root, ...)` |
| POST `/api/swarm/ceremony/revoke` `{by, confirm}` | `ceremony.revoke(root, ...)` |
| GET `/api/swarm/exec?eng=` | `views.get_exec(eng)` |
| POST `/api/swarm/exec/rollback` `{engagementDir, resultId, by}` | `executor.propose_rollback(...)` (a card; it runs only after approval, through `apply`) |
| GET `/api/swarm/response?eng=` | `views.get_response(eng)` |
| GET `/api/swarm/response/file?eng=&id=&name=` | `views.response_file(...)` -> download (`Content-Disposition: attachment`, `no-store`) |
| GET `/api/swarm/decoys?eng=` | `views.get_decoys(eng)` |
| POST `/api/swarm/decoys/placed` `{engagementDir, proposalId, by, confirm}` | `decoy_keeper.mark_placed` |
| POST `/api/swarm/decoys/retire` `{engagementDir, proposalId, by}` | `decoy_keeper.retire` |
| GET `/api/swarm/replay?eng=` | `views.get_replay(eng)` |
| POST `/api/swarm/replay/run` `{engagementDir}` | `replay.run(eng)` (in-process) |
| GET `/api/swarm/sandbox` | `os_sandbox.status(SANDBOX_ROOT or default_root())` + `firewall_plan` (Advanced box) |
| POST `/api/swarm/sandbox/check` `{confirm}` | `os_sandbox.run_check(backends=SANDBOX_BACKENDS or real_backends(), root, launcher=SANDBOX_LAUNCH or real, broker_port=...)` |
| POST `/api/swarm/scripts/unattended` `{on}` | stores `swarmScripts.unattended`; answer includes `ai_config.scripts_policy(...)` |
| existing POST `/api/swarm/import-log` | kind `llm-usage` accepted (no other change) |
| existing POST `/api/swarm/apply` | unchanged launch; appends `APPLY_EXTRA_ARGV` (seam, `[]` normally) |
| existing GET `/api/swarm/queue`, `/policy`, `/audit`, `/done`, `/status` | pass through the new fields of 2.6 |
| existing GET `/api/remediation/catalogue` | adds `ceremony: {state, executionEnabled}`; its `tier2ExecutionAllowed` is labelled "signature check only" |

**Seams** (module globals, `None` in normal use; tests / E2E set fakes): `CEREMONY_ROOT` (temp folder),
`SANDBOX_ROOT`, `SANDBOX_BACKENDS`, `SANDBOX_LAUNCH`, `APPLY_EXTRA_ARGV` (E2E: `["--exec-outbox", <path>]`). The E2E
launcher also starts the GUI with a temp `HOME` / `USERPROFILE`, so the `apply` child resolves the same throwaway
ceremony root.

**GUI pieces**: "Fix catalogue key" card (state pill; step 1 review every entry with its exact command, pre-check,
post-check and undo; step 2 your full name + passphrase twice + "I have read every entry"; re-sign after a catalogue
update; revoke), "Needs your OK" detail block per `detail.kind` (exact command shown for catalogue cards; "Who" says
"signed fix catalogue + ..." ), Done and proven: outcome, before/after evidence, Rollback button (creates a card),
Response drafts panel (signals, files to download, waiting for second person, phone link), Decoys panel (proposed /
released / placed / expiry, "I placed it", "Remove"), "Prove detections fire" (replay run + per-phase result),
"Script safety box" (sandbox status, check button, firewall rule shown under Advanced, unattended switch disabled
unless `verified`), Audit: head anchor rows per chain.

## 5. CLI and settings

### 5.1 CLI (Advanced; the app builds these)

```
python -m axoltek.swarm replay <eng>
python -m axoltek.swarm sandbox-status
python -m axoltek.swarm apply <eng> --ticket-key-stdin --attended [--speed s] [--no-network]   (unchanged flags)
```

Hidden test-only flag on `apply` (argparse `SUPPRESS`): `--exec-outbox <path>` = `FakeExecBackend` (runs nothing).
No ceremony command (GUI only). The existing `python -m axoltek.remediation sign` (maintainer) never enables
execution (3.1). Exit codes: Wave 1 section 4. `run-engagement.ps1` / `easy-run.ps1`: no new switch; per-run passes
never execute catalogue, patch or package steps.

### 5.2 GUI settings (lane B, per user `gui-settings.json`)

`swarmScripts: {"unattended": false}`. The ceremony and sandbox states are not settings (they are read from their
stores). No passphrase, key or topic is ever written to settings.

## 6. Message keys and i18n ownership

Lane A appends to `explain.MESSAGE_KEYS` / `MESSAGE_PARAMS` (lane A test: every emitted key listed; lane B test:
every listed key has English + 9 real translations):

- `swarm.ceremony.{not_done,active,catalogue_changed,revoked,damaged,performed,resigned}`.
- `swarm.exec.`: `started` {entry, asset}, `step.{precheck,command,postcheck,rollback}` {rc}, `outcome.<outcome>`,
  `verified`, `still_open`, `wait_apply`, `rollback_queued`.
- `swarm.refuse.`: add `remote_target`, `ceremony_changed`, `ceremony_revoked`, `ceremony_damaged`,
  `maintenance_window`, `audit_stage`, `rollback_missing`, `approval_mismatch`, `head_changed`.
- `swarm.respond.`: `drafted` {asset, signals}, `one_signal`, `never_isolate`, `released`, `expired`.
- `swarm.decoy.`: `proposed` {type, asset}, `released`, `placed`, `expiring` {date}, `expired`, `retired`;
  `swarm.token.<type>` for each `TOKEN_TYPES`.
- `swarm.replay.`: `title.<scenario>`, `fired`, `partial`, `missed`, `scenarios_invalid`.
- `swarm.sandbox.<state>`, `swarm.sandbox.check.<check>`; `swarm.scripts.{gentle_off,attended_only,sandbox_unverified,opt_in_off,gate_off,allowed}`.
- `swarm.trigger.llm_spend` {count}; `swarm.watcher.llm_spend` {count}; `swarm.ingest.kind.llm-usage`.
- `swarm.card.{what,why,if_no,undo}.<action>` for `CATALOGUE-ROLLBACK`, `RESPOND-DRAFT`, `DECOY-PROPOSE`, and the
  now-executable `CONTAINMENT`, `DECOY-DEPLOY`, catalogue and patch actions; `swarm.card.who.catalogue_signed`.

| Prefix | Content decided by | Used for |
|---|---|---|
| `swarm.*` | lane A (list above + earlier waves) | feed, Why?, cards, report |
| `cer.*`, `help.cer_*.{title,what,when,safe,skip}` | lane B | Fix catalogue key card, `cer.api.*` |
| `exe.*`, `help.exe_*.{...}` | lane B | execution detail, Done and proven additions, rollback, `exe.api.*` |
| `rsp.*`, `help.rsp_*.{...}` | lane B | Response drafts panel, `rsp.api.*` |
| `dcy.*`, `help.dcy_*.{...}` | lane B | Decoys panel, `dcy.api.*` |
| `rpl.*`, `help.rpl_*.{...}` | lane B | Prove detections fire panel, `rpl.api.*` |
| `sbx.*`, `help.sbx_*.{...}` | lane B | Script safety box, unattended switch, `sbx.api.*` |
| `dfc.*`, `apr.*` (new keys only) | lane B | status pills (catalogue key, script safety), card detail block |
| report `adapt.*` (new keys) | lane B | executions, response, decoys, replay, trust parts |

Plain wording, no overclaims: the ceremony is the owner's own step and turns on only fixes from the reviewed list,
on this computer, after approval; containment and decoys are packages a person carries out; replay shows that rules
fire on sample data, not that every attack is caught; the sandbox check says what it proved and what it did not
(same-user tampering is detected, not prevented).

## 7. Tests

- Lane A `test_wave5_core_*.py`: ceremony (temp root only; weak / mismatched passphrase, not a real name, reviewed
  hash mismatch, catalogue edit -> `catalogue_changed` -> execution off, resign, revoke, damaged record, nothing
  written to the repo, `operator.pub` / env key / repo `.sig` never enable execution); executor with `FakeExecBackend`
  (each outcome, rollback hash binding, manual rollback, STOP between steps, timeout, audit stage, maintenance window,
  remote target refused, argv equals `render_entry` exactly, no shell); classify matrix incl. goldens unchanged;
  policy auto / ask for catalogue and AUTO-PATCH (attended only, never unattended, ring order via
  `rings.decide_auto_patch` / `promotion_decision`); Tier 3 two different people else recommendation; Responder
  (1 vs 2 signals, never-isolate, LLM can never be origin, trip_to_draft <= 5 min with fakes); decoy keeper (expiry,
  cap, from inventory/scope only); replay goldens; head anchor (newest-line edit, truncate, delete -> `changed`);
  exec chain tamper; `llm-usage` import + spike trigger; `os_sandbox` with fakes only (`real_backends` refused under
  pytest); `scripts_policy` matrix; injection corpus still 0 escalations; earlier goldens unchanged.
- `conftest.py` (lane A) adds autouse guards: `os_sandbox.real_backends` raises; `executor.subprocess_backend` raises;
  `ceremony.default_root()` writers refused outside the isolated home.
- Lane B `test_wave5_gui_*.py`: every endpoint + error keys + 503 shape; AUP + `confirm` required; passphrase never in
  logs, responses, settings or child argv / stdin; `no-store` on ceremony and file download; download name allow-list;
  seams used (no real Popen / backends); unattended switch disabled unless `verified`; report parts in md + html and
  public masking; i18n parity incl. new `MESSAGE_KEYS`; help entries; GUI-only lint.
- E2E `S19` (`--langs all --require-browser`) on `make_demo_run(eng, "respond")` with temp HOME, `FakeExecBackend`
  outbox, `FakeSandboxBackends`, `OutboxSender`: review list then perform the ceremony in the sandbox root by mouse and
  keyboard; a catalogue card shows its exact command, is approved, "Do approved steps now" runs it into the outbox,
  Done and proven shows the result and Rollback creates a card; a containment card waits for the second person and the
  phone link is offered; download a response file; mark a decoy placed; run replay; sandbox check -> `verified` then the
  unattended switch enables. Screenshot ids `defence-ceremony`, `defence-exec`, `defence-response`, `defence-decoys`,
  `defence-replay`, `defence-sandbox`; contrast for all.

## 8. Implementation notes and deviations

(Each lane records its own here, as in Waves 1-4.)

### 8.0 Deferred at the start of Wave 5 (with reasons)

- **Credential audit under the policy (`CRED-AUDIT`)** stays recommendation-only: `T2-CRED-AUDIT-01` still reads only
  the computer running the app, and no target-aware check exists.
- **Remote-device execution** of catalogue / patch steps: needs the GUI credential flow of `patch/remote_patch.py`;
  Wave 5 executes on this computer only.
- **Extra Pathfinder templates (Wave 4 deferral 7) and route-ordered Triage (8)**: stay deferred unless lane A finds
  them cheap (SPN / egress facts still missing; route ordering needs new goldens). Record in 8.1 if done.

### 8.1 Lane A (core): notes and deviations

Key ceremony (`trust/ceremony.py`)
- The key, public key, signature and `ceremony.json` live in the user's own folder (`~/.axoltek/catalogue-trust/`), never
  in the repository; a root inside the repository is refused (`bad_root`). Only the ceremony key is trusted for
  execution: `operator.pub`, `$AXOLTEK_CATALOGUE_PUBKEY` and a `.sig` next to the repository catalogue never turn
  execution on (they still work for the older display path in `remediation/catalogue.py`, unchanged).
- `revoke` deletes the signature and records `revoked`; performing the ceremony again afterwards is allowed and the
  history keeps both events. A key or signature without `ceremony.json` (or the reverse) reads as `damaged`.
- Tests and the demo only ever perform the ceremony in a temp folder (conftest `WRITE_ROOT_CHECK`;
  `fixtures.make_demo_ceremony` refuses anything outside the system temp folder with `not_temp`).

Execution (`remediation/executor.py`, `swarm/execution.py`, `swarm/exec_results.py`)
- Tier 3 approval mapping for `prepare_tier2_execution`: `approvedBy` = first person, `cisoApprovedBy` = the
  genuinely different second person (from the cosigned ticket), `changeTicket` = the final ticket id. The argv and
  rollback hashes come from the approved queue item, never from a fresh rendering, so a catalogue changed after
  approval does not match.
- A missing post-check is treated as a failed step (the undo step runs); a time-out is a failed step.
- New `executor.propose_catalogue(...)`: renders one entry from the ceremony-loaded catalogue (or, without a
  ceremony, from the plain catalogue for display only) and queues one card with the exact command, checks and undo
  step. Catalogue / patch cards are never batched (`hitl_queue` skips tier-2 batching for these actions).
  Closed in 8.5: the Hardener picks catalogue entries by finding (`swarm/hardener_exec.py`).
- Owner decision 1 (corrected after review; an earlier note here wrongly called the first version "stricter"): a
  Tier-2 catalogue fix (`CATALOGUE-T2-COMMAND`, Tier-2 `CATALOGUE-ROLLBACK`) runs only under a verified signed
  `t2-policy.json` that lists the class in `ask` / `auto` mode, and then still needs one named person to approve
  (`policy_ask`); without such a policy the card is a recommendation (`swarm.refuse.no_signed_policy`). The policy is
  checked when the card is made and again just before the step runs. The policy wizard offers the catalogue class only
  while the key ceremony is active (`active` or `catalogue_changed`); unattended stays refused. The policy's device
  list does not apply to these fixes, because their target is always this computer (checked by the local-target
  check; loopback can never be in a scope).
- `AUTO-PATCH`: closed in 8.5 (the ring / KEV / asset-class gate is called when the card is made and again
  before the step runs).
- `CONTAINMENT` / `DECOY-DEPLOY` stay in `LATER_WAVE_ACTIONS` so `gate_chain` still never runs them;
  `execution.handle` runs before `gate_chain` and releases the package. Package cards end `DONE` with
  `reason_key` `swarm.respond.released` / `swarm.decoy.released` and outcome `package_released`.
- The conductor halts with `chain_broken` when a head anchor (`head_anchor.check_all`) reads `changed`; each
  execution is also refused (`swarm.refuse.head_changed`) when any chain head changed since it was last recorded.
- `python -m axoltek.swarm apply` gains a hidden `--exec-outbox` (tests: recording fake, runs nothing); the real
  launcher is handed in only for an attended apply while the ceremony is `active`.

Containment and decoys (`swarm/responder.py`, `swarm/decoy_keeper.py`, `swarm/orchestrator.py`)
- Drafts are made only in watch passes, one per device named by `alert` / `decoy_trip` triggers (at most 3 per
  pass); `agent_tempo` and `llm_spend` triggers name no device: they are kept as context and never count toward
  the two independent signals (review fix, see 8.4). No device, an off-scope device, a
  never-isolate device or any doubt = `refused` (`swarm.respond.never_isolate`), never a card.
- Decoy sweep and new proposals run on full watch passes only. `decoy_keeper.mark_placed` updates the deception
  register directly (status `deployed`, history entry) instead of `mark_deployed`, because the decoy is placed by a
  person, not by a scheduled task. Register locations are labels `device://<address>` (a bare address was refused
  by `deception` as a local path). `honey_spn` gets a default example SPN.
- The GUI decoy view calls `sweep(write=False)` so a read never writes.

Watch, spending and sandbox
- `llm_spend` rides on the existing imports cursor (no new cursor key); the `llm-usage` kind is never guessed, a
  person chooses it when importing. The usage CSV fixture is licensed through a `.license` sidecar (a CSV cannot
  carry the SPDX comment).
- Real OS sandbox: `os_sandbox.real_backends()` reports every limit as `unavailable` in this release (no job object,
  restricted token or firewall rule is created by code), so a real check is never `verified` and AI scripts stay
  attended-only, as owner decision 4 requires. The canary launcher, firewall plan and the runner hook are in place
  and are tested with fakes only. Superseded by 8.5 (real job object, low-integrity token and work-folder
  backends; the network limit stays `unavailable`).
- `ai_config.scripts_policy` never returns `swarm.scripts.attended_only` (the attended rule is folded into
  `allowed` / `gentle_off`); the key stays catalogued for lane B wording.

Tests and fixtures
- Additive edits to existing tests: `test_wave4_core_watch.py` excludes `llm_spend` from the "every trigger fires"
  list (covered in `test_wave5_core_watch.py`); `test_wave1_core_views.py` accepts the new `exec` field on done
  items; `test_wave1_core_blackboard.py` tier sets include the new action ids.
- The `respond` demo calls `responder.release` / `decoy_keeper.release` directly, so their queue cards stay pending
  in the demo (useful for the GUI).
- `trust/sandbox.py`: a `"\/"` escape that raised a SyntaxWarning was corrected.
- The 8.0 deferrals stay deferred.

### 8.2 Lane B (GUI, report, docs): notes and deviations

- **Broker port.** The GUI reads the safety box broker port from lane A (`BROKER_PORT` or
  `DEFAULT_BROKER_PORT`), else 0. Lane A has neither yet, so `firewall_plan` answers `bad_port` and the card
  shows "No rule is available on this computer." under **Advanced**.
- **Real launcher.** The real safety box launcher is `os_sandbox.real_launcher`; the GUI uses injectable seams
  (`SANDBOX_BACKENDS`, `SANDBOX_LAUNCH`, `SANDBOX_ROOT`, `CEREMONY_ROOT`, `APPLY_EXTRA_ARGV`) that default to
  `None` (lane A's defaults). Tests and the E2E install fakes (the E2E passes `--exec-outbox` so the apply
  child records commands instead of running them); the real launcher is never started by tests.
- **No separate ring panel.** Auto-patch rings are shown per fix in **Fixes that ran** ("Update group: ...").
- **No replay target picker.** **Run the sample attacks** replays all of lane A's built-in scenarios.
- **Revoke is AUP-gated** like perform and resign; the 428 answer reuses `wch.api.aup_required`.
- **Log heads.** The audit heads box (`dfc-heads-box`) shows the three logs from the audit heads read
  (intact / changed / none).
- **`bad_root` maps to `io_error`** (HTTP 500) for the ceremony and safety box routes.
- **Report trust rows** reuse the `cer.state.*` and `sbx.state.*` catalogue keys.
- **Wave 1 test edited (outside the strict lane).** `test_wave1_gui_i18n.py` hard-codes the help id prefixes;
  `cer_ exe_ rsp_ dcy_ rpl_ sbx_` and `dfc_heads` were added.
- **Unquoted APPROVED_BY.** Lane A's fixture writes `APPROVED_BY:[Alex Example]`; the GUI accepts the quoted
  JSON list and the unquoted form.
- **Replay ids** follow lane A (`RPL-directory_copy`, underscore allowed).
- **Screenshots** show the **Fix catalogue key** card before the ceremony; the capture never performs one.

### 8.3 Integration (both lanes): notes and fixes

Checked across the lanes: every Wave 5 GUI route calls the lane A function the table in section 4 names, with the
signatures of section 3 (no missing symbol); the GUI and the `apply` child resolve the same ceremony folder
(`ceremony.default_root()`, the GUI seam unset) and the same catalogue (`DEFAULT_CATALOGUE_PATH`); the shapes on disk
(2.1-2.5) are read back unchanged by `views`, the GUI cleaners and `report_view`; defaults stay with the owner
decisions (no ceremony = recommendation, remote device = recommendation, no unattended Tier 2, AI off, unattended
scripts never allowed while the AI release check has not passed).

Proof:
- `tools/axoltek/tests/test_wave5_integration.py` (5 tests, real GUI handlers + real lane A, fakes only): ceremony
  through the GUI routes in the isolated home (mismatch / weak / changed list refused) -> a fix for this computer
  approved in the GUI -> the exact `apply` argv and stdin the GUI builds drive `swarm.__main__._apply_executors`
  (`--exec-outbox` = `FakeExecBackend`) and the Conductor -> **Fixes that ran** -> Rollback card -> approved undo
  step -> **Withdraw the key** -> the next approved fix is refused; catalogue edited after the ceremony -> nothing
  runs until signed again (wrong passphrase refused); containment card -> first person + phone-link double ->
  released by `apply` -> file download (allow-list, `no-store`); decoy placed / retired; replay; safety box with
  fakes (the real backends are refused under pytest) and the away switch (still not allowed: release gate);
  Watcher spike; report counts and public masking; an engagement without `engagementId`.
- A scratchpad simulation (not in the repository) on a copy of `examples/sample-engagement` with a temp HOME ran the
  same story with a REAL `python -m axoltek.swarm apply` child started by the GUI's own job runner (guards in the
  child: synthetic catalogue, real launcher refused): 28 of 28 steps passed. The sample's scope window has no time
  zone (every gate refuses it, by design); the copy got explicit UTC times.

Fixes made during integration:
- **Approved steps never ran in engagements made in the app.** `hitl_queue.engagement_id` returned `""` when
  `scope.json` has no `engagementId` (the app's scope template leaves it empty) and `tickets.verify_ticket` refuses an
  empty id, so every ticket was `swarm.ticket.item_mismatch` (found by the real-child simulation; the in-process tests
  all used scopes with an id). It now falls back to `folder:<sha256 of the resolved folder>` (the audit-anchor
  derivation): signing and checking use the same function, and a ticket copied into another folder still fails.
- **A waiting recommendation swallowed the runnable step.** `hitl_queue.propose` treated the same action / asset /
  args as a duplicate even when the earlier item was a recommendation (e.g. proposed before the ceremony) and the new
  one executable; `propose_catalogue` then answered `executable: true` for a card the queue refused
  (`not_executable`). The duplicate check now also compares `executable` and `approval_path`.
- **Watcher AI-usage spikes were dropped by the GUI.** `/api/swarm/watcher` now passes `llm_spend_spikes` (contract
  2.6) and **What the watcher found** shows it with the existing `swarm.watcher.llm_spend` key.
- CHANGELOG: the safety box line no longer says the check "proves" anything (the real check cannot pass yet), and the
  two fixes above are listed.

Still open (recorded, not changed here; items 1-3 and 5 closed in 8.5):
- Nothing in normal use calls `executor.propose_catalogue` yet (lane A open item: the Hardener does not pick
  catalogue entries by finding), so outside tests and demos no catalogue card appears; the execution path itself is
  proven above.
- The swarm runtime still uses the Wave 2 script rule (`ai_config.scripts_state`: attended and present only); the GUI's
  "while you are away" switch is stored and shown with `scripts_policy`, but no unattended script path reads it. With
  the real sandbox never `verified` the switch cannot be turned on outside tests, so owner decision 4 holds.
- The AI script broker port is chosen per run (`broker.start_server()`), so no fixed firewall rule can be planned;
  the GUI shows "No rule is available on this computer." under Advanced (lane B 8.2).
- `examples/sample-engagement/scope.json` has a window without a time zone and no `engagementId`; it cannot run
  approved steps as shipped (scope gates refuse it). Left unchanged (sample data).
- The browser E2E (S19) does not press "Do approved steps now"; the real-child path is covered by the simulation
  above and the in-process integration tests.

### 8.4 Review fixes (before release)

Regression tests: `tools/axoltek/tests/test_wave5_review_fixes.py` (plus updated wave 5 tests).
- **Ceremony pin.** The ceremony key's fingerprint is recorded in the HMAC audit-anchor store in the user profile
  (outside the ceremony folder). A folder whose key does not match the pin (a self-made key, record and signature)
  reads `damaged` and turns execution off. Limit (stated in the docstring and in the key help text): a program that
  runs as the same user can still change files in the user folder; this is noticed, not prevented.
- **Takeover.** After a withdrawal (or a damaged folder) a new key needs the earlier key's passphrase; an owner who
  lost it can choose "start over", which is recorded (`started_over`) and shown on the key card, in the history and
  in the app log. `perform` runs from `damaged` too and stages its files before moving them into place.
- **Logs.** A log with entries but no anchor reads `changed`; no writer appends to a log whose newest line no longer
  matches the anchor (`head_changed`). The execution log also blocks a replayed item or ticket
  (`swarm.ticket.used`). After a restore or a move a named person accepts the logs as they are now in the app
  (`POST /api/swarm/audit/adopt`, confirm + real name; only intact chains are accepted; the name is recorded).
- **Run-wide gates for fixes on this computer** (`execution._exec_gate`, decision): `--no-network` and the testing
  window make the step wait; blackouts, an ended retention date, quarantine and a missing signed policy refuse it.
  Scope membership and ownership of an address are replaced by the local-target check.
- **Pause** before the command ends the fix `stopped` with `swarm.refuse.paused` and does not end the run; once the
  command ran, the check after it and the undo step still run. Only STOP halts the run.
- **Recommendations decided as a record** end `REFUSED` (Tier 2) or `APPROVED_LATER` (Tier 3), as before Wave 5.
- **Test-only recording backend.** `--exec-outbox` is accepted only when the engagement and the outbox are inside the
  system temp folder; its results are stamped `simulated` and shown as a test run.
- **Rollback** is classified like any fix (ceremony, this computer, signed policy) and refused with
  `catalogue_changed` when the signed list changed since the fix ran; the GUI offers it only while the signed list is
  the one the fix ran from.
- **Containment.** Only signals that name the device count toward the two independent signals; device-less signals
  are kept as context. An open draft for the same device is updated, not duplicated. An off-scope device gets no
  package and no card. Closed cards close their packages and decoy proposals; a declined decoy is not suggested again
  for that device for 30 days. `decoys.json` and the response index are written under file locks.
- **Safety-box record** is pinned in the audit-anchor store; a hand-written or edited record reads `never`. Wording
  in the app and the user guides now says plainly that this version cannot lock AI-written scripts in, so they run
  only while you are at the app.
- **E2E / screenshots.** Every Python seeding child runs with the sandbox home; the E2E fails if the real profile's
  audit-anchor folder changes during a run.

Still open after review (both closed in 8.5):
- **Verifier** (contract 2.1 `kind: "verify"` lines): nothing in normal use appends a verify line yet, so `verified`
  stays empty and the report's "verified fixed" count is 0 outside the demo. Recorded here as an open deviation.
- `AUTO-PATCH` ring / KEV / asset-class gate (see 8.1).

### 8.5 Completeness fixes (Wave 5 close-out)

Regression tests: `tools/axoltek/tests/test_wave5_completeness.py`, plus the extended E2E S19.
- **Hardener cards** (`swarm/hardener_exec.py`, called from `consumer.queue_step` for the ceremony actions). A
  fix for a finding becomes a catalogue card through `executor.propose_catalogue`, in normal runs and in watch
  passes. The entry is chosen in this order: the card's own `entry_id`, then the operator's
  `patch/remediation-map.json`, then the remediation lookup. A never-auto-touch device gets a Tier-3 card. When no
  entry fits, the plain card is kept as before.
- **AUTO-PATCH gate.** `hardener_exec.patch_gate` calls `rings.decide_auto_patch`. Then, for every earlier ring that
  has inventory members, it calls `promotion_decision` (members matched by address) and checks for a halt on the
  device's own ring. The refusal keys are `swarm.refuse.patch_not_eligible`, `swarm.refuse.ring_order` and
  `maintenance_window`.
  - `AUTO-PATCH` is a ceremony policy class (`t2policy.CEREMONY_POLICY_CLASSES`). It runs only under a signed Tier-2
    policy (`ask` / `auto`), attended, after the ceremony.
  - Just before the step runs, `execution._patch_regate` checks again. A closed window or an earlier ring still in
    soak makes the step wait; anything else refuses it.
- **Verifier.** After a fix succeeds, `execution.verify_result` re-runs the signed check-after step through the same
  backend and appends a `verify` line (`VERIFIED_FIXED` / `STILL_OPEN`) plus a blackboard outcome.
  - `verify_pending` runs once per attended apply, for results that have no verify line yet. It covers this
    computer only, while the ceremony is active. Simulated results are re-checked only by the simulated backend.
- **Real OS sandbox backends** (`os_sandbox.JobObjectBackend`, `LowIntegrityTokenBackend`,
  `WorkFolderOnlyBackend`, over a ctypes `WinApi`).
  - `sandboxed_run` starts the child suspended, labels its work folder low integrity, lowers the token, assigns a
    kill-on-close job without breakaway, then resumes the child. Any failure kills it.
  - `real_api()` / `real_backends()` are refused under pytest. All tests use a fake API, so nothing on the
    development computer is changed.
  - `ScriptSandboxRunner` receives the backends whose check passed (`passed_backends`) through
    `AgentLoop(os_sandbox=)` and `Conductor._os_sandbox_backends`.
  - Honest limit: the network backend stays `unavailable`. Windows does not filter loopback, so the canary cannot
    prove the per-program rule. A real check is therefore at most `partial`, and unattended scripts stay off.
- **Stable broker port.** The broker uses `DEFAULT_BROKER_PORT` (47361), bound exclusively, and falls back to a
  free port when that port is taken (the firewall rule then does not match: fail closed). `firewall_plan` shows a
  real per-program rule for `pwsh`.
- **Runtime reads `scripts_policy`.** `ai-config.json` carries `scripts_unattended`, from the stored
  `swarmScripts.unattended`; the reader is strict about its type.
  - `AiRuntime.scripts_state` for a run nobody started at the app requires all of these: `scripts_policy` (the
    safety box `verified`, the owner's opt-in, the release check passed, not Gentle), and every sandbox limit
    applied to this run's script launches.
- **E2E S19** in every language:
  1. Approve a catalogue card in **Needs your OK**.
  2. Press **Do approved steps now**: the real apply child runs through the launcher, with `--exec-outbox`
     recording only.
  3. The fix shows check before / fix / check after, a test-run mark and "Checked again: fixed" in **Fixes that ran**
     and in **Done and proven**.
  4. **Undo this fix** makes a new card.
  5. **I placed it** on a released decoy.

  The E2E launcher now runs a package child (`python -m axoltek.swarm`) through its `__main__.main()`. Before this,
  it refused such a child.
- **Replay.** There are four more sample attack scenarios: cloud identity probe, directory enumeration, admin group
  add and RC4 service ticket.

- **E2E race (final gates).** In S19 the test's approve helper called `aprLoad()` once. While the page's own refresh
  is still reading, `aprLoad()` hands back the earlier list, so a card made a moment before could be missing (seen
  once, in `ja`, under load). The helper now waits up to 5 seconds for the card. No product change: the page's next
  refresh shows the card.

Still open after 8.5: remote-device execution and `CRED-AUDIT` (8.0) stay deferred. Unattended Tier-2 classes stay
refused (owner decision 5). The network limit of the safety box is not provable on Windows (see above).
