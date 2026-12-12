<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Adaptive defensive swarm, Wave 4: interface contract (lane A / lane B)

Design: `docs/DESIGN-ADAPTIVE-DEFENSIVE-SWARM.md` (sections 4 Pathfinder / Watcher / Sentinel, 5.1, 6 "Likely next
attacker moves" and Settings, 7.4, 7.5, 11 items 2-4, 12, 13, 14 "Wave 4", 15, 16). Builds on
`SWARM-WAVE1..3-CONTRACT.md`; everything there still holds unless changed here. Both lanes code to this file. A change
to anything here is made in this file first and told to the other lane.

Wave 4 limits (both lanes, owner decisions of 2026-12-05):
- **Everything new is Tier 1 or a recommendation.** Pathfinder, Watcher, triggers, log import and tarpit config
  *files* are Tier 1 (`AUTO_TIER1`). Applying a tarpit config (`TARPIT-APPLY`) is a Tier-2 **recommendation-only** card
  (not a policy class, no Approve button). Tier 3 stays approval-only (`APPROVED_LATER`); no catalogue / patch /
  containment / decoy execution (decision 6: no execution before the owner's catalogue key ceremony in the GUI).
- **Watch mode is opt-in and always unattended** (decisions 3, 4, 5). The watch child never gets `--attended` or a
  ticket key, so it never runs Tier 2, never uses AI-written scripts, and only queues cards. "Do approved steps now"
  (Wave 3 `apply`) stays the only way approved Tier-2 steps run. Default: off.
- **Predicted routes are hypotheses.** Every route step carries `is_hypothesis: true`; a model may only re-order
  code-listed routes; it never adds a step, target or edge that counts towards a score.
- **GUI-only setup** (Wave 3 carry-over 1): first and second approver (name + phone channel), the alert-service public
  address, and alert-service start / stop are all done in the GUI. No env var, file edit or console step. The CLI
  stays "Advanced".
- Still deferred: credential audit under the policy (`CRED-AUDIT` recommendation-only, carry-over 2); decoy trip to
  containment draft (Responder, Wave 5).
- **Nothing in development or tests touches this PC's OS.** The watch child, the alert service and the Windows
  scheduled task are launched only through injectable seams (5.2); tests and E2E use fakes / an outbox. No real task is
  created, no real service is left running, no real network is probed (loopback test doubles only).

## 1. Ownership (no overlap)

| Lane A (core) | Lane B (GUI, report, i18n, docs) |
|---|---|
| `tools/axoltek/swarm/**`: new `pathfinder.py`, `coverage.py`, `watcher.py`, `triggers.py`, `watch.py`, `schedule.py`, `alert_setup.py`, `ingest.py`; existing `orchestrator.py`, `roles.py`, `actions.py`, `views.py`, `report_view.py`, `explain.py`, `fixtures*.py`, `__main__.py`, `consumer.py`, `hitl_queue.py`, `cosign.py` | `tools/gui_server.py` (only lane B) |
| `data/swarm/**` (new `attack-chains.json` + `attack-chains.schema.json`) | `tools/axoltek/i18n.py` (only lane B) |
| `tools/axoltek/trust/sandbox.py` (new names in `SWARM_STATE_FILENAMES`) | `tools/axoltek/locales/*.json` incl. `en.json` (only lane B) |
| `tools/axoltek/alerting/**`, `intel/**`, `graph/**`, `detections/**`, `compromise/**`, `drift/**`: reuse; additive edits only if unavoidable, recorded in 8.1 | `tools/axoltek/report/**` (`_adaptive.html.j2`, `_adaptive.md.j2`, renderer) |
| `tools/tests/fixtures/swarm/**` (incl. new synthetic `logs/`) | `tools/tests/test-gui-e2e.mjs` (S18), `capture-gui-screenshots.mjs`, `test-gui-contrast.mjs`, `tools/tests/e2e/**`, `SHOTLIST.json`, `docs/user/SHOTS.json` |
| tests `tools/axoltek/tests/test_wave4_core_*.py` | `docs/**` except this file (CHANGELOG, CONFIGURATION, user guide, THREAT-MODEL), screenshots |
| | tests `tools/axoltek/tests/test_wave4_gui_*.py` |

No runner change is planned (`run-engagement.ps1` / `easy-run.ps1` untouched; Pathfinder and Watcher join the existing
per-run pass). The cross-lane test `test_wave4_integration.py` is written last, by agreement.

## 2. Files on disk

Wave 3 rules: JSON UTF-8 no BOM, timestamps ISO-8601 UTC `Z`, atomic writes (`os.replace` with the Wave 3 retry).
All written by lane A code only. New names below are added to `trust/sandbox.SWARM_STATE_FILENAMES` (agent write guard
+ AST / ProbeLibrary name blocks): `routes.json`, `coverage.json`, `watch.json`, `watch.stop`, `watch-state.json`,
`watch-task.json`, `watcher.json`, `watch.lock`.

| Path | Writer | Read by |
|---|---|---|
| `<eng>/swarm/routes.json` | Pathfinder (each cycle) | `views.get_routes`, `report_view` |
| `<eng>/swarm/coverage.json` | `coverage.build` (each cycle, after Pathfinder) | `views.get_coverage`, `report_view` |
| `<eng>/swarm/watcher.json` | Watcher (each cycle) | `views.get_watcher`, `report_view` |
| `<eng>/swarm/tarpit/<asset>-<template>.conf` | Watcher (`detections/tarpit.generate_tarpit_configs`, REVIEW BEFORE DEPLOY banner) | Done and proven (file links) |
| `<eng>/swarm/watch.json` | watch child (heartbeat <= 10 s), `watch.note_killed` | `views.get_watch`, GUI watchdog |
| `<eng>/swarm/watch.stop` | `watch.request_stop` (GUI) | watch child (checked every tick <= 1 s) |
| `<eng>/swarm/watch-state.json` | watch child (trigger cursors, next due times) | lane A only |
| `<eng>/swarm/watch-task.json` | `schedule.register` / `unregister` (no secrets) | `schedule.status` |
| `<eng>/swarm/imports/index.json`, `IMP-<8hex>.raw`, `IMP-<8hex>.jsonl` | `ingest.import_log` (raw file registered in the evidence manifest) | Watcher, Sentinel, `ingest.list_imports` |
| `<eng>/alerting.json` | `alert_setup.*` via `alerting.config.update_raw` (creates from the template when missing; `execution.live` and `deception.autoResponse` are never changed) | alert service, `cosign` |

### 2.1 `routes.json` (`schema: "axoltek.swarm.routes/1"`)

```json
{
  "schema": "axoltek.swarm.routes/1", "run_id": "...", "generated_at": ts, "templates_sha256": "...",
  "routes": [{
    "route_id": "RT-1a2b3c4d", "template_id": "CHAIN-EXPOSED-ADMIN",
    "title": {"key": "swarm.route.title.exposed_admin", "params": {"asset": "192.0.2.10"}},
    "steps": [{"phase": "foothold", "asset": "192.0.2.10", "what": {key, params},
               "fact_ids": ["R-..."], "is_hypothesis": true}],
    "target": {"asset": "192.0.2.20", "crown_jewel": true},
    "score": 0-100,                                   // deterministic; model ranking never changes it
    "state": "open|being_closed|closed",              // closed = every cut step VERIFIED_FIXED; being_closed = a plan/card exists
    "counter": {key, params}, "counter_action_ids": ["HARDEN-PLAN-FILE"], "card_ids": ["C-..."],
    "evidence_ids": ["ev-..."], "producer": "deterministic|model:<name>@<digest>"
  }],
  "choke_points": [{"asset": "192.0.2.10", "port": 445, "service": "smb", "route_ids": ["RT-..."], "score": 0-100}],
  "totals": {"open": int, "being_closed": int, "closed": int},
  "previous": {"run_id": str|null, "open": int|null}     // for "routes fall run over run"
}
```

`phase` is one of `PHASES` (3.1). Steps only name assets that are in inventory **and** scope (design 7.3 rule 4).

### 2.2 `coverage.json` (`schema: "axoltek.swarm.coverage/1"`)

```json
{"schema": "axoltek.swarm.coverage/1", "run_id": "...", "generated_at": ts,
 "phases": [{"phase": "recon",
             "detections": [{"id": "agentic-...", "source": "agentic_pack|swarm_rule"}],
             "hardening":  [{"id": "PLAN-...", "action_id": "HARDEN-PLAN-FILE"}],
             "deception":  [{"id": "DC-...", "source": "deception_register"}],
             "state": "covered|partial|gap"}],          // covered = >=1 detection AND >=1 hardening-or-deception
 "gaps": int}
```

### 2.3 `watch.json` (`schema: "axoltek.swarm.watch/1"`)

```json
{"schema": "axoltek.swarm.watch/1", "pid": 1234, "watch_id": "W-<8hex>", "started_at": ts, "heartbeat_at": ts,
 "state": "starting|watching|working|stopping|stopped|killed",
 "speed": "gentle|normal|fast", "no_network": bool, "once": bool,
 "current": {"kind": "light|sweep|full|event", "run_id": "..."} | null,
 "next": {"light_at": ts, "sweep_at": ts, "full_at": ts},
 "last_trigger": {"kind": "<trigger kind>", "at": ts, "msg": {key, params}} | null,
 "counts": {"cycles": int, "triggers": int, "skipped_busy": int},
 "kill_after_s": int,                                    // 2 x wall-clock cap of the speed (design 7.4)
 "stop_reason": null | "requested|STOP|watchdog|error"}
```

Cadence: light observe every 15 min (local files and intel only, `--no-network` forced), discovery sweep daily (Tier 1
R1 probes through the broker), full cycle weekly. Event-driven: a trigger starts a focused pass of at most 2 cycles on
the affected assets. The run lock (`swarm/run.lock`) is held **only during a pass**; if a per-run Conductor holds it,
the pass is skipped and retried next tick (`counts.skipped_busy`, `swarm.watch.busy`).

Trigger kinds (lane A `triggers.detect`, cursors in `watch-state.json`): `alert` (new line in
`alerts/events-*.jsonl`), `decoy_trip` (decoy event there), `kev_delta` (`intel/kev_delta.delta_from_cache` matches
inventory), `new_device`, `new_port` (drift vs `swarm/inventory-snapshot.json`), `log_import` (new `imports/index.json`
item), `agent_tempo` (identity score >= `graph/tempo.AGENT_LIKE_SCORE`), `decision` (new `hitl-decisions.jsonl` line:
records a fact only, runs nothing).

### 2.4 `imports/index.json` (`schema: "axoltek.swarm.imports/1"`)

```json
{"schema": "axoltek.swarm.imports/1",
 "items": [{"import_id": "IMP-1a2b3c4d", "filename": "<cleaned, <=80 chars>", "kind": "<KINDS id>",
            "family": "events|flows|http", "bytes": int, "sha256": "...", "evidence_id": "ev-...",
            "imported_at": ts, "by": "gui|<name>", "records": int,
            "status": "ok|unrecognised|parse_error|empty"}]}
```

File contents are hostile data: parsed only by the fixed parsers, never placed in model context except through the
Wave 2 quarantine / nonce fences. `IMP-*.jsonl` holds normalised records (`SecurityEvent` / `FlowRecord` /
`HttpRequest` dicts).

### 2.5 Additive changes to earlier shapes

- `actions.REGISTRY` new ids: `PATHFINDER-ROUTES` (1, R0), `COVERAGE-MATRIX` (1, R0), `WATCH-AGENTIC-PACK` (1, R0),
  `WATCH-SCANNER-FP` (1, R0), `WATCH-BEACON` (1, R0), `LOG-IMPORT-PARSE` (1, R0), `TARPIT-CONFIG-FILE` (1, R0, file),
  `TARPIT-APPLY` (2, R2, touches; not in `t2policy.POLICY_CLASSES`, so always `approval_path: recommendation`,
  `not_executable_key: swarm.refuse.later_wave`).
- `status.json` `mode` may be `per-run`, `apply`, `watch-light`, `watch-sweep`, `watch-full`, `watch-event`;
  `counts` gains `routes_open`, `routes_closed`, `triggers`. Unset fields keep the Wave 1-3 goldens unchanged.
- Blackboard `fact` records for triggers carry `msg.key = swarm.trigger.<kind>` and `data.trigger = <kind>`; route
  facts carry `data.route_id`.
- `report_view.adaptive_section(eng, public)` gains `routes`, `coverage`, `tempo`, `watcher` (3.8). Existing keys
  (`totals`, `approval_totals`, ...) unchanged.

## 3. Python API lane B imports from lane A

Wave 1 section 3 rules hold: `eng` already resolved by `resolve_eng_dir`; **never raise** (errors return
`{"ok": False, "error": <code>}`); lazy import with a calm "not available" shape; no network and no subprocess,
except the injected callables named below.

### 3.1 `axoltek.swarm.pathfinder` / `coverage` (lane B reads through `views`)

```python
PHASES = ("recon", "foothold", "privilege_escalation", "internal_recon", "lateral_movement", "persistence", "objectives")
def predict(eng, *, run_id: str, now=None) -> dict      # Conductor only; writes routes.json; {"ok", "routes": int}
def build(eng, *, run_id: str, now=None) -> dict        # coverage.build; writes coverage.json; {"ok", "gaps": int}
```

Chain templates: `data/swarm/attack-chains.json` (ids `CHAIN-*`, each step = phase + fixed fact pattern + counter
action ids), validated against its schema at load; invalid file = no routes (`swarm.route.templates_invalid`), never
a crash. Original wording only (no copied framework text).

### 3.2 `axoltek.swarm.views` (additions)

```python
def get_routes(eng, limit: int = 3) -> dict
# {"ok": True, "available": bool, "run_id", "generated_at", "routes": [Route 2.1, top `limit` by score],
#  "choke_points": [... top 5], "totals": {...}, "previous": {...}}       available False = no routes.json yet
def get_coverage(eng) -> dict      # {"ok": True, "available": bool, "phases": [...2.2], "gaps": int}
def get_watch(eng, now=None) -> dict
# {"ok": True, "state": "off|starting|watching|working|stopping|stopped|killed|stale",
#  "pid": int|None, "watch_id", "started_at", "heartbeat_at", "heartbeat_age_s": int|None,
#  "stale": bool,                       # heartbeat_age_s > kill_after_s while state in starting|watching|working
#  "kill_after_s": int, "next": {...}, "last_trigger": {...}|None, "counts": {...}, "speed", "stop_reason"}
def get_watcher(eng) -> dict
# {"ok": True, "available": bool, "agentic_alerts": int, "scanner_clients": int, "agent_like_identities": int,
#  "beacons": int, "tarpit_files": [rel paths], "imports_used": [import_id]}
```

`get_status` gains `watch: {"state", "stale"}` (from `get_watch`) so the status strip can show "Watching".
`get_why(record_id)` for a route fact adds `"route": {"route_id", "template_id", "steps", "is_hypothesis": True}`.

### 3.3 `axoltek.swarm.watch`

```python
WALL_CAP_S = {"gentle": 600, "normal": 900, "fast": 1800}     # kill_after_s = 2 x this
def watch_argv(eng, *, python: str, speed: str = "gentle", ai: str = "off", once: bool = False) -> list[str]
# [python, "-m", "axoltek.swarm", "watch", <eng>, "--speed", speed, "--ai", ai] (+ "--once"). Never "--attended",
# never "--ticket-key-stdin". Bad speed -> "gentle".
def request_stop(eng, by: str = "gui") -> dict   # writes watch.stop; {"ok": True} | io_error
def clear_stop(eng) -> dict                      # removes a stale watch.stop before a start; {"ok": True}
def note_killed(eng, reason: str = "watchdog") -> dict   # watch.json state "killed", stop_reason; {"ok": True}
```

The child: exits within 2 s of `watch.stop` or STOP (tick <= 1 s), writes `state: "stopped"` in `finally`, releases
the run lock and stops the broker.

### 3.4 `axoltek.swarm.schedule` (Windows task while the GUI is closed)

```python
Runner = Callable[[list[str], float], tuple[int, str, str]]    # (argv, timeout_s) -> (rc, stdout, stderr)
CADENCES = ("daily", "weekly")
def task_name(eng) -> str                      # "\\Axoltek\\Watch-<8 hex of sha256(resolved eng path)>"
def build_task(eng, *, python: str, cadence: str, time: str) -> dict
# {"ok": True, "name", "xml": str, "argv_create": [...], "argv_delete": [...], "argv_query": [...]}
# XML: current user, InteractiveToken + LeastPrivilege (no stored password), MultipleInstances IgnoreNew,
# ExecutionTimeLimit = 2 x gentle wall cap, action = watch_argv(..., speed="gentle", once=True).
# argv uses schtasks.exe /Create /TN <name> /XML <eng>/swarm/watch-task.xml /F ; /Delete /TN <name> /F ; /Query /TN <name> /XML
def register(eng, *, python: str, cadence: str, time: str, by: str, runner: Runner, now=None) -> dict
# {"ok": True, "name", "cadence", "time"} | errors: name_required, bad_cadence, bad_time, unsupported_os, runner_failed, io_error
def unregister(eng, *, runner: Runner) -> dict  # {"ok": True} | not_registered | runner_failed
def status(eng, *, runner: Runner) -> dict      # {"ok": True, "registered": bool, "cadence", "time", "registered_by", "registered_at"}
```

`runner` is **required** (no default that touches the OS). Tests and E2E always pass a fake.

### 3.5 `axoltek.swarm.alert_setup` (approvers, public address, service command)

```python
CHANNEL_KINDS = ("ntfy",)       # topic-based phone push; needs no token, so no env var
def get_setup(eng) -> dict
# {"ok": True, "exists": bool,                                   # alerting.json present
#  "approvers": [{"id", "slot": "first|second", "name", "channel_kind", "server_url"}],   # topic never returned
#  "public_base_url": str, "public_base_url_ok": bool,           # https, or http on a loopback/RFC 1918 host
#  "bind": "127.0.0.1", "port": int,
#  "problems": [key],                                            # swarm.alertsetup.problem.* from alerting.config.validate
#  "can_start": bool}                                            # no blocking_problems
def save_approver(eng, *, slot: str, name: str, server_url: str = "https://ntfy.sh") -> dict
# Creates alerting.json from the template if missing (approvers / channels from the template are replaced, never
# kept). Mints a fresh random topic (secrets.token_urlsafe(24)) for a new approver or a changed server.
# {"ok": True, "approver_id", "phone_setup": {"server_url", "topic"}}
# errors: bad_slot, name_required, not_real_name (tickets.is_real_name), same_person (vs the other slot, folded), bad_url, io_error
def phone_setup(eng, approver_id: str) -> dict   # {"ok": True, "server_url", "topic"} | not_found  (GUI shows it again)
def remove_approver(eng, approver_id: str) -> dict          # {"ok": True} | not_found | io_error
def set_public_url(eng, url: str) -> dict                   # {"ok": True, "public_base_url"} | bad_url | io_error
def service_argv(eng, *, python: str) -> dict
# {"ok": True, "argv": [python, "-m", "axoltek.alerting", "serve", "--engagement", <eng>], "bind", "port"}
# | {"ok": False, "error": "not_ready", "problems": [key]}   (never a non-loopback --bind)
def send_test(eng, approver_id: str, *, send=None) -> dict  # one "test" message via cosign-style sender; {"ok"} | not_found | send_failed
```

Wave 3 `cosign.list_second_approvers` / `request_cosign` read the same `alerting.json`, so a second person saved here
is immediately offered by "Send phone link". The decoy carve-out and `execution.live` are untouched.

### 3.6 `axoltek.swarm.ingest` (GUI log import)

```python
KINDS = ("evtx-xml", "evtx-json", "entra-signins", "m365-ual", "cloudtrail", "azure-activity",
         "zeek-conn", "suricata-eve", "windows-dns", "access-log")
MAX_BYTES = 64 * 1024 * 1024
def import_log(eng, data: bytes, *, filename: str, kind: str | None = None, by: str = "gui", now=None) -> dict
# kind None = detect (compromise.event_importers.detect_kind, then log_importers / scanner_fingerprint by shape).
# {"ok": True, "import_id", "kind", "family", "records": int, "status": "ok"}
# errors: empty, too_large, bad_kind, unrecognised, parse_error, io_error   (a refused file is not kept)
def list_imports(eng) -> dict    # {"ok": True, "items": [2.4 item, newest first]}
```

### 3.7 `axoltek.swarm.fixtures` (additions)

- `make_demo_run(eng, "watch")`: finished run with `routes.json` (3 routes: open / being_closed / closed, 2 choke
  points), `coverage.json` (one `gap` phase), `watcher.json`, one tarpit file, trigger facts of every kind, an
  `imports/index.json` with 2 items, a fresh `watch.json` (`watching`). RFC 5737 / 1918 addresses, example names.
- `make_demo_watch(eng, *, stale: bool = False)`: only `watch.json` (stale = heartbeat older than `kill_after_s`).
- `make_demo_alert_setup(eng)`: two example approvers (`Alex Example`, `Sam Example`) on `https://ntfy.example.org`,
  loopback public URL.
- `FakeTaskRunner(outbox_path)`: records argv to a file, answers like `schtasks.exe`. `FakeLauncher(outbox_path)`:
  records argv, returns a fake process object (`pid`, `poll()`, `terminate()`, `wait()`); starts nothing.
- Synthetic logs: `tools/tests/fixtures/swarm/logs/` (one per family; includes hostile lines for the injection tests).

### 3.8 `report_view.adaptive_section` additions

```python
"routes":   {"top": [{"route_id", "title", "phases": [phase], "state", "score"}], "totals", "previous"},
"coverage": {"phases": [{"phase", "state", "detections": int, "hardening": int, "deception": int}], "gaps": int},
"tempo":    {"band_s": [900, 14400],
             "items": [{"kind": "evidence_to_proposal|proposal_to_approval|approval_to_verified|trip_to_draft",
                        "seconds": int|None, "within_band": bool|None, "count": int}]},   # trip_to_draft: None until Wave 5
"watcher":  {"agentic_alerts", "scanner_clients", "agent_like_identities", "beacons", "tarpit_files": int},
```

`public=True`: route titles and steps use phase words only (no assets, hosts or ports); choke points omitted.

## 4. HTTP endpoints (lane B adds to `gui_server.py`)

Wave 1-3 rules: `resolve_eng_dir(..., allow_examples=True)`; POSTs inside the session-token / CSRF guard; lane A errors
become `error_key: <prefix>.api.<error>` (prefixes in 6); never raise to the browser; 503 + `<prefix>.unavailable` when
the lane A module cannot be imported. New routes in `SWARM_WATCH_GET_ROUTES` / `SWARM_WATCH_POST_ROUTES` (earlier route
sets stay pinned).

| Method, path | Calls |
|---|---|
| GET `/api/swarm/routes?eng=` | `views.get_routes(eng)` |
| GET `/api/swarm/coverage?eng=` | `views.get_coverage(eng)` |
| GET `/api/swarm/watcher?eng=` | `views.get_watcher(eng)` |
| GET `/api/swarm/watch?eng=` | `views.get_watch(eng)` + whether the GUI holds the child (`gui_child: bool`) |
| POST `/api/swarm/watch/start` `{engagementDir, confirm: true}` | needs AUP, setting "per run + watch", no STOP, no other watch child; `watch.clear_stop`, `watch_argv(eng, python=sys.executable, speed=<setting>, ai=<Wave 2 effective>)`, launch via `WATCH_LAUNCH` (tracked for Emergency Stop and GUI exit) |
| POST `/api/swarm/watch/stop` `{engagementDir}` | `watch.request_stop`, then kill tree after 5 s if still alive |
| GET `/api/swarm/watch/schedule?eng=` | `schedule.status(eng, runner=WATCH_TASK_RUNNER)` |
| POST `/api/swarm/watch/schedule` `{engagementDir, cadence, time, by, confirm: true}` | `schedule.register(...)`; refused without `confirm` (`wch.api.confirm_required`) |
| POST `/api/swarm/watch/unschedule` `{engagementDir}` | `schedule.unregister(eng, runner=WATCH_TASK_RUNNER)` |
| GET `/api/swarm/alerts/setup?eng=` | `alert_setup.get_setup(eng)` + existing `_alerting_probe` (`running: bool`, `gui_child: bool`) |
| POST `/api/swarm/alerts/approver` `{engagementDir, slot, name, serverUrl}` | `alert_setup.save_approver(...)` (response `Cache-Control: no-store`) |
| POST `/api/swarm/alerts/approver/remove` `{engagementDir, approverId}` | `alert_setup.remove_approver` |
| GET `/api/swarm/alerts/phone-setup?eng=&approverId=` | `alert_setup.phone_setup` (`no-store`) |
| POST `/api/swarm/alerts/public-url` `{engagementDir, url}` | `alert_setup.set_public_url` |
| POST `/api/swarm/alerts/start` `{engagementDir}` | `alert_setup.service_argv` -> launch via `ALERT_SVC_LAUNCH` (tracked; stopped on GUI exit); 409 `alr.api.already_running` if the probe answers |
| POST `/api/swarm/alerts/stop` `{engagementDir}` | terminate the tracked child; 409 `alr.api.not_ours` if running but not started by this GUI |
| POST `/api/swarm/alerts/test` `{engagementDir, approverId}` | `alert_setup.send_test(eng, id, send=APR_COSIGN_SEND)` |
| POST `/api/swarm/import-log?eng=&kind=` raw body, header `X-Axoltek-Filename` | `ingest.import_log(eng, body, filename=..., kind=kind or None)`; body capped at `MAX_BYTES` before reading |
| GET `/api/swarm/imports?eng=` | `ingest.list_imports(eng)` |

**Watchdog** (lane B, GUI thread every 30 s while a watch child is tracked): `views.get_watch(eng)`; if `stale` ->
kill the tree, `watch.note_killed(eng, "watchdog")`, show `wch.watchdog_killed`.

**Seams** (module globals in `gui_server.py`, `None` in normal use; the E2E launcher / tests set fakes, as with
`APR_COSIGN_SEND`): `WATCH_LAUNCH(argv) -> proc`, `ALERT_SVC_LAUNCH(argv) -> proc`, `WATCH_TASK_RUNNER(argv, timeout)`.
Real defaults: `subprocess.Popen` (no shell, tracked) and `subprocess.run(["schtasks.exe", ...])` only after the user
confirmed in the GUI. The existing Device panel "copy this command" box for the alert service moves under "Advanced".

**GUI pieces**: "Likely next attacker moves" (top 3 routes as step chains in phase words, state pill, "what we're doing
about it", Why?), attack-stage coverage grid, Watch panel (on/off, status, next times, last trigger, "Keep watching when the
app is closed" with confirmation), Alerts and second person panel (your name + phone, second person's name + phone,
phone setup code shown on request, public address, Start / Stop / Send test), Import logs (file picker, kind
auto/choose, list). The Wave 3 `apr.phone_later` note becomes a link to the Alerts panel.

## 5. CLI and settings

### 5.1 CLI (Advanced; the app builds these)

```
python -m axoltek.swarm watch <eng> [--speed s] [--ai off|local] [--once] [--no-network]
python -m axoltek.swarm import-log <eng> <path> [--kind k]
```

`watch` has no `--attended` / `--ticket-key-stdin`. Hidden test-only flags (argparse `SUPPRESS`): `--tick-s`,
`--light-every-s`, `--sweep-every-s`, `--full-every-s`, `--max-passes`. Exit codes: Wave 1 section 4 (`0` stopped
normally or by `watch.stop`, `2` bad usage / missing scope, `3` STOP honoured, `4` another watch child already
running (a separate `swarm/watch.lock`; the run lock is only held during a pass), `5` chain broken, `1` unexpected).
`run --mode watch` stays refused (`2`); watch is only the `watch` subcommand. `run` / `apply` unchanged. No `run-engagement.ps1` /
`easy-run.ps1` switch is added.

### 5.2 GUI settings (lane B, per user `gui-settings.json`)

`swarmWatch: {"enabled": false, "speed": "gentle", "schedule": {"on": false, "cadence": "daily", "time": "02:00"}}`.
"Adaptive AI defence: off / per run / per run + watch": watch controls are disabled unless "per run + watch". Speed
reuses the Wave 2 Gentle / Normal / Fast setting unless overridden here.

## 6. Message keys and i18n ownership

Lane A appends to `explain.MESSAGE_KEYS` / `MESSAGE_PARAMS` (lane A test: every emitted key listed; lane B test: every
listed key has English + 9 real translations):

- `swarm.route.`: `title.<template>` {asset}, `step.<phase>.<pattern>` {asset, port, service}, `counter.<template>`,
  `state.{open,being_closed,closed}`, `templates_invalid`, `none`.
- `swarm.phase.<phase>` for every `PHASES` entry; `swarm.coverage.{covered,partial,gap}`.
- `swarm.trigger.<kind>` {asset|count|cve} for every trigger kind.
- `swarm.watch.`: `started`, `stopped` {reason}, `busy`, `pass_light`, `pass_sweep`, `pass_full`, `pass_event` {kind},
  `killed`.
- `swarm.watcher.`: `agentic_alert` {rule, count}, `scanner_client` {count}, `beacon` {asset, port}, `tarpit_file`
  {asset}, `agent_tempo` {count}.
- `swarm.ingest.`: `imported` {kind, records}, `status.<status>`.
- `swarm.alertsetup.problem.<code>` for each `alerting.config.validate` / `blocking_problems` reason lane A maps.
- `swarm.card.{what,why,if_no,undo}.tarpit_apply`; `swarm.msg.route_closed` {route}, `swarm.msg.routes_fewer` {before, now}.

| Prefix | Content decided by | Used for |
|---|---|---|
| `swarm.*` | lane A (list above + earlier waves) | feed, Why?, routes, coverage, watch lines, report |
| `rte.*`, `help.rte_*.{title,what,when,safe,skip}` | lane B | "Likely next attacker moves" panel and coverage grid chrome, `rte.api.*` |
| `wch.*`, `help.wch_*.{...}` | lane B | Watch panel, schedule confirm dialog, watchdog notice, `wch.api.*` |
| `alr.*`, `help.alr_*.{...}` | lane B | Alerts and second person panel, phone setup, start/stop/test, `alr.api.*` |
| `imp.*`, `help.imp_*.{...}` | lane B | Import logs panel, `imp.api.*` |
| `dfc.*` (new keys only) | lane B | status strip "Watching" pill |
| report `adapt.*` (new keys) | lane B | routes, attack-stage coverage matrix, defender tempo vs attacker window, watcher counts |

Every new control gets an (i) help entry in the five-part format. Plain wording, no overclaims: routes are
predictions, not proof; watch mode never changes anything on its own and never runs Tier 2; the scheduled task runs
only light checks as you, without a stored password; the phone link needs the alert service running and an address
the phone can reach; imported logs are read, never run; tarpit files are suggestions to review, not applied.

## 7. Tests

- Lane A `test_wave4_core_*.py`: chain templates schema + golden routes on the three Wave 1 estates (home, small AD
  with DC never-touch, cloud), 0 evidence-derived targets, `is_hypothesis` always true, model ranking cannot change
  score or add steps, route `closed` only on VERIFIED_FIXED; coverage states; Watcher over synthetic logs (agentic
  pack, fingerprint, beacon, tempo) + tarpit file only; every trigger kind with cursors (no double fire after
  restart); watch child with fake executors and hidden intervals: light pass never touches network, unattended (no
  Tier 2 dispatch, scripts off, cards only), lock skip when a run holds it, STOP / `watch.stop` exit within 2 s with
  0 later dispatches, heartbeat and `stale`; `schedule` XML content (InteractiveToken, LeastPrivilege, `--once`, no
  password) and argv with `FakeTaskRunner` only; `alert_setup` (template creation, placeholders replaced, same person
  refused, topic never in `get_setup`, carve-out and `execution.live` unchanged, `service_argv` refuses with blocking
  problems, never a LAN bind); `ingest` (each kind, size cap, unrecognised, hostile lines quarantined, evidence
  manifest entry); new sandbox names blocked; earlier goldens unchanged.
- Lane B `test_wave4_gui_*.py`: every endpoint + error keys + 503 shape; seams used (no real Popen / schtasks in tests);
  watchdog kill path; confirm required for schedule; `no-store` on phone setup; topic never logged or in settings;
  import body cap; Emergency Stop and GUI exit stop the watch and alert children; report routes / coverage / tempo /
  watcher in md + html and public masking; i18n parity incl. new `MESSAGE_KEYS`; help entries; no-file-instructions
  lint (Device panel CLI box only under Advanced).
- E2E `S18` (`--langs all --require-browser`) on `make_demo_run(eng, "watch")` + `make_demo_alert_setup` with
  `FakeLauncher` / `FakeTaskRunner` / `OutboxSender`: routes panel (3 routes, states, Why?), coverage grid with a gap,
  watch start / stop by mouse and keyboard, stale heartbeat -> watchdog notice, schedule confirm dialog, save two
  approvers + public URL, start / stop alert service (fake), send phone link now offered, log import of a synthetic
  file. Screenshot ids `defence-routes`, `defence-watch`, `defence-alert-setup`, `defence-log-import`; contrast for all.

## 8. Implementation notes and deviations

(Each lane records its own here, as in Waves 1-3.)

### 8.1 Lane A (core): notes and deviations

All lane A code is in `tools/axoltek/swarm/` (new: `pathfinder.py`, `coverage.py`, `watcher.py`, `triggers.py`,
`watch.py`, `ingest.py`, `schedule.py`, `alert_setup.py`, `stateio.py`, `fixtures_watch.py`). The route patterns are in
`data/swarm/attack-chains.json` (with `.schema.json`), the synthetic logs in `tools/tests/fixtures/swarm/logs/`, and the
tests in `tools/axoltek/tests/test_wave4_core_{routes,watch,watcher,setup}.py`.

Deviations and decisions (items marked GUI matter to lane B):

1. **Route step `port`.** Each route step has an extra `port` field (int or null) next to `phase / asset / what /
   fact_ids / is_hypothesis`. Choke points and the `closed` check use it. GUI: showing it is optional.
2. **`get_routes` error (GUI).** The view always returns `error_key`. It is null normally and
   `"swarm.route.templates_invalid"` when the route patterns file was invalid. Show that sentence instead of the
   empty-state text. A missing or unreadable `routes.json` gives `ok: true` with empty lists.
3. **Route state.** A route is `closed` only when every foothold port on the entry device has a later
   `VERIFIED_FIXED` outcome. For a KEV foothold, that means a `VERIFIED_FIXED` `KEV-FASTLANE` outcome. A later
   `STILL_OPEN` re-opens the route. A route is `being_closed` when the entry device has a plan file
   (`HARDEN-PLAN-FILE` DONE), a recommendation or an open approval card. `DONE` alone never closes a route.
4. **Domain controller.** Routes are predictions and never contact anything. A DC can therefore be a route's
   target (crown jewel), and an entry for templates other than directory takeover. The directory-takeover template
   never uses the DC as entry. Every route counter is a Tier-1 file action; this is checked when the templates load.
5. **When files and records are written.** Every run (per-run and watch) calls Pathfinder, coverage and the Watcher
   summary after each cycle. These write only the files `routes.json`, `coverage.json` and `watcher.json`, with no
   blackboard records, so the Wave 1-3 goldens are unchanged. **Only watch passes** write these blackboard records:
   - route facts (top 5, role `pathfinder`, `data.route_id`, `is_hypothesis`);
   - `swarm.msg.route_closed` and `swarm.msg.routes_fewer`;
   - trigger facts (role `watcher`, `data.trigger`).

   `routes.json.previous` holds the last *other* run's open count and stays the same across cycles of one run.
6. **Model ordering.** `pathfinder.apply_model_order(doc, ids, producer)` only re-orders routes the code listed.
   Unknown or duplicate ids are ignored, and the producer must be `model:<name>@<digest>`. Scores, steps, states,
   targets and choke points never change. It is not wired to a model call in this wave: Pathfinder calls no model.
7. **Coverage.**
   - Detections: the agentic pack rules, mapped by ATT&CK tactic tag to the seven phases, plus adaptive defence's
     own `swarm/detections/tempo-*.yml` rules.
   - Hardening: `HARDEN-PLAN-FILE` DONE outcomes on route-step devices. Their ids are `PLAN-<sha8>` of the file path,
     with no addresses.
   - Deception: decoys in the register that are `deployed` or `verified`.

   A phase is `covered` with a detection plus hardening or deception, `partial` with any one of the three, and a
   `gap` with none.
8. **Tempo in the report.** `adaptive_section()["tempo"]` keeps the Wave 1 keys (`evidence_to_action_s`,
   `kev_to_proposal_s`) and adds two:
   - `band_s: [900, 14400]`;
   - `items` for `evidence_to_proposal`, `proposal_to_approval`, `approval_to_verified` and `trip_to_draft`. Each item
     has the median seconds, a `count`, and `within_band` (seconds <= 14400; null when there is no data).

   `trip_to_draft` stays null until decoy-trip drafting exists, so no number is made up.
9. **Public report (GUI / report).** `adaptive_section(public=True)` still returns `None`, as the Wave 1 tests require.
   The masked public part is a separate function, `report_view.adaptive_public_section(eng)`. It contains:
   - route titles with empty params, phases, states and scores (no choke points);
   - coverage states and counts;
   - defender tempo;
   - Watcher counts.

   Use this function for the public report.
10. **Watcher steps.**
    - `LOG-IMPORT-PARSE` is a Watcher step. It notes each imported file once, as an `import|<id>` fact.
    - The three detector steps run only when a new file of their family arrived since the last `watcher.json`.
      Otherwise the last counts are carried forward.
    - `TARPIT-CONFIG-FILE` is offered once the Watcher has seen an agentic alert or a scanner. It covers at most 3
      devices that are in scope, not excluded, not never-touch and have a web port, and never the same device twice.
    - `TARPIT-APPLY` is a recommendation-only Tier-2 card. It has no handler and is in `LATER_WAVE_ACTIONS`.
    - Tarpit files are `swarm/tarpit/<ip>-nginx.conf`: log mode, a `REVIEW BEFORE DEPLOY` banner, anchored as evidence.
11. **Triggers.** The cursors live in `watch-state.json` (`cursors`). The first look is a baseline that fires nothing,
    so a restart never fires twice.
    - Alerts: per-file line counts of `alerts/events-YYYYMMDD.jsonl`. A file that got shorter is read again.
      `decoy_hit` and `device_canary_hit` count as `decoy_trip`; `test` is ignored.
    - KEV: `intel/kev-emergency.json` lines for inventory devices. Newly catalogued CVEs come first, using
      `kev_delta.delta_from_cache`.
    - Inventory: the `ip` and `ip:port` values seen before, plus the optional `swarm/inventory-snapshot.json`. The
      inventory reader accepts the plain list ConvertTo-Findings writes.
    - A `decision` trigger on its own only records a fact. The watch child writes it under `run.lock` and starts no
      pass for it.
12. **Watch child.** The command is `python -m axoltek.swarm watch <eng> [--speed] [--ai off|local] [--once]
    [--no-network]`. Hidden flags for tests only: `--tick-s --light-every-s --sweep-every-s --full-every-s
    --max-passes`.

    | Exit code | Meaning |
    |---|---|
    | 0 | stopped (normally or by `watch.stop`) |
    | 1 | unexpected error |
    | 2 | bad usage, or the folder or `scope.json` is missing |
    | 3 | engagement STOP |
    | 4 | another watch child holds `watch.lock`; nothing is written |
    | 5 | chain broken |

    A pass that finds the run lock busy is counted in `counts.skipped_busy` and retried on the next tick. A watch
    config always has `attended=False`, no ticket key and `apply_only=False`. `run --mode watch*` from the command
    line is refused (exit 2).
13. **Schedule.** The signature is `schedule.register(..., runner, now=None, os_name=None)`.
    - `runner` has no default; tests pass `FakeTaskRunner`.
    - `os_name` lets tests say "Windows" on any OS. Without it, `platform.system()` is used; any other OS gives
      `unsupported_os`.
    - The task XML is written as UTF-16 to `swarm/watch-task.xml`.
    - The task's working directory is the repository's `tools/` folder (`schedule.TOOLS_DIR`), so
      `-m axoltek.swarm` resolves.
14. **Alert setup.**
    - Approver ids are `approver-first` and `approver-second`. Their channels are `ntfy-approver-<slot>`: ntfy, a
      random 24-byte topic, no `tokenEnv`.
    - The first save drops the template's `approver-1/2` placeholder entries and its `REPLACE...` topics.
    - `url_ok` accepts https anywhere, and http only for loopback, `localhost` or RFC 1918 addresses. It uses an
      explicit list of these ranges, because Python's `is_private` also accepts documentation ranges.
    - `set_public_url` always writes `bind: 127.0.0.1` and `allowNonLoopbackBind: false`.
15. **Ingest.** The errors are `empty`, `too_large` (64 MiB), `bad_kind`, `unrecognised`, `parse_error` and `io_error`.
    The file is parsed from a temporary `.parse-*.tmp` copy inside `swarm/imports/`, which is always deleted; a refused
    file leaves nothing behind. An accepted file produces:
    - a raw copy `swarm/imports/IMP-xxxxxxxx.raw`, with evidence manifest kind `swarm-log-import`;
    - cleaned records in `IMP-xxxxxxxx.jsonl`: control and bidi characters removed, strings cut at 512 characters,
      depth <= 6;
    - an entry in `index.json` (`list_imports` shows the newest first).
16. **Message keys and proposed English (lane B owns the locale files).** Parameters are in braces.
    - `swarm.route.title.{exposed_admin|cleartext_creds|known_exploited|directory_takeover|exposed_database}`: "Admin
      page open on {asset}" / "Password sent in clear text on {asset}" / "Known-exploited weakness on {asset}" /
      "From {asset} to the domain controller" / "Database reachable from {asset}".
    - `swarm.route.counter.*`: "Close or restrict the admin page" / "Switch to an encrypted login" / "Install the vendor
      update" / "Limit who can reach the domain controller" / "Allow the database only from the app server".
    - `swarm.route.step.<phase>.<pattern>` ({asset}, {port}, {service}), for example:
      - recon.open_service: "An attacker could find {service} on {asset}";
      - foothold.admin_plane: "Could log in to the admin page on {asset} port {port}";
      - lateral_movement.smb_share: "Could move to {asset} through file sharing";
      - objectives.database: "Could reach the data on {asset}".

      The other step keys follow the same pattern.
    - `swarm.route.state.{open|being_closed|closed}`: "Open" / "Being closed" / "Closed (fix checked)".
      `swarm.route.templates_invalid`: "The route patterns file is damaged, so no routes are shown."
      `swarm.route.none`: "No likely routes found."
    - `swarm.phase.*`: "Finding targets", "Getting in", "Getting more rights", "Looking around inside", "Moving to other
      devices", "Staying hidden", "Reaching the data". `swarm.coverage.{covered|partial|gap}`: "Covered" / "Partly
      covered" / "Gap".
    - `swarm.trigger.*`:
      - alert: "{count} new alert(s)";
      - decoy_trip: "A decoy was touched ({count})";
      - kev_delta: "Newly listed exploited weakness {cve}";
      - new_device: "New device {asset}";
      - new_port: "New open port on {asset}";
      - log_import: "{count} new log file(s) imported";
      - agent_tempo: "{count} identity(ies) acting at machine speed";
      - decision: "{count} new decision(s) in the app".

      `swarm.trigger.label.*` are short labels of the same.
    - `swarm.watch.*`:
      - `.started`: "Watching started ({speed_key})";
      - `.stopped`: "Watching stopped: {reason_key}";
      - `.busy`: "A run was already going; the check waits";
      - `.pass_light` / `.pass_sweep` / `.pass_full`: "Light check" / "Daily sweep" / "Weekly full check";
      - `.pass_event`: "Re-check after: {kind_key}";
      - `.killed`: "Watching was stopped because it stopped answering";
      - `.reason.{requested|stop|watchdog|error}`: "you asked" / "Emergency Stop" / "it stopped answering" / "an error".
    - `swarm.watcher.*`:
      - `.agentic_alert`: "Imported events match {rule} ({count})";
      - `.scanner_client`: "{count} web client(s) look like an automated scanner";
      - `.beacon`: "Regular call-home traffic to {asset} port {port}";
      - `.tarpit_file`: "A slow-down settings file for {asset} is ready to review";
      - `.agent_tempo`: "{count} identity(ies) acting at machine speed".
    - `swarm.ingest.imported`: "Imported a {kind} log ({records} records)". `swarm.ingest.status.*`: "Imported" / "Not
      a log type we can read" / "Could not be read" / "Empty file".
    - `swarm.msg.route_closed`: "Route {route} is closed: the fix was checked". `swarm.msg.routes_fewer`: "Open routes
      went from {before} to {now}".
    - `swarm.alertsetup.problem.*`:
      - no_approvers: "Add two people who can approve";
      - one_approver: "Add a second person";
      - approver_name: "Use each person's real name";
      - approver_id: "An approver entry is damaged";
      - same_person: "The two approvers must be different people";
      - shared_channel: "Each person needs their own phone channel";
      - unknown_channel / channel_type: "A phone channel setting is damaged";
      - public_url: "Set an address the phones can reach";
      - service_setting / source_setting / device_key / block_adapter: "An advanced alert setting needs a look";
      - other: "The alert settings need a look".
    - The remaining keys get plain labels, for example "Check imported events against the AI-attack rules". They are
      `swarm.action.{pathfinder_routes|coverage_matrix|watch_agentic_pack|watch_scanner_fp|watch_beacon|log_import_parse|tarpit_config_file|tarpit_apply}`,
      `swarm.check.{agentic_pack|scanner_fp|beacon|log_import}` and `swarm.file.{routes|coverage|tarpit}`.
    - `swarm.card.{what|if_no|undo}.tarpit_apply`: "Turn on the slow-down settings on this web server" / "Automated
      scanners keep full speed" / "Remove the settings file and reload the web server".

    The `swarm.watch.*` lifecycle keys are defined for the GUI; the watch child itself writes only `watch.json`.
17. **Open item.** `test_wave1_gui_i18n` (lane B) fails until every locale has the new `MESSAGE_KEYS` above.
18. **Pinned Wave 1 assertions updated to this contract.** `test_wave1_core_blackboard` now lists the Wave 4 registry
    ids (2.5), and `test_wave1_core_views` checks that the Wave 1 tempo keys are present, no longer that they are the
    only keys (3.8). The Wave 1-3 golden blackboards are unchanged.
19. **Fix found by the tests.** `triggers` read `assets/inventory.json` only as an object. The inventory
    ConvertTo-Findings writes is a list, so `kev_delta`, `new_device` and `new_port` could never fire. The reader
    now accepts both shapes.
20. **Deferred from the design (see 10.2).** Watcher LLM-spend (`compromise/llm_spend.py`); Kerberoast-to-DCSync and
    webhook-egress templates and reuse of `graph/builder.py` / `intel/ttp_library.py`; route weighting in Triage and a
    model call for `apply_model_order`; reuse of `drift/scheduler.py` (deviation: the watch task has its own XML);
    the Wave 3 queue / decision head anchor. The person notice after unattended passes (design 5.1) is built (10.1).

### 8.2 Lane B (GUI, report, docs): notes and deviations

- Extra endpoints beyond section 4: POST `/api/swarm/watch/settings` (saves `swarmWatch`: per run only / per run
  and watch, speed) and GET `/api/swarm/tarpit?eng=&file=` (download one suggested `.conf` file from
  `swarm/tarpit`, strict name pattern, 256 KB cap, `no-store`, `nosniff`).
- AUP gating: `/api/swarm/watch/start`, `/api/swarm/watch/schedule` and `/api/swarm/alerts/start` are in
  `AUP_GATED_POST_PATHS`. Stop, unschedule, settings, approvers and import stay available.
- Watch AI mode: the child gets `--ai local` only when the Defence AI settings say local, the AI release gate
  passed, the engagement has an AI policy and `ai_config.effective(..., attended=False, present=False)` still says
  local; otherwise `--ai off`. The app also checks lane A's argv (`wch_argv_ok`: our Python, `-m axoltek.swarm
  watch`, never `--attended` / `--ticket-key-stdin`).
- Import kinds: message keys use underscores (`imp.kind.zeek_conn` for kind `zeek-conn`). The raw-body import
  requires `Content-Type: application/octet-stream`; the length is checked before reading.
- Lane B-only keys: `wch.speed_*` and the report's `adapt.*` keys (en.json and the 9 locales).
- Report: the public variants use `adaptive_public_section` and show "Predicted route n" instead of route titles
  or hosts. In the report view dict the watcher list is `rows` (not `items`, which collides with `dict.items` in
  Jinja). Stage chains are joined with an arrow.
- E2E launcher: `install_watch_fakes` sets `FakeLauncher` (watch child and alert service) and `FakeTaskRunner`;
  when `fixtures_watch` cannot be imported it installs seams that refuse (launch raises, runner returns
  "Access is denied"), so a real child or task is never started. `APR_SERVICE_PROBE` reports the alert service as
  running only for the `approvals-demo` engagement or when this GUI holds the (fake) child.
- Screenshots `defence-routes`, `defence-watch`, `defence-alert-setup`, `defence-log-import` use the new setup step
  `demo-watch` (demo run, fresh heartbeat, both approvers, public address).
- Not done in Wave 4: a GUI switch for the decoy auto-response opt-in (still `PENDING_P2`
  `dev28.alert_decoy_readonly`); an approved Tier 3 step is still recorded only.

### 8.3 Integration (both lanes): notes and fixes

Checked across the two lanes: every Wave 4 endpoint calls the lane A function named in section 4 with the signature in
section 3 (no missing symbols); `routes.json`, `coverage.json`, `watcher.json`, `watch.json`, `imports/index.json`
and `alerting.json` are read by the GUI and the report in the shapes lane A writes; the watch settings reach
`watch_argv` (speed, `--ai off` unless the AI release check passed); defaults stay off (watch mode, Windows task,
alert service, decoy auto-response, live execution).

Fixes made during integration:

1. **Damaged route patterns now reach the page.** `/api/swarm/routes` forwards `views.get_routes()["error_key"]`
   (only `swarm.route.*` keys), and the "Likely next attacker moves" panel shows that sentence in place of the
   normal empty text (8.1 item 2). Before this the key was dropped and the page said "no routes yet".
2. **"Add a second person", not "must be different people".** With only one approver saved, starting the alert
   service answered `swarm.alertsetup.problem.same_person`, because `alerting.config.blocking_problems` words the
   problem differently from `validate`. `alert_setup.problem_code` now counts the people for both wordings, so the
   start refusal says `one_approver` (or `no_approvers`), matching the panel's own problem list.
3. **A JavaScript regular expression inside the page string** was written with single backslashes, which Python
   reports as an invalid escape (a `SyntaxWarning` at import). It is now escaped like the rest of the page.

Simulated end to end (scratch copy of the synthetic small-business estate, isolated home folder, no network): a real
Tier-1 per-run pass wrote routes and coverage, and the GUI served the same top 3 routes, totals and phases; the GUI
started a real, short-lived watch child with lane A's command line (unattended, `--ai off`) plus the hidden test
flags; three synthetic logs imported through the GUI fired a `log_import` trigger, the event pass ran the Watcher
(scanner and AI-attack counts, one tarpit file with the REVIEW BEFORE DEPLOY banner, downloadable), `TARPIT-APPLY`
stayed a recommendation and no Tier-2 step ran; a stop request ended a second watch child in under 5 s with
`stop_reason: requested`; the Windows task was registered and removed only through `FakeTaskRunner` (XML:
InteractiveToken, LeastPrivilege, `--once`, no password); two approvers and the public address were saved in the
GUI, Wave 3 `cosign` then offered the second person, the alert service started (fake launcher, loopback only),
a test message went to the outbox, and Emergency Stop cleared every tracked child; the full and board reports
carried the predicted routes, attack-stage coverage and watcher parts, and the board version named no route device.
`tools/axoltek/tests/test_wave4_integration.py` keeps the cross-lane parts of this as tests.

Noted, not changed: the alerting template's default public address is `http://127.0.0.1:8711`, which section 3.5
counts as valid, so the alert service can start before a phone-reachable address is set. Phone links then only open
on this computer; the panel's help says the phone needs an address it can reach.

## 9. Review fixes (2026-12-06)

`tools/axoltek/tests/test_wave4_review_fixes.py` holds one regression test per confirmed reviewer finding.

- Liveness is progress: `get_watch` is stale when a pass has been `working` longer than `kill_after_s`, however
  fresh the heartbeat. The child also halts its own overdue pass and ends itself after a grace period.
- Event passes: triggers waiting for an event pass are merged per kind; at least `EVENT_MIN_GAP_S` between event
  passes, at most `EVENT_DAILY_CAP` per day (the rest are counted as `suppressed`), at most `EVENT_NET_PER_DEVICE`
  network re-checks per device per day. A busy run lock is retried after `BUSY_RETRY_S`.
- Watch mode is opt-in at the child too: `swarm/watch-allowed.json` (written by the GUI setting). Switched off, a
  child (also one started by the Windows task) stops with `stop_reason: "off"`, and the GUI removes its Windows task.
- `watch.stop` names the child it is for (`target`); an untargeted request older than the child is stale, ignored
  and deleted; an honoured request is removed on exit.
- A light pass is skipped (no blackboard records, `counts.light_skipped`) when its inputs are unchanged and the two
  previous real passes derived the same facts; it runs at least every `LIGHT_RECHECK_S`.
- Watch passes write `watch-status.json` / `watch-summary.json`; the report section uses the newest run a person
  started (`report_view._person_run_id`).
- Trigger cursors: alerts are read by byte offset, complete lines only, in bounded chunks (old line-count cursors
  take a fresh alert baseline); "seen" lists never drop a current item.
- Children cannot outlive the app: watch child and alert service get `--parent-pid` and are put in a Windows Job
  Object with kill-on-close; the alert service also stops on `alerts/state/service.stop` (the Stop button, also for
  a service the app did not start).
- The second person's phone topic is shown only during a 10-minute pairing window after it is made; "Make a new code"
  replaces it and withdraws co-sign links already sent to the old one. "Reset alert settings" repairs the settings
  that have no form (sources, trusted proxies, invalid device keys, blocking adapter), keeping people and execution.
- Windows task status is asked only when this app recorded a task, cached for 5 minutes, and polled rarely.

## 10. Completeness review (2026-12-06)

A completeness check of Wave 4 against design sections 4, 5.1, 13 and 14 found ten gaps. Each is either closed in
code (with a test in `tools/axoltek/tests/test_wave4_gap_closure.py`) or recorded here as a deferral with its reason.

### 10.1 Closed in code

1. **Synthetic log fixtures were ignored by git.** `.gitignore` ignores `*.log`, so `tools/tests/fixtures/swarm/logs/
   access.log` and `zeek-conn.log` (needed by `test_wave4_core_watch.py` and `test_wave4_core_watcher.py`) would have
   been left out of a commit. `.gitignore` now ends with the negation `!tools/tests/fixtures/swarm/logs/*.log` (after
   `*.log`, next to the existing fixture negation). The test checks the order and, in a git checkout, that
   `git check-ignore` no longer matches them.
2. **A person is told when an unattended pass needs them (design 5.1).** New module `swarm/person_notify.py`. After
   every watch pass (light, sweep, full, event-driven, and the Windows task's one-shot pass) the watch child calls
   `person_notify.notify_new_cards`. When the list of cards waiting for a decision (`hitl_queue.pending_card_ids`,
   read-only) gained a card since the last notice, the first person (`approver-first`, else the first listed
   approver with a channel) gets one Tier-1 notice through their own alert channel:
   - built only by `alerting.notify.build_message`: engagement short id, severity `medium`, event class
     `manual_action_required`, an `EVT-xxxxxxxx` id and **no link** (the decision is made in the app); no device,
     address, name or card text;
   - at most one notice per 15 minutes (`MIN_GAP_S`; cards that arrive meanwhile go in the next one) and 6 a day
     (`DAILY_CAP`); a failed send is tried again after the next pass;
   - no `alerting.json` or no person with a channel: nothing is sent (`not_set_up`) and the cards are remembered, so
     setting up alerts later does not send a burst for old cards;
   - never with `--no-network`, never after STOP or a broken chain;
   - state in `swarm/notify-state.json` (card ids already told, last send, today's count); `watch.json`
     `counts.notified` counts the notices;
   - the sender is injectable (`WatchLoop(notify_send=...)`); `tests/conftest.py` replaces the default sender with
     one that refuses, so no test can send a real message.

   The watch panel says so in plain words (`wch.notify_note`, translated in the 9 locales). A per-run pass is
   started by a person at the app and sends nothing.
3. **GUI-only wording.** `dev28.alert_loopback_warn` (device v2.8 panel) no longer says "(Advanced:
   service.publicBaseUrl in alerting.json.)". It now points to the field "Address phones use to reach the alert
   service" under "Alerts and second person" (the same setting), in English and the 9 locales.
4. **Out-of-date Wave 3 text removed.** `apr.phone_later` ("... come in a later version") is gone from `CATALOG`, the
   9 locales and `test_wave3_gui_gapfix.py`; the old "Gap review: ... later version" comment in `aprPhoneOpen` is
   replaced by one line that names the Alerts and second person panel.
5. **Footprint measured (design 13).** `test_idle_watch_mode_uses_little_cpu_and_memory` runs the real watch loop at
   its real tick and heartbeat between passes and asserts idle CPU < 5% and RSS < 500 MB (the whole test process, so
   an upper bound). `test_kev_delta_reaches_a_visible_proposal_within_fifteen_minutes` measures, with the real
   Conductor and fake executors, the time from a new KEV line for an inventory device to the event pass's trigger
   record, and asserts that this plus the worst-case wait the event budget allows (`EVENT_MIN_GAP_S` + one tick) is
   <= 15 min. **Release check (owner's PC, not automatable here):** the same three figures with a real engagement
   and the resident local model, measured once on the release machine (Task Manager / `watch.json` timestamps), and
   the deterministic 25-host cycle <= 60 s.

### 10.2 Deferred (recorded, not built in Wave 4)

6. **Watcher LLM-spend signal (`compromise/llm_spend.py`).** Not a Watcher step yet. The importer reads provider
   usage exports (CSV/JSON billing data), which is not one of the GUI log-import kinds (3.6); adding it needs a new
   import kind, its own detection of the file shape, a Watcher count, report text and 9-locale strings. The importer
   is not reachable from the app at all today (no GUI import, no report part), so the swarm has nothing to read
   yet. Planned for Wave 5 with the Responder (LLM-spend is a containment signal).
7. **Pathfinder template breadth.** Wave 4 ships five templates in `data/swarm/attack-chains.json` (exposed admin
   page, clear-text credentials, known-exploited weakness, directory takeover, exposed database). The design also
   names **Kerberoast to DCSync** and **webhook egress** chains and reuse of `graph/builder.py` and the signed TTPs of
   `intel/ttp_library.py`. Not done: a Kerberoast chain needs service-account (SPN) facts and a webhook-egress chain
   needs egress facts, and neither is in the inventory the swarm reads today (they come from the credentialed AD
   review and the egress importer); a template without its facts would only add guesses. `graph/builder.py` builds
   the report's attack graph from the finished report model, while Pathfinder works on the swarm's own per-port facts
   during a run, before any report model exists; signed TTPs are hunting leads (indicator matching), not route
   steps. Deferred to Wave 5 together with the credentialed facts;
   new templates stay data plus message keys, validated when they load (8.1 item 4).
8. **Routes do not order the work yet; `apply_model_order` is not wired.** Triage still orders by its Wave 1-3 rules
   (KEV SLA, port class, lessons). Weighting work by route / choke point would change the order of records and
   therefore the Wave 1-3 golden blackboards, and routes are written after each cycle, so only later cycles could use
   them. `pathfinder.apply_model_order` exists and is tested (8.1 item 6) but no model call uses it in Wave 4
   (Pathfinder calls no model). Both are deferred to Wave 5, behind new goldens.
9. **`schedule.py` does not reuse `drift/scheduler.py`.** Design 5.1 says the Windows task uses the
   `drift/scheduler.py` definitions. That module writes a task for a full headless assessment (`easy-run.ps1
   -NonInteractive`, Standard scan profile). The watch task must instead run one light watch pass (`python -m
   axoltek.swarm watch <eng> --speed gentle --once`), as the current user with an interactive token, lowest rights, no
   stored password and `IgnoreNew` (3.4), so `schedule.py` builds its own XML with the same low-privilege rules. This
   is a recorded deviation, not a gap in safety.
10. **Wave 3 carry-over 3 (queue / decision head anchor for newest-line edits).** Still optional and not done:
    the queue and decision files are hash chains, so editing an older line is detected, but the newest line can be
    rewritten without a stored head anchor. Deferred to Wave 5 together with the evidence anchoring of execution
    results; the blackboard itself keeps its manifest anchor.
