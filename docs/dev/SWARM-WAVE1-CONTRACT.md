<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Adaptive defensive swarm, Wave 1: interface contract (lane A / lane B)

Design: `docs/DESIGN-ADAPTIVE-DEFENSIVE-SWARM.md` (sections 3, 4, 5, 6, 9, 11, 14 "Wave 1").
Both lanes code to this file. A change to anything here is made in this file first and
told to the other lane.

Wave 1 limits (both lanes): deterministic only (no model call; `--ai off` is the only
value); per-run mode only (`--mode watch` is refused, exit 2); only computed tier <= 1 is
executed; every tier 2 or 3 intent becomes a **recommendation** (`status: RECOMMENDED`,
`human_action: NONE`), with or without a signed Tier-2 policy (owner decision 1). No
AI-written scripts. No signed tickets, no stdin key (Wave 3). Adaptive defence is **off by
default** everywhere (owner decision 3).

## 1. Ownership (no overlap)

| Lane A (core) | Lane B (runner, GUI, report, i18n, docs) |
|---|---|
| new `tools/axoltek/swarm/**` | `tools/runner/run-engagement.ps1` |
| new `tools/axoltek/agent/__main__.py` (alias) | `tools/easy-run.ps1` |
| `tools/axoltek/agent/*` (existing) | `tools/gui_server.py` (only lane B) |
| `tools/axoltek/gate/*`, `guard/*`, `intel/*` | `tools/axoltek/i18n.py` (only lane B) |
| `tools/axoltek/router/*`, `llm/providers.py` | `tools/axoltek/locales/*.json` incl. `en.json` (only lane B) |
| `tools/axoltek/trust/sandbox.py` | `tools/axoltek/report/**` (model, renderer, templates) |
| `tools/axoltek/graph/tempo.py` (callers only) | `tools/tests/test-gui-e2e.mjs` (S15), `capture-gui-screenshots.mjs`, `test-gui-contrast.mjs` |
| tests `tools/axoltek/tests/test_wave1_core_*.py` | tests `tools/axoltek/tests/test_wave1_gui_*.py` |
| fixtures `tools/tests/fixtures/swarm/**` | `docs/**` except this file (CHANGELOG, CONFIGURATION, user guide), screenshots |

This contract file is shared; edit only by agreement. Neither lane edits the other's
files; lane B needing a lane A change (or the reverse) asks for it.

Carry-overs lane A also does: `router/roles.py` drops the mock fallback; the swarm builds
providers only through `llm/providers.build_provider` / `production_chain`;
`trust/sandbox.py` adds `policy-usage.json`, `hitl-decisions.jsonl`, `t2-policy.json`
and `PAUSE` to `AGENT_PROTECTED_FILENAMES` (agent write guard) **without** adding them to
the read-only `CONTROL_FILENAMES`, plus a narrow guarded-writer exemption used only by
`gate/policy_usage.PolicyUsageStore` (and the blackboard writer for `swarm/*.jsonl` it
owns); `agent/loop.py _model_script_check` stays.

## 2. Files on disk (all under `<eng>` = the engagement folder)

All JSON is UTF-8, no BOM. JSONL = one object per line, `\n` endings. Timestamps are
ISO-8601 UTC with `Z`. Writers are lane A only; lane B only reads, except `swarm/PAUSE`
(written through lane A's `control` functions, section 3.3).

| Path | Writer | Purpose |
|---|---|---|
| `swarm/run.lock` | Conductor | `guard/lock.FileLock`; body `{"pid":int,"run_id":str,"started_at":ts}` |
| `swarm/blackboard.jsonl` | Conductor | hash-chained record log (2.1) |
| `swarm/status.json` | Conductor | live status, atomic rewrite at every step (2.2) |
| `swarm/summary.json` | Conductor | final status + totals, written in `finally` (2.3) |
| `swarm/lessons.json` | Conductor (`lessons.py`) | cooldowns / de-dupe; internal to lane A |
| `swarm/policy-usage.json` | existing `PolicyUsageStore` | unchanged format |
| `swarm/PAUSE` | GUI via `control.request_pause` | presence = paused; body `{"by":str,"at":ts}` |
| `STOP` (and `scope.json` `stopFlagPath`, if set) | GUI `/api/stop` (existing) | the swarm checks both before every dispatch |
| `ai-decisions.jsonl` | existing `AgentLoop` writer | unchanged |
| `scope-proposals.json` | Conductor (action `SCOPE-PROPOSAL`) | existing proposals flow, propose only |

### 2.1 Blackboard record (`schema: "axoltek.swarm.record/1"`)

Chain rule identical to `agent/audit_chain`: `prev_entry_sha256` = SHA-256 hex of the
previous stripped line, `""` for the first line. One record per line (same line-break
escaping as `agent/loop._one_line_json`).

```json
{
  "schema": "axoltek.swarm.record/1",
  "seq": 12,                       // 1-based, gap-free
  "id": "R-000012-3f9a2c1b",       // R-<seq 6 digits>-<8 hex>
  "ts": "2026-12-05T10:00:00Z",
  "run_id": "9c1e...32hex",
  "cycle": 2,                      // 0 = run start/end records
  "kind": "run|fact|claim|prediction|intent|decision|outcome|lesson",
  "role": "conductor|warden|sentinel|triage|scout|hardener|verifier|scribe",
  "producer": "deterministic|template|model:<name>@<digest>",
  "asset": "192.0.2.10" ,          // or null; inventory asset id/IP only, never from evidence text
  "action_id": "PROBE-BANNER",     // registry id (3.5) or null
  "tier": 1,                       // computed tier 0-3, or null
  "risk": "R1",                    // R0-R3 or null
  "status": "OBSERVED|PLANNED|DONE|VERIFIED_FIXED|STILL_OPEN|FAILED|RECOMMENDED|REFUSED|QUARANTINED|INFO",
  "human_action": "AUTO_TIER1",    // agent.loop.HumanAction value, or null for non-action records
  "cites": ["R-000003-..."],       // record ids this one relies on (must exist earlier in the chain)
  "evidence_ids": ["ev-..."],      // ids from the existing evidence manifest (guard/evidence.py)
  "msg": {"key": "swarm.msg.check_done", "params": {"asset": "192.0.2.10", "check_key": "swarm.check.banner", "result_key": "swarm.result.ok"}},
  "why": {"key": "swarm.why.open_service", "params": {"asset": "192.0.2.10", "port": "445"}},   // or null
  "data": {},                      // role-specific, lane B must not depend on it
  "prev_entry_sha256": "..."
}
```

`msg` / `why` rules: `key` is always one of `axoltek.swarm.explain.MESSAGE_KEYS` (section
5). `params` values are plain strings (already redacted, length <= 200). A param whose
name ends in `_key` holds another `MESSAGE_KEYS` key that the GUI/report translates first.
The GUI and report HTML-escape every param.

### 2.2 `swarm/status.json` (`schema: "axoltek.swarm.status/1"`)

```json
{
  "schema": "axoltek.swarm.status/1",
  "run_id": "...", "pid": 1234,
  "state": "working|paused|stopped|finished|error",
  "mode": "per-run", "speed": "gentle", "ai": "off",
  "cycle": 2, "cycles_max": 6,
  "started_at": ts, "updated_at": ts, "heartbeat_at": ts,
  "stop_reason": null,             // or a STOP_REASONS value (2.4) once state is stopped/finished/error
  "counts": {"facts": 0, "auto_done": 0, "recommended": 0, "verified_fixed": 0, "still_open": 0, "refused": 0, "quarantined": 0},
  "budget": {"model_calls_used": 0, "model_calls_max": 20, "wall_clock_s": 0, "wall_clock_max_s": 600}
}
```

### 2.3 `swarm/summary.json` (`schema: "axoltek.swarm.summary/1"`)

`status.json` fields plus `"finished_at"`, `"exit_code"`, and
`"chain": {"ok": bool, "entries": int, "head": str|null, "reason": str}`.

### 2.4 Enumerations

- `STOP_REASONS` (`axoltek.swarm.STOP_REASONS`): `completed`, `no_progress`,
  `cycle_cap`, `wall_clock`, `budget`, `stop_file`, `circuit_breaker`, `chain_broken`,
  `lock_held`, `refused`, `error`.
- View states (section 3.2, `get_status().state`): the `status.json` states plus `off`
  (no status file) and `interrupted` (state `working`/`paused` but heartbeat older than
  2 x cycle cap, or pid gone).

### 2.5 Lane A implementation notes (additions, no shape changes)

- Extra files lane A writes (lane B never depends on them): `swarm/plans/*.md`,
  `swarm/tickets/*.json`, `swarm/exports/fix-list.csv`, `swarm/exports/tickets-{jira,servicenow,thehive}.{csv,json}`,
  `swarm/exports/review-playbook.yml` (only when a catalogue entry matched), `swarm/detections/tempo-*.yml`,
  `swarm/findings/F-INJECTION-*.json` (read by `AgentLoop` quarantine), `swarm/inventory-snapshot.json`,
  `swarm/timeline.json`, `evidence/swarm/<run>/...`. All go through `guard/evidence.write_anchored`.
- Hardener files are built only through `remediation/catalogue` (`lookup` / `render_entry`),
  `remediation/tickets.build_change_ticket` / `export_tickets`, `remediation/exporters.export_ansible` and
  `detections/sigma.generate_tempo_rules` (a base rule plus an `event_count` correlation that passes
  `agentic_pack.validate_rule`). A catalogue entry is chosen deterministically (first match for the
  finding and the device OS that needs no parameter); no match means guidance only, no command.
- The Conductor verifies `ai-decisions.jsonl` with `verify_chain_anchored` as well as the blackboard,
  before the run and at the start of every cycle; a broken chain ends the run with `chain_broken`
  (exit 5). `GET /api/swarm/audit-pack?eng=` returns the audit pack zip (`swarm/audit_pack.py`).
- The blackboard head is also anchored outside the engagement (`agent/audit_anchor`, section
  `blackboard`, `record_blackboard_head`), like `ai-decisions.jsonl`.
- `msg` may be `null` on an `outcome` that has no catalogue sentence (`TEMPO-CORRELATE`,
  `REPORT-TIMELINE`); such records are not in the feed. `KEV-FASTLANE` and `DRIFT-COMPARE` use
  `swarm.msg.check_done` with `asset` = `""`.
- Cooldown notes are `kind: "lesson"`, `role: "triage"`, `status: "INFO"`
  (`swarm.msg.lesson_cooldown`).
- `get_status` "interrupted": the cycle cap is `wall_clock_max_s / cycles_max` (at least 10 s).
- `report_view.adaptive_section(...)["stop_reason"]` is `""` while the newest run has not finished.
- Scope suggestions use the existing `scope-proposals.json` format (`kind: "addHost"`,
  `source: "runner"`, `status: "PENDING"`) under `scope-proposals.json.lock`.
- `probe_workers` per speed is plumbed but Wave 1 dispatches one step at a time.

## 3. Python API lane B imports from lane A

All functions below: `eng` is a `str | Path` that lane B has **already resolved** with
`gui_server.resolve_eng_dir`; read-only unless stated; **never raise** (bad or missing
input returns `{"ok": False, "error": <code>}` or the "off" shape); bounded reads
(64 MiB / 200 000 lines, like `audit_chain`); no network, no subprocess. Lane B imports
lazily (`importlib.import_module`) and shows "off" if the import fails.

### 3.1 `axoltek.swarm` (package root)

```python
STOP_REASONS: tuple[str, ...]
VIEW_STATES: tuple[str, ...]          # off working paused stopped finished error interrupted
```

### 3.2 `axoltek.swarm.views`

```python
def get_status(eng) -> dict
# {"ok": True, "state": VIEW_STATES, "status": <status.json dict or None>,
#  "summary": <summary.json dict or None>, "paused_request": bool}

def get_feed(eng, after_seq: int = 0, limit: int = 100) -> dict
# {"ok": True, "items": [FeedItem], "last_seq": int, "chain": {"ok": bool, "reason": str}}
# FeedItem = {"seq","id","ts","cycle","role","kind","action_id","asset","tier","status",
#             "human_action","producer","decided_by": "rule"|"model","msg": {key,params}}
# Only kinds fact|intent|decision|outcome|run with a msg are returned. limit capped at 500.
# Chain broken -> items still returned, chain.ok False.

def get_why(eng, record_id: str) -> dict
# {"ok": True, "item": FeedItem, "why": {key,params} | None, "role": str,
#  "decided_by": "rule"|"model", "producer": str,
#  "evidence": [{"id": str, "label": str, "excerpt": str}],   # excerpt <= 300 chars, redacted, plain text
#  "cites": [FeedItem]}
# Unknown id / bad id format -> {"ok": False, "error": "not_found"}

def get_done(eng, limit: int = 200) -> dict
# {"ok": True,
#  "done": [{"id","ts","action_id","asset","tier","msg","outcome": "DONE"|"VERIFIED_FIXED"|"STILL_OPEN"|"FAILED",
#            "human_action","before_evidence": [ids],"after_evidence": [ids]}],
#  "recommended": [{"id","ts","action_id","asset","tier","msg","why","reason_key"}]}  # reason_key in swarm.refuse.*

def get_audit(eng) -> dict
# {"ok": True,
#  "blackboard": {"state": "intact"|"broken"|"none"|"unknown", "entries": int, "reason": str, "head": str|None},
#  "decisions":  {same shape, from agent.audit_chain.verify_chain_anchored on <eng>/ai-decisions.jsonl}}
```

### 3.3 `axoltek.swarm.control` (the only writer lane B calls)

```python
def request_pause(eng, by: str) -> dict    # writes swarm/PAUSE atomically; {"ok": True, "paused": True}
def request_resume(eng, by: str) -> dict   # removes swarm/PAUSE; {"ok": True, "paused": False}
def is_paused(eng) -> bool
```

`by` is the GUI's display name or `"gui"`; never a password. Errors return
`{"ok": False, "error": "io_error"|"bad_engagement"}`. Pause: the Conductor finishes
the current step and dispatches nothing new until `PAUSE` is gone (state `paused`).
STOP is **not** here: the GUI keeps using the existing `/api/stop` (STOP flag + process
tree kill); the swarm halts within 2 s and dispatches nothing after it.

### 3.4 `axoltek.swarm.report_view`

```python
def adaptive_section(eng, public: bool = False) -> dict | None
# None when there is no swarm/blackboard.jsonl, or when public=True (blackboard content is
# never in public variants).
# {"schema": "axoltek.swarm.report/1", "run_id": str,
#  "chain": {"ok": bool, "entries": int, "head": str|None, "reason": str},
#  "cycles": [{"cycle": int, "started_at": ts,
#              "items": [{"ts", "trigger": {key,params}, "observation": {key,params,"evidence_ids"},
#                         "route": {key,params} | None,          # Wave 1: why-text only, labelled hypothesis
#                         "action": {"action_id","tier","msg": {key,params}},
#                         "approved": "AUTO_TIER1" | "NONE" | other HumanAction value,
#                         "verification": "VERIFIED_FIXED"|"STILL_OPEN"|"PENDING"|"NOT_APPLICABLE",
#                         "decided_by": "rule"|"model"}]}],
#  "tempo": {"evidence_to_action_s": float|None, "kev_to_proposal_s": float|None} ,
#  "totals": {"auto_done","recommended","verified_fixed","still_open","refused","injection_contained"},
#  "stop_reason": str}
```

Deterministic (no model). Never raises; a broken chain returns the section with
`chain.ok False` (renderer shows the warning, still lists items).

### 3.5 `axoltek.swarm.actions` (read by lane B only for labels)

```python
REGISTRY: dict[str, ActionSpec]   # frozen; ActionSpec has .action_id .tier .risk .touches_systems .label_key
```

Wave 1 IDs (label key = `swarm.action.<id lower, '-' -> '_'>`):

- Tier 1 (may auto-run): `KEV-FASTLANE`, `TEMPO-CORRELATE`, `DRIFT-COMPARE`,
  `PROBE-BANNER`, `PROBE-TLS-CERT`, `PROBE-HTTP-HEAD`, `SAFESCAN-T1-PROFILE`,
  `HARDEN-PLAN-FILE`, `HARDEN-EXPORT-FILE`, `HARDEN-TICKET-FILE`, `DETECTION-RULE-FILE`,
  `SCOPE-PROPOSAL`, `REPORT-TIMELINE`.
- Tier 2 (recommendation only in Wave 1): `PROBE-HTTP-GET`, `PROBE-SMB-NEGOTIATE`,
  `CRED-AUDIT`, `CATALOGUE-T2-COMMAND`, `AUTO-PATCH`.
- Tier 3 (recommendation only): `CATALOGUE-T3-COMMAND`, `CONTAINMENT`, `DECOY-DEPLOY`.

An ID outside `REGISTRY` is refused (`swarm.refuse.unknown_action`).

### 3.6 `axoltek.swarm.fixtures` (test helper, synthetic data only)

```python
def make_demo_run(eng, scenario: str = "basic") -> dict   # {"ok": True, "run_id": str, "records": int}
# scenarios: "basic" (finished run: facts, 2 auto probes DONE, 1 VERIFIED_FIXED, 1 STILL_OPEN,
#   1 RECOMMENDED tier 2, 1 RECOMMENDED tier 3), "paused", "working", "broken_chain", "empty".
# Writes a valid chained swarm/blackboard.jsonl + status.json (+ summary.json when finished)
# with RFC 5737 addresses and example names only. Never touches the network or OS.
```

Lane B uses this in `test_wave1_gui_*.py`, the report harness fixture and E2E S15 (via
the GUI's sandbox engagement). Until lane A lands it, lane B tests may `pytest.importorskip`.

## 4. CLI and runner switches

```
python -m axoltek.swarm run <eng> --mode per-run [--tier 1] [--speed gentle|normal|fast]
                                  [--no-network] [--ai off]
python -m axoltek.swarm verify <eng>          # chain check of blackboard + ai-decisions
python -m axoltek.agent ...                   # identical alias
```

Defaults: `--tier 1`, `--speed gentle`, `--ai off`. `--tier` above 1 is accepted but
Wave 1 still executes only tier <= 1. `--no-network` = observe, triage, files and
verification from files only (no probes); used with `-DemoMode` and in tests.
The swarm refuses to run (exit 2) unless `scope.json` exists and passes the existing
scope/signature checks; it never widens scope.

Exit codes: `0` finished (`completed`/`no_progress`/`cycle_cap`/`wall_clock`/`budget`),
`2` refused or bad usage (incl. `--mode watch`, missing scope), `3` STOP honoured,
`4` run lock held, `5` chain broken, `6` circuit breaker, `1` unexpected error.
`status.json`/`summary.json` are written on every exit path where the folder is writable;
broker stopped and lock released in `finally`. Exit codes are informational: the runner
continues either way.

**run-engagement.ps1** (lane B): new `[switch]$AdaptiveAgent` (default off). Placed after
the credentialed collectors (step 4c) and before `Assert-NotStopped "before offline
matching"`, so offline matching and the report run afterwards:

```powershell
if ($AdaptiveAgent -and $Execute -and -not $RematchOnly) {
  $swArgs = @('run', $EngagementDir, '--mode', 'per-run', '--tier', '1')
  if ($DemoMode) { $swArgs += '--no-network' }
  Invoke-Phase5Step 'agent' '<plain label>' 'axoltek.swarm' $swArgs -ContactsTarget
}
```

Never in a dry run / plan / re-match. `-ContactsTarget` gives the STOP check before start.

**easy-run.ps1** (lane B): `[switch]$AdaptiveAgent`, passed through to run-engagement.ps1
only on an execute run.

## 5. Message keys and i18n ownership

Lane A emits only keys listed in `axoltek.swarm.explain.MESSAGE_KEYS` (a tuple; lane A
test asserts every emitted key is in it). Lane B adds an English CATALOG entry and real
translations in all 9 locales for **every** key in that tuple
(`test_wave1_gui_i18n_*` imports the tuple and checks parity). Placeholders are
`{name}` with the param names below. Initial set (lane A may not add keys without updating
this list):

- `swarm.msg.`: `run_started` {speed}, `run_finished` {cycles, reason_key},
  `cycle_started` {cycle}, `fact_open_service` {asset, port, service},
  `fact_finding` {asset, title}, `fact_kev_match` {asset, cve}, `fact_tempo` {identity, score},
  `triage_ranked` {count}, `check_done` {asset, check_key, result_key},
  `file_written` {asset, file_key}, `recommend` {asset, action_key, tier},
  `verified_fixed` {asset, check_key}, `still_open` {asset, check_key},
  `refused` {asset, action_key, reason_key}, `injection_quarantined` {asset},
  `paused`, `resumed`, `stopped`, `no_progress`, `lesson_cooldown` {asset, action_key}.
- `swarm.why.`: `open_service` {asset, port}, `kev_listed` {cve}, `finding` {title},
  `verify_previous` {action_key}, `scope_gap` {asset}.
- `swarm.check.`: `banner`, `tls_cert`, `http_head`, `safescan_profile`,
  `kev_version`, `drift_compare`.
- `swarm.result.`: `ok`, `issue_found`, `no_answer`, `refused`.
- `swarm.file.`: `plan`, `export`, `ticket`, `detection_rule`, `scope_proposal`.
- `swarm.refuse.`: `unknown_action`, `out_of_scope`, `not_owned`, `never_touch`,
  `needs_person`, `no_signed_policy`, `quarantined`, `stop`, `paused`, `budget`,
  `lock_held`, `chain_broken`, `no_network`.
- `swarm.stop.<reason>` for every `STOP_REASONS` value.
- `swarm.state.<state>` for every `VIEW_STATES` value.
- `swarm.action.<id>` for every `REGISTRY` id (section 3.5).

Prefix ownership in CATALOG/locales (all physically written by lane B):

| Prefix | Content decided by | Used for |
|---|---|---|
| `swarm.*` | lane A (key list above) | feed lines, Why?, states, report timeline text |
| `dfc.*`, `help.dfc_*.{title,what,when,safe,skip}` | lane B | Defence console chrome, buttons, (i) help |
| `run.adaptive*`, `help.adaptive_run.{title,what,when,safe,skip}` | lane B | GUI run switch |
| report `en.json` + locales: `adapt.*` | lane B | report "Adaptive defence" section headings |

Plain, non-technical wording; no overclaims (Wave 1 text must say "rule-based, no AI").
The report renders `swarm.*` keys through the same catalogue in the report language.

## 6. HTTP endpoints (lane B adds to `gui_server.py`)

All take `eng` (GET query) or `engagementDir` (POST body), resolved with
`resolve_eng_dir(..., allow_examples=True)`; 400 on a bad path. POSTs go in the same
session-token/CSRF-protected list as `/api/hitl/decision`. Responses are the lane A dict
as-is, plus `"engName"`.

| Method, path | Calls |
|---|---|
| GET `/api/swarm/status?eng=` | `views.get_status(eng)` |
| GET `/api/swarm/feed?eng=&after=<seq>&limit=` | `views.get_feed(eng, after_seq, limit)` |
| GET `/api/swarm/why?eng=&id=` | `views.get_why(eng, id)` |
| GET `/api/swarm/done?eng=` | `views.get_done(eng)` |
| GET `/api/swarm/audit?eng=` | `views.get_audit(eng)` |
| POST `/api/swarm/pause` `{engagementDir}` | `control.request_pause(eng, by)` |
| POST `/api/swarm/resume` `{engagementDir}` | `control.request_resume(eng, by)` |
| POST `/api/swarm/reset` `{engagementDir, by}` | `control.reset_blackboard(eng, by)`: a named person archives a damaged or deleted blackboard (moved to `swarm/archive/`, never deleted) and resets its anchor; refused while a run is working, when the log is intact, or without a real name |
| POST `/api/stop` (existing, unchanged) | Defence console STOP button |
| POST `/api/run-assessment` (existing) | new body field `adaptiveAgent: bool` (default false): adds `-AdaptiveAgent` to the easy-run args only on an execute run and only if `easy_run_supports("AdaptiveAgent")` |

Polling: feed every 3 s while state is `working`/`paused`, otherwise on tab open. The
run switch is unchecked by default and not remembered between runs.

## 7. Tests

- Lane A: `tools/axoltek/tests/test_wave1_core_*.py` (blackboard chain, registry,
  Conductor tiers/gates, Warden STOP <= 2 s / Pause / budgets / circuit breaker, run lock,
  lessons, views/control/report_view/fixtures shapes in this file, `__main__` exit codes,
  mock never built, sandbox exemption). Loopback test doubles only; injectable fakes for
  anything that touches the OS.
- Lane B: `tools/axoltek/tests/test_wave1_gui_*.py` (endpoints, run switch argv,
  runner/easy-run switch present and dry-run guarded, report section render + public
  exclusion, i18n parity incl. `MESSAGE_KEYS`, help entries, no-file-instructions lint),
  E2E scenario `S15` (`--langs all --require-browser`), screenshots, contrast.
- Shape tests on both sides use `fixtures.make_demo_run`, so a shape change breaks both.

## 8. Lane B implementation notes (additions, no shape changes)

- Public report variants (`adaptive_section(eng, public=True)`, blackboard never read): `board`,
  `insurer`, `regulator` (`renderer.ADAPTIVE_PUBLIC_VARIANTS`); they show `adapt.public_note`.
  The posture report (HTML + Markdown), `itadmin` (HTML + Markdown) and `auditor` show the full
  timeline; any variant without a blackboard shows `adapt.not_run`.
- `renderer.render_markdown_report` gained an optional `engagement_dir` (default `None` = "not run").
- GUI endpoints confine the engagement with the existing `resolve_eng_dir(..., allow_examples=True)`;
  a lane A exception or a missing module never reaches the browser (calm `off` / `available: false`
  shapes; Pause / Resume answer 503 `error_key: dfc.unavailable`). `by` is stripped of control
  characters, capped at 80 and replaced by `gui` when it is a placeholder / role name.
- E2E S15 and the `defence-console` screenshot use `fixtures.make_demo_run(eng, "working")` in the
  sandbox engagement and then point the SANDBOX `swarm/status.json` `pid` at the simulated GUI
  process with a fresh `heartbeat_at`, so the view shows `working` instead of `interrupted`.

## 9. Integration notes (after both lanes, no shape changes)

- Whole-network steps (`KEV-FASTLANE`, `DRIFT-COMPARE`, `HARDEN-EXPORT-FILE`) carry `asset: ""`. The GUI
  (`dfcText`) and the report (`renderer._adaptive_text`) show the translated `dfc.all_devices` /
  `adapt.all_devices` ("all devices") instead of a blank, and drop an empty `()` left by an empty optional
  param (e.g. `fact_open_service` with no service name). The report no longer appends "(Tier N)" to a
  `swarm.msg.recommend` sentence, which already names the tier.
- The E2E simulated runner (`tools/tests/e2e/gui_sim_launcher.py run_sim_runner`) mirrors run-engagement.ps1
  step 4d: on `-AdaptiveAgent` (execute run, not a re-match) it runs the real `axoltek.swarm` with
  `--no-network` and prints `AdaptiveAgent=yes|no` on the `SIM-SWITCHES` line. E2E S15 ends with a real
  (simulated) run started from the GUI with the run switch ticked and checks that the runner received the switch,
  the swarm exited 0 and the Defence console shows that new run as `finished`.
- `--no-network` runs (demo mode, the simulation) skip Scout and Verifier, so they produce facts, KEV/drift
  checks and the timeline but no probes, recommendations or re-checks.
