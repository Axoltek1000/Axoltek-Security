<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Milestone 2, Wave C: interface contract (lane SEAL / lane EXEC / lane GUI)

Design: `docs/ARCHITECTURE-HANDOFF.md` sections 4.3, 4.4, 5 (Wave C blueprint), 7 (security invariants), 8 (test
matrix) and 2.5 (Milestone 1 close-out, the baseline this wave starts from: full pytest 7109 passed / 15 skipped /
0 failed). Builds on `SWARM-WAVE1..5-CONTRACT.md`; everything there still holds unless changed here. All three lanes
code to this file. A change to anything here is made in this file first and told to the other two lanes.

Research basis: the operator's private threat-landscape note (not published). The "Must" items in scope for this
wave are restated here so this file is self-contained:

- **V1** identity kill-chain bundle (disable + revoke sessions + remove attacker MFA methods + delete flagged inbox
  rules), **V2** revoke OAuth grant / disable service principal, **V3** deactivate cloud key with a "who uses it"
  lookup, **V4** isolate a host through the EDR **and** a network fallback, confirmed by heartbeat, **V5** block an
  address at the edge with automatic expiry, **V6** terminate VPN sessions. Each verb has a dry run, an impact
  preview, a post-check and (where possible) a rollback.
- **W1** approver verification bound to the approver's own device (resists deepfake voice and hijacked-chat
  approvals), **W2** an approver with a live risk alert is excluded and a backup is called, **W3** plain-language
  impact text for every verb, **W4** escalation timer against the ~29-minute average breakout time, **W5** the AI can
  only propose verbs from a fixed map, **W6** hash-chained audit, **W7** post-action verification that reopens the
  card on failure, **W8** counter-move watchlist after containment.

## 0. Locked owner decisions (not reopened by any lane)

1. **No unattended execution in v1.0.** Every live containment verb is **Tier 3** and needs **two distinct named
   humans on two distinct enrolled devices**. The AI, a detector or a rule may propose; it never approves and never
   executes alone. A model id, detector id or source name is never accepted as an approver
   (`governance.is_human_name`, `governance.llm_origin`).
2. **Dry run is the default.** Live mode is an explicit GUI toggle **per engagement**, with a typed confirmation,
   recorded in the hash-chained audit. While live mode is off, **no connector call of any kind** is made by a plan,
   a verification, an expiry or a watch check (the only exception is the person-pressed read-only "Test connection"
   button, section 4.4).
3. **GUI only.** Everything a person does in normal use happens in the GUI, or on a phone over the same LAN through
   the alert service (the existing co-sign link pattern). No environment variable, file edit or console step. The
   connector secrets that `alerting.json` used to read from environment variables are **not** read from the
   environment by any Wave C code path.
4. **Fail closed everywhere.** Any unreadable, missing, malformed or unverifiable input refuses the step.
5. **`subprocess` only with `shell=False`** and constant argv templates; untrusted values pass strict regex or
   `ipaddress` validation first.
6. **Outbound connector HTTP** goes only through the pinned, SSRF-hardened client (section 3.6), which reuses the
   primitives of `tools/axoltek/llm/openai_compat.py`, plus the host allow-list from the scope (`activeDefence`).
7. **Secrets only from the vault**, never logged, never in an audit record, receipt, notification, SSE/HTTP response
   or exception string (redacted).
8. **Zero telemetry, zero CDN.** QR codes are drawn locally (section 5.3).
9. **Honest wording.** `tools/axoltek/tests/test_overclaim_lint.py` must pass; no text claims that the product makes an
   organisation safe or meets a standard, and no text calls the device check "phishing-resistant" (section 9,
   deviation 7).
10. **Scope authorization is checked before every live step** (not once per plan).

Development rule (all lanes, as in Wave 5): **nothing in development or tests touches a real system.** Every
connector call goes through an injectable transport or argv runner; tests and E2E use `MockTransport` /
`MockRunner` (section 3.6). No real tenant, firewall, EDR, VPN or AWS account is contacted; no real firewall rule or
account change is made on the development computer.

## 1. Ownership (no overlap)

A file is listed under exactly one lane. A lane may create or modify only its own files. Reading any file is allowed.
"Additive" means existing names, signatures and behaviour stay; only new names / new branches are added, and the
existing tests for that file keep passing unchanged.

| Lane SEAL (seal, vault, approvers, alert service) | Lane EXEC (verbs, connectors, live run, queue routing) | Lane GUI (GUI, i18n, docs, E2E) |
|---|---|---|
| `tools/axoltek/swarm/session_seal.py` (new) | `tools/axoltek/alerting/executor.py` (extend; decoy `ACTIONS` / `Executor` unchanged) | `tools/gui_server.py` (only lane GUI) |
| `tools/axoltek/alerting/vault_bridge.py` (new) | `tools/axoltek/alerting/connectors/__init__.py` (new) | `tools/axoltek/i18n.py` (only lane GUI) |
| `tools/axoltek/swarm/cosign.py` (replace placeholder; device approvals, exclusion, escalation) | `tools/axoltek/alerting/connectors/base.py` (new: transport + runner protocols, mocks) | `tools/axoltek/locales/*.json`, all 10 incl. `en.json` (only lane GUI) |
| `tools/axoltek/swarm/approver_devices.py` (new: enrolment store, TOTP) | `tools/axoltek/alerting/connectors/http_pinned.py` (new: SSRF-safe pinned client) | `tools/axoltek/qr_svg.py` (new: local QR encoder to SVG) |
| `tools/axoltek/alerting/service.py` (routes `/v1/enrol`, `/v1/seal`; cookie support; sweeper hooks) | `tools/axoltek/alerting/connectors/graph.py` (Entra + Exchange Online via Microsoft Graph) | `tools/tests/test-gui-e2e.mjs` (S20), `tools/tests/capture-gui-screenshots.mjs`, `tools/tests/test-gui-contrast.mjs`, `tools/tests/e2e/**`, `SHOTLIST.json`, `docs/user/SHOTS.json` |
| `tools/axoltek/alerting/notify.py` (additive: new `EVENT_CLASSES`) | `tools/axoltek/alerting/connectors/defender.py` | `docs/**` except this file (CHANGELOG, CONFIGURATION, user guide, `THREAT-MODEL-alert-service.md`), screenshots |
| `tools/axoltek/swarm/alert_setup.py` (additive: backup approver slots) | `tools/axoltek/alerting/connectors/aws_iam.py` (SigV4) | tests `tools/axoltek/tests/test_wave_c_gui_*.py` |
| `tools/axoltek/trust/sandbox.py` (additive: protected file names of **all** lanes, list in 2.0) | `tools/axoltek/alerting/connectors/ad_powershell.py` | |
| `data/scope.schema.json` (additive: `activeDefence`, section 2.7) | `tools/axoltek/alerting/connectors/windows_firewall.py` | |
| `tools/axoltek/swarm/fixtures_seal.py` (new: demo approvers, devices, `FakeAuthenticator`) | `tools/axoltek/alerting/connectors/linux_nft.py` | |
| tests `tools/axoltek/tests/test_wave_c_seal_*.py` | `tools/axoltek/alerting/connectors/opnsense.py`, `vpn_generic.py`, `webhook_soar.py` | |
| | `tools/axoltek/swarm/live_executor.py` (new) | |
| | `tools/axoltek/swarm/consumer.py`, `tools/axoltek/swarm/execution.py` (remove placeholder; route LIVE items) | |
| | `tools/axoltek/swarm/actions.py`, `hitl_queue.py`, `explain.py`, `head_anchor.py`, `responder.py`, `__main__.py` (all additive) | |
| | `tools/axoltek/swarm/fixtures_live.py` (new) | |
| | `tools/axoltek/tests/conftest.py` (additive guards for **all** lanes, list in 8.4) | |
| | tests `tools/axoltek/tests/test_wave_c_exec_*.py`, the Gate 2 file `tools/axoltek/tests/test_wave_c_active_tier3.py`, and `tools/axoltek/tests/test_wave_c_integration.py` | |

Not edited by any lane in Wave C: `tools/axoltek/llm/openai_compat.py` (reused read-only; a lane-EXEC test pins the
private names it imports), `tools/axoltek/trust/crypto.py` (reused read-only), `tools/axoltek/patch/ssh_exec.py`
(reused read-only), `tools/axoltek/alerting/auto_response.py` and the decoy carve-out, `firmware/**`,
`docs-operator/**`. No runner change: `run-engagement.ps1` / `easy-run.ps1` gain no switch.

The Gate 2 file and the integration test are written by lane EXEC against the APIs in sections 3 and 4. In the
lane EXEC branch they may `pytest.importorskip("axoltek.swarm.session_seal")`; the merge gate (section 8.5) requires
**zero skips** in both files.

## 2. Files on disk

Wave 3 rules: JSON UTF-8 without BOM, ISO-8601 UTC `Z`, atomic writes (`stateio.atomic_write` or
`governance.write_json`), file locks (`guard.lock.FileLock`) for every read-modify-write. All paths are under the
engagement folder `<eng>` unless stated. Every MAC below is HMAC-SHA256 with the alert service's per-engagement key
(`alerting.approvals._service_key(eng)`) over `trust.keys.canonical_json(body)` with a fixed domain-separation prefix
(given per file); a record whose MAC does not verify reads as absent or `damaged` (fail closed).

| Path | Writer (lane) | Read by |
|---|---|---|
| `<eng>/swarm/live-mode.json` | `session_seal.set_engagement_mode` (SEAL) | `session_seal.get_engagement_mode`, `live_executor`, GUI |
| `<eng>/swarm/defence-settings.json` | `session_seal.save_settings`, `cosign.save_escalation` (SEAL) | SEAL, EXEC, GUI |
| `<eng>/swarm/connectors.json` (registry, no secrets) | `vault_bridge` (SEAL) | `vault_bridge.connector_config`, GUI via `list_connectors` |
| `<eng>/swarm/vault/vault-key.json` (DEK wrapped by Windows DPAPI, current user) | `vault_bridge` (SEAL) | `vault_bridge` only |
| `<eng>/swarm/vault/connectors.vault.json` (AES-256-GCM entries) | `vault_bridge` (SEAL) | `vault_bridge` only |
| `<eng>/swarm/approver-devices.json` (device records; TOTP seeds sealed with the vault) | `approver_devices` (SEAL) | `approver_devices`, `cosign`, `session_seal` |
| `<eng>/swarm/device-approvals.json` (plan approvals with device proof) | `cosign.record_device_approval` (SEAL) | `cosign.verify_plan_approvals` |
| `<eng>/swarm/incidents/<INC>/session-seal.json` | `session_seal` (SEAL) | `session_seal.check`, GUI |
| `<eng>/swarm/incidents/<INC>/handshake.json` | `session_seal` (SEAL) | `session_seal` |
| `<eng>/swarm/live/plans/LP-<8hex>.json` (immutable once written) | `live_executor.propose_plan` / `propose_rollback` (EXEC) | EXEC, SEAL (`plan_sha256`), GUI |
| `<eng>/swarm/live-runs.jsonl` (hash chain, head anchored) | `live_executor` (EXEC) | `live_executor.timeline`, `head_anchor`, report |
| `<eng>/swarm/live/snapshots/SNAP-<8hex>.enc` (pre-change state, sealed with the vault) | `live_executor` via `vault_bridge.seal_blob` (EXEC) | rollback only |
| `<eng>/swarm/live/blocks.json` (active blocks with expiry) | `live_executor` (EXEC) | `expire_due`, GUI timeline |
| `<eng>/swarm/live/watchlist.json` | `live_executor` (EXEC) | `watch_tick`, GUI |
| `<eng>/alerts/audit.jsonl` (existing hash chain, scrubbed) | `alerting.audit.append` (both SEAL and EXEC call it; no lane edits `audit.py`) | Audit pack |
| `<eng>/evidence/evidence-manifest.jsonl` (existing) | `guard.broker.append_evidence_manifest` (both call; no edit) | anchors |

### 2.0 Protected names (lane SEAL adds them all to `trust/sandbox.py`)

`SWARM_STATE_FILENAMES` gains: `live-mode.json`, `defence-settings.json`, `connectors.json`, `vault-key.json`,
`connectors.vault.json`, `approver-devices.json`, `device-approvals.json`, `session-seal.json`, `handshake.json`,
`live-runs.jsonl`, `blocks.json`, `watchlist.json`. The agent write guard also refuses any path under
`<eng>/swarm/vault/`, `<eng>/swarm/live/` and `<eng>/swarm/incidents/`.

### 2.1 `live-mode.json` (`schema: "axoltek.swarm.live-mode/1"`, MAC prefix `b"live-mode|"`)

```json
{"schema": "axoltek.swarm.live-mode/1", "mode": "dry_run|live", "changed_at": "2026-12-10T04:00:00Z",
 "changed_by": "Approver A", "history": [{"mode": "live", "at": "...", "by": "Approver A"}], "mac": "<hex>"}
```

Missing, unreadable or MAC mismatch = `dry_run`. History capped at 200 entries (oldest dropped; every change is
also in `alerts/audit.jsonl`).

### 2.2 `defence-settings.json` (`schema: "axoltek.swarm.defence-settings/1"`, MAC prefix `b"defence-settings|"`)

```json
{"schema": "axoltek.swarm.defence-settings/1", "seal_ttl_minutes": 60, "watch_minutes": 60,
 "edr_silent_minutes": 30,
 "escalation": {"remind_primary_min": 5, "page_backups_min": 10, "breakout_budget_min": 29},
 "updated_at": "...", "updated_by": "Approver A", "mac": "<hex>"}
```

Ranges (refused outside, `bad_value`): `seal_ttl_minutes` 15..120 (default 60; this is the GUI "approval timeout"
slider: seal inactivity expiry **and** the window in which both plan approvals must land), `watch_minutes`
15..4320 (default 60), `edr_silent_minutes` 10..240 (default 30), `remind_primary_min` 2..20 (default 5),
`page_backups_min` 5..30 and greater than `remind_primary_min` (default 10), `breakout_budget_min` fixed display
value 29 (not editable). Missing or damaged file = defaults.

### 2.3 `connectors.json` (`schema: "axoltek.swarm.connectors/1"`, MAC prefix `b"connectors|"`)

```json
{"schema": "axoltek.swarm.connectors/1",
 "connectors": {"CN-1a2b3c4d": {"kind": "graph", "label": "Tenant A",
   "settings": {"tenant_id": "00000000-0000-0000-0000-000000000001", "client_id": "00000000-0000-0000-0000-000000000002"},
   "secret_fields": ["client_secret"], "created_at": "...", "created_by": "Approver A",
   "updated_at": "...", "updated_by": "Approver A",
   "last_test": {"at": "...", "ok": true, "error_key": null}}},
 "mac": "<hex>"}
```

Connector kinds, settings (non-secret, validated) and secret fields:

| kind | settings (validation) | secret fields | hosts contacted (must be in `activeDefence.connectorHosts`) |
|---|---|---|---|
| `graph` (Entra ID + Exchange Online) | `tenant_id` (UUID), `client_id` (UUID) | `client_secret` | `login.microsoftonline.com`, `graph.microsoft.com` |
| `defender` | `tenant_id`, `client_id` (UUID) | `client_secret` | `login.microsoftonline.com`, `api.securitycenter.microsoft.com` |
| `aws` | `account_id` (`^\d{12}$`), `access_key_id` (`^AKIA[A-Z0-9]{16}$`) | `secret_access_key` | `iam.amazonaws.com` |
| `ad` | `domain` (DNS name), `server` (optional DNS name or IPv4) | none (runs as the signed-in Windows user, deviation 16) | none (argv) |
| `windows_firewall` | none (this computer only) | none | none (argv) |
| `linux_firewall` | `host` (IPv4 in scope), `user` (`ssh_exec.validate_user`), `host_key_type`, `host_key_pin` (`SHA256:` fingerprint), `agent_public_key` (path to a `.pub`) | none (key stays in the SSH agent) | none (argv `ssh`) |
| `opnsense` | `base_url` (https), `alias` (`^[A-Za-z0-9_]{1,31}$`), `ca_pem` (optional, public cert) | `api_key`, `api_secret` | host of `base_url` |
| `vpn` | `base_url` (https), `ca_pem` (optional) | `hmac_secret` | host of `base_url` |
| `webhook` | `url` (https), `ca_pem` (optional) | `hmac_secret` | host of `url` |

At most 20 connectors per engagement. Connector ids `^CN-[0-9a-f]{8}$`.

### 2.4 Vault files (`schema: "axoltek.vault/1"`)

`vault-key.json` = `trust.crypto.wrap_dek(dek, mode="dpapi")` output (Windows only; deviation 2).
`connectors.vault.json`:

```json
{"schema": "axoltek.vault/1", "entries": {"CN-1a2b3c4d|client_secret": {"alg": "AES-256-GCM",
  "blob": "<base64 of trust.crypto.encrypt_bytes(value, dek, associated_data=aad)>", "set_at": "...", "set_by": "Approver A"}},
 "blobs": {"SNAP-1a2b3c4d": {"purpose": "snapshot", "set_at": "..."}}}
```

`aad = b"axoltek-vault|" + engagement_id + b"|" + connector_id + b"|" + field` (`engagement_id` =
`hitl_queue.engagement_id(eng)`), so a ciphertext copied to another connector, field or engagement fails to decrypt.
Snapshot and TOTP-seed blobs use `aad = b"axoltek-blob|" + engagement_id + b"|" + purpose + b"|" + blob_id`.

### 2.5 `approver-devices.json` (`schema: "axoltek.swarm.approver-devices/1"`, MAC prefix `b"approver-devices|"`)

```json
{"schema": "axoltek.swarm.approver-devices/1",
 "approvers": {"approver-1": {"identities": ["approver.a@example.com", "APPRA"], "devices": {
   "DEV-1a2b3c4d": {"label": "Phone", "cookie_sha256": "<hex>", "seed_blob": "TOTP-1a2b3c4d",
                    "enrolled_at": "...", "last_used_at": "...", "used_steps": [58712345], "state": "active|revoked"}}}},
 "enrolments": {"EN-1a2b3c4d": {"approver_id": "approver-1", "token_sha256": "<hex>", "pairing_code_sha256": "<hex>",
   "created_at": "...", "expires_at": "...", "state": "waiting|opened|code_ok|done|expired|refused",
   "failed_attempts": 0, "device_id": null}},
 "mac": "<hex>"}
```

`used_steps` keeps the TOTP time steps already accepted for that device (last 20), so a code is accepted once.
One device belongs to exactly one approver: an enrolment that presents a device cookie already registered to anyone
is refused (`device_already_enrolled`). At most 3 active devices per approver.

### 2.6 `device-approvals.json` (`schema: "axoltek.swarm.device-approvals/1"`, MAC per record)

```json
{"schema": "axoltek.swarm.device-approvals/1",
 "approvals": {"DA-1a2b3c4d": {"plan_id": "LP-1a2b3c4d", "plan_sha256": "<hex>", "seal_id": "SEAL-9F8E7D6C",
   "card_id": "C-1a2b3c4d", "item_id": "Q-000001-1a2b3c4d", "role": "first|second",
   "ticket_id": "T-...|null", "cosign_id": "CS-...|null", "approver_id": "approver-1", "name": "Approver A",
   "device_id": "DEV-1a2b3c4d", "totp_step": 58712345, "surface": "desktop-gui|phone",
   "override_never_isolate": false, "at": "...", "mac": "<hex>"}}}
```

MAC prefix `b"device-approval|"` over the record without `mac`.

### 2.7 Scope `activeDefence` (lane SEAL adds it to `data/scope.schema.json`; lane GUI edits it through `scope_edit`)

```json
"activeDefence": {
  "permissions": ["identity.disable", "identity.sessions", "identity.mfa", "mail.rules", "oauth.grants",
                  "identity.service_principals", "cloud.keys", "network.block", "endpoint.isolate",
                  "vpn.sessions", "soar.webhook"],
  "connectorHosts": ["graph.microsoft.com", "login.microsoftonline.com", "fw.example.com"],
  "identityDomains": ["example.com"],
  "tenantIds": ["00000000-0000-0000-0000-000000000001"],
  "awsAccountIds": ["111122223333"],
  "edgeConnector": "CN-1a2b3c4d",
  "confirmedBy": "Approver A", "confirmedAt": "2026-12-10T03:00:00Z"
}
```

Rules: every `identityDomains` entry must also be covered by `inScopeDomains`; hosts are lower-case DNS names or IP
literals (no wildcards, no ports, no paths); `edgeConnector` names an `opnsense` or `linux_firewall` connector (the
network fallback for V4). Absent block = no live action is possible (`scope_not_ready`). Any change to `scope.json`
(any field) revokes every active seal of the engagement on the next `session_seal.check` (the seal pins
`scope_sha256`).

### 2.8 `session-seal.json` (`schema: "axoltek.swarm.session-seal/1"`, MAC prefix `b"session-seal|"`)

Extends handoff section 5.3 (deviation 1 for the signature):

```json
{
  "schema": "axoltek.swarm.session-seal/1",
  "incident_id": "INC-20261210-A1B2C3D4",
  "seal_id": "SEAL-9F8E7D6C",
  "mode": "dry_run|live",
  "engagement_mode_at_seal": "live",
  "sealed_at": "2026-12-10T04:00:00Z",
  "inactivity_ttl_minutes": 60,
  "last_activity_at": "2026-12-10T04:00:00Z",
  "expires_at": "2026-12-10T05:00:00Z",
  "hard_expires_at": "2026-12-10T12:00:00Z",
  "approvers": [
    {"approver_id": "approver-1", "name": "Approver A", "device_id": "DEV-1a2b3c4d", "surface": "desktop-gui",
     "confirmed_mode": "live", "authenticated_at": "2026-12-10T03:59:12Z", "totp_step": 58712345},
    {"approver_id": "approver-2", "name": "Approver B", "device_id": "DEV-5e6f7a8b", "surface": "phone",
     "join_token_sha256": "<64-hex>", "confirmed_mode": "live", "authenticated_at": "2026-12-10T03:59:58Z",
     "totp_step": 58712347}
  ],
  "never_isolate_classes": ["domain_controller", "hypervisor", "backup_server", "ot_ics"],
  "scope_sha256": "<64-hex canonical scope.json>",
  "active_defence_sha256": "<64-hex canonical scope.activeDefence>",
  "seal_sha256": "<64-hex canonical body without seal_sha256, mac, last_activity_at, expires_at, revoked*>",
  "manifest_anchor_seq": 42,
  "revoked": false, "revoked_at": null, "revoked_reason": null,
  "mac": "<hex>"
}
```

`last_activity_at` / `expires_at` roll forward on `touch` (inactivity TTL); `hard_expires_at` = `sealed_at` + 8 h
and never moves. `seal_sha256` is appended to the evidence manifest (`kind: "swarm_session_seal"`, rel path
`swarm/incidents/<INC>/session-seal.json`) when the seal is minted; `check` refuses a seal whose `seal_sha256` is not
in the manifest. Incident ids `^INC-\d{8}-[0-9A-F]{8}$`, seal ids `^SEAL-[0-9A-F]{8}$`.

### 2.9 Plan file `swarm/live/plans/LP-<8hex>.json` (`schema: "axoltek.swarm.live-plan/1"`)

```json
{"schema": "axoltek.swarm.live-plan/1", "plan_id": "LP-1a2b3c4d", "kind": "containment|rollback",
 "created_at": "...", "incident_id": "INC-20261210-A1B2C3D4", "response_id": "RSP-1a2b3c4d",
 "playbook_id": "identity_kill_chain|single_verb", "source_event_ids": ["EV-..."],
 "rollback_of": {"run_id": "LR-1a2b3c4d", "steps": [1, 2]},
 "on_failure": "hold|rollback_step",
 "needs_override": null,
 "steps": [{"step": 1, "verb": "entra.disable_user", "connector_id": "CN-1a2b3c4d",
            "params": {"user": "user1@example.com"}, "ttl_minutes": null, "review_after_minutes": 240,
            "fallback": null}],
 "target_identities": ["user1@example.com"], "target_addresses": [],
 "plan_sha256": "<64-hex canonical sha256 of every field above except plan_sha256>"}
```

The file is written once and never edited. Its state (proposed, approved, running, done, refused, expired) is
derived from the queue and `live-runs.jsonl`. `rollback_of` is `null` for containment plans. `needs_override` is
`null` or a never-isolate class name (`governance.never_touch_class`). `fallback` is `null` or one pre-approved step
object of the same shape (only for `defender.isolate_machine`, section 3.5). At most 8 steps per plan.

### 2.10 `live-runs.jsonl` (`schema: "axoltek.swarm.live-run/1"`, hash chain like `exec-results.jsonl`)

One line per event:

```json
{"schema": "axoltek.swarm.live-run/1", "seq": 1, "kind": "plan_proposed|run_started|step|run_finished|expiry|review_due|watch_check|counter_move|connector_tested",
 "run_id": "LR-1a2b3c4d|null", "plan_id": "LP-1a2b3c4d", "plan_sha256": "<hex>", "seal_id": "SEAL-9F8E7D6C|null",
 "mode": "live|dry_run", "ticket_id": "T-...|null",
 "approvers": [{"name": "Approver A", "approver_id": "approver-1", "device_id": "DEV-1a2b3c4d"}],
 "step": 1, "verb": "entra.disable_user", "connector_id": "CN-1a2b3c4d",
 "phase": "precheck|snapshot|execute|verify|rollback|fallback|null",
 "ok": true, "status": "ok|failed|skipped|refused|dry_run", "detail_key": "swarm.live.step.verified",
 "evidence": {"request": {"method": "PATCH", "host": "graph.microsoft.com", "path": "/v1.0/users/{user}"},
              "http_status": 204, "rc": null, "body_sha256": "<hex>", "observed": {"accountEnabled": false}},
 "snapshot_ref": "SNAP-1a2b3c4d|null", "outcome": "<OUTCOMES>|null", "watch_until": "...|null",
 "started_at": "...", "ended_at": "...", "at": "...", "prev_entry_sha256": "<hex>", "entry_sha256": "<hex>"}
```

`evidence.request.path` is the path **template** with placeholders (identifiers are in `params` of the plan, which is
already approved data); `observed` holds only the allow-listed fields of section 3.5 "verification". No response
body, header, token or secret is ever stored. `head_anchor.CHAINS` gains `"live-runs.jsonl"`; writers call
`head_anchor.append_allowed` before and `head_anchor.record` after each append (Wave 5 rule).

### 2.11 `blocks.json` and `watchlist.json` (EXEC)

```json
{"schema": "axoltek.swarm.live-blocks/1", "blocks": [{"block_id": "AXO-AB-1A2B3C4D", "run_id": "LR-...", "step": 2,
  "verb": "opnsense.block_ip", "connector_id": "CN-...", "ip": "198.51.100.7", "created_at": "...",
  "expires_at": "...", "state": "active|expired|removed|expiry_needs_people|removal_failed"}]}
{"schema": "axoltek.swarm.live-watch/1", "items": [{"watch_id": "W-1a2b3c4d", "run_id": "LR-...", "kind":
  "account_reenabled|new_mfa_method|new_inbox_rule|key_reactivated|sp_reenabled|grant_recreated|block_missing|isolation_lifted",
  "target": "user1@example.com", "baseline_sha256": "<hex>", "until": "...", "last_checked_at": "...",
  "state": "watching|alerted|ended"}]}
```

## 3. Python APIs at lane boundaries

Wave 1 section 3 rules hold for every function the GUI calls: `eng` is already resolved by `resolve_eng_dir`;
**never raise** (errors return `{"ok": False, "error": <code>}`); no network and no subprocess except through the
injected transport / runner / send named below. Names are checked with `trust.tickets.is_real_name`; "same person"
is `trust.tickets.name_key` equality (case, whitespace and Unicode-normalisation variants are the same person) and
also `governance.check_two_person`. Functions documented as **raising** are internal (lane to lane) and raise only the
exception named.

### 3.1 `axoltek.alerting.vault_bridge` (SEAL)

```python
VAULT_SCHEMA = "axoltek.vault/1"
REGISTRY_SCHEMA = "axoltek.swarm.connectors/1"
CONNECTOR_KINDS = ("graph", "defender", "aws", "ad", "windows_firewall", "linux_firewall", "opnsense", "vpn", "webhook")
SECRET_FIELDS: Mapping[str, tuple[str, ...]]          # table in 2.3
KIND_HOSTS: Mapping[str, tuple[str, ...]]             # fixed hosts in 2.3 ("" entries = from base_url / url)
MAX_CONNECTORS = 20
KEY_PROVIDER: Optional[KeyProvider] = None            # seam; None = DPAPI. Tests set a fixed in-memory provider.

class VaultError(Exception):
    code: str      # vault_unavailable | not_found | bad_field | damaged | io_error

class SecretValue:
    """Holds one secret in memory. str()/repr()/format() give '[redacted]'; json.dumps raises TypeError;
    pickling raises TypeError. reveal() returns the plain text (connector code only)."""
    def reveal(self) -> str
    def sha256(self) -> str

@dataclass(frozen=True)
class ConnectorConfig:
    connector_id: str
    kind: str
    label: str
    settings: Mapping[str, str]        # read-only mapping, non-secret
    secret_fields: tuple[str, ...]

def vault_status(eng) -> dict
# {"ok": True, "state": "ready|absent|unavailable|damaged", "protection": "dpapi|test|none"}
def list_connectors(eng) -> dict
# {"ok": True, "vault": vault_status(eng), "connectors": [{"connector_id", "kind", "label", "settings",
#   "secrets_set": {field: bool}, "created_at", "created_by", "updated_at", "updated_by", "last_test"}]}
# Never returns a secret, a prefix, a suffix, a length or a hash of a secret.
def save_connector(eng, *, connector_id: Optional[str], kind: str, label: str, settings: Mapping[str, Any],
                   secrets: Mapping[str, str], by: str, confirm: bool, now=None) -> dict
# connector_id None = new. A secret field sent as "" keeps the stored value; a new connector needs every secret.
# {"ok": True, "connector_id"} | errors: confirm_required, not_real_name, bad_kind, bad_label, bad_setting,
#   bad_secret, too_many, not_found, vault_unavailable, io_error   (+ "field": name for bad_setting / bad_secret)
# Audit: vault_connector_saved {connector_id, kind, fields_changed: [names only], by}
def remove_connector(eng, connector_id: str, *, by: str, confirm: bool, now=None) -> dict
# deletes the registry entry and every vault entry of it (overwritten, then removed);
# errors: confirm_required, not_real_name, not_found, in_use (a pending plan uses it), io_error
# Audit: vault_connector_removed {connector_id, kind, by}
def record_test(eng, connector_id: str, *, ok: bool, error_key: Optional[str], now=None) -> None   # EXEC calls
def connector_config(eng, connector_id: str) -> Optional[ConnectorConfig]       # None if absent / MAC fails
def connectors_of_kind(eng, kind: str) -> list[str]
def resolve_secret(eng, connector_id: str, field: str, *, purpose: str) -> SecretValue   # RAISES VaultError
# purpose like "LR-1a2b3c4d:2" or "test:CN-1a2b3c4d"; never logged with the value; no audit line per read
def seal_blob(eng, purpose: str, data: bytes) -> str                  # returns blob id "SNAP-<8hex>" / "TOTP-<8hex>"; RAISES VaultError
def open_blob(eng, purpose: str, blob_id: str) -> bytes               # RAISES VaultError
def drop_blob(eng, blob_id: str) -> bool
def redact(text: str, *, eng=None) -> str
# replaces every currently stored secret value of eng (if given), every "Bearer <x>", "Basic <x>",
# "X-Axoltek-Signature: <x>", "client_secret=<x>", AWS "Signature=<x>" / "Credential=<x>" with "[redacted]"
```

### 3.2 `axoltek.swarm.approver_devices` (SEAL)

```python
SCHEMA = "axoltek.swarm.approver-devices/1"
ENROL_TTL_S = 600
MAX_DEVICES = 3
TOTP_DIGITS, TOTP_PERIOD_S, TOTP_SKEW_STEPS = 6, 30, 1     # RFC 6238, HMAC-SHA1 (authenticator-app interop)
COOKIE_NAME = "axo_dev"                                    # HttpOnly; SameSite=Strict; Path=/v1/; Secure on https

@dataclass(frozen=True)
class DeviceProof:
    approver_id: str
    name: str
    device_id: str
    totp_step: int
    purpose: str          # "seal:<handshake_id>" | "plan:<plan_id>" | "enrol:<enrolment_id>"
    bind: str             # plan_sha256 or handshake id
    cookie_matched: bool  # True only when the request carried this device's cookie (phone surface)
    at: datetime          # valid for 120 s for the record_* call that consumes it

def start_enrolment(eng, approver_id: str, *, started_by: str, now=None) -> dict
# {"ok": True, "enrolment_id", "pairing_code" (6 digits, shown once), "link_sent": True, "expires_at"}
#   started_by must be the approver themselves (else "not_the_approver"); the enrolment link is sent ONLY to the
#   approver's own alert channel (DEFAULT_SENDER_FACTORY), never returned or shown in the GUI ("channel_missing"
#   when that approver has no channel). Limit: whoever holds the channel setup code could enrol the first device.
# errors: not_found, not_real_name, service_not_set_up (no publicBaseUrl), too_many_devices, io_error
def enrolment_status(eng, enrolment_id: str, now=None) -> dict   # {"ok", "state", "device_id"|None}
def render_enrol_get(eng, token: str, *, lang: str, device_cookie: Optional[str], now=None) -> str
def enrol_post(eng, token: str, form: Mapping[str, str], *, device_cookie: Optional[str],
               client: Mapping[str, Any], lang: str, now=None) -> "PageResult"
# step 1 form {csrf, typed_name, pairing_code}: name must equal the approver's registered name; code must match;
#   3 wrong tries burn the enrolment; client["gui_session"] True = refused ("use the approver's own phone").
#   Success: new device id, 256-bit device secret -> PageResult.set_cookie; new 160-bit TOTP seed sealed with
#   vault_bridge.seal_blob; the page shows the otpauth:// link and the key text once.
# step 2 form {csrf, totp_code}: a current code from the authenticator on this device -> state "done".
@dataclass(frozen=True)
class PageResult:
    html: str
    set_cookie: Optional[str]      # full Set-Cookie header value or None
def list_devices(eng) -> dict
# {"ok": True, "approvers": [{"approver_id", "name", "slot", "identities", "devices": [{"device_id", "label",
#   "enrolled_at", "last_used_at", "state"}], "ready": bool}]}   # ready = >= 1 active device
def revoke_device(eng, approver_id: str, device_id: str, *, by: str, confirm: bool, now=None) -> dict
# also: cosign.revoke_for_approver(...), session_seal.revoke_for_device(...); errors: not_found, confirm_required,
#   not_real_name, io_error. Audit: device_revoked
def set_identities(eng, approver_id: str, identities: list[str], *, by: str, now=None) -> dict
# up to 10 UPNs / e-mail addresses / SAM names / AWS user names; errors: not_found, bad_value, not_real_name
def verify_code(eng, approver_id: str, code: str, *, purpose: str, bind: str,
                device_cookie: Optional[str] = None, now=None) -> Optional[DeviceProof]
# Consumes the TOTP step (replay of the same step on the same device -> None). With device_cookie the cookie
# must belong to an active device of THIS approver and the code must verify against THAT device's seed.
# Without a cookie (desktop GUI surface) the code must verify against one of the approver's active devices.
```

### 3.3 `axoltek.swarm.cosign` (SEAL; replaces the "later release" placeholder)

Existing names and signatures stay (`list_second_approvers`, `request_cosign`, `revoke_for_approver`,
`cosign_status`, `verify_confirmation`, `confirmed_record`, `render_get`, `confirm`). Changes:

- `PAGE_EN["swarm.cosign.page.done"]` is removed and replaced by `swarm.cosign.page.done_live` and
  `swarm.cosign.page.done_record` (section 6.2). No string in the module mentions a "later release".
- For a card whose action is in `hitl_queue.LIVE_ACTIONS`, `render_get` adds a device-code field and the plan
  preview (verb labels by key, targets, TTLs, reversibility), and `confirm` additionally requires
  `form["device_code"]`, the device cookie (`client["device_cookie"]`) of an active device of the link's approver,
  a valid active seal containing that approver, and (when the plan has `needs_override`) `form["override"] == "on"`
  plus `form["override_phrase"] == "ISOLATE"`. It then calls `record_device_approval(..., role="second")`.
- `list_second_approvers` excludes approvers for whom `blast_radius_conflict` returns non-None (for LIVE cards).

New:

```python
APPROVAL_SCHEMA = "axoltek.swarm.device-approvals/1"
@dataclass(frozen=True)
class ApprovalCheck:
    ok: bool
    reason_key: Optional[str]          # swarm.live.refuse.* when not ok
    approvers: tuple                   # ((name, approver_id, device_id, role, at_iso), ...) exactly 2 when ok
    override_confirmed: bool

def record_device_approval(eng, proof: DeviceProof, *, role: str, card_id: str, item_id: str,
                           ticket_id: Optional[str], cosign_id: Optional[str], plan_id: str, plan_sha256: str,
                           seal_id: str, typed_name: str, surface: str, override_never_isolate: bool = False,
                           now=None) -> dict
# {"ok": True, "approval_id"} | errors: proof_expired, wrong_name, not_in_seal, seal_invalid, plan_changed,
#   same_person, same_device, in_blast_radius, duplicate, io_error. Audit: plan_approval_recorded / _refused
def verify_plan_approvals(eng, *, plan_id: str, plan_sha256: str, seal_id: str, item_id: str,
                          first_ticket_id: str, needs_override: bool, now=None) -> ApprovalCheck
# ok only when: exactly one "first" record bound to first_ticket_id and one "second" record whose cosign_id
# verify_confirmation(...) accepts; both MACs verify; both for this plan_sha256 and seal_id; distinct name_key;
# distinct device_id; both approvers are the seal's approvers; both approvals within seal_ttl_minutes of each
# other and inside the seal's life; no approver in the blast radius NOW (re-checked); override confirmed by both
# when needs_override. Never raises.
def blast_radius_conflict(eng, approver_id: str, *, targets: Iterable[str], now=None) -> Optional[str]
# "target_identity" (an identity of the approver matches a plan target, case-insensitive, UPN local part and
# SAM compared too) | "open_alert" (an alert in the last 24 h names one of the approver's identities, from the
# alert store's structured fields only) | None
def get_escalation(eng) -> dict        # {"ok", "remind_primary_min", "page_backups_min", "breakout_budget_min"}
def save_escalation(eng, *, remind_primary_min: int, page_backups_min: int, by: str, now=None) -> dict
def escalation_state(eng, card_id: str, now=None) -> dict
# {"ok", "started_at", "elapsed_s", "breakout_budget_s", "stage": "waiting|reminded|backups_paged|decided|expired",
#  "backups_paged": [approver_id]}
def escalation_tick(eng, *, send=None, now=None) -> dict
# For every pending LIVE card: at remind_primary_min re-send to the primary approvers; at page_backups_min page
# every backup approver (alert_setup slots backup_1..3) not in the blast radius, with a fresh cosign link
# (request_cosign) for the one who answers first. Minimal 5-field notify messages only.
# {"ok", "reminded": int, "paged_backups": int}. Audit: escalation_reminder_sent, escalation_backup_paged
```

### 3.4 `axoltek.swarm.session_seal` (SEAL)

```python
SEAL_SCHEMA = "axoltek.swarm.session-seal/1"
MODES = ("dry_run", "live")
TTL_MIN, TTL_MAX, TTL_DEFAULT = 15, 120, 60
HARD_MAX_HOURS = 8
HANDSHAKE_TTL_S = 900
STATES = ("none", "handshake", "active", "expired", "revoked")
LIVE_TYPED_TOKEN = "LIVE"          # fixed, not translated (like AUTHORIZED)

@dataclass(frozen=True)
class SealCheck:
    ok: bool
    reason_key: Optional[str]       # swarm.live.refuse.{seal_missing,seal_expired,seal_invalid,seal_revoked,
                                    #   scope_changed,live_off,stopped}
    seal: Optional[Mapping[str, Any]]

def get_engagement_mode(eng) -> dict
# {"ok": True, "mode", "changed_at", "changed_by", "record": "ok|absent|damaged", "ready": {...readiness...}}
# readiness = {"vault": bool, "connectors": int, "approvers_ready": int, "scope": bool, "windows": bool}
def set_engagement_mode(eng, *, mode: str, by: str, typed_confirmation: str, confirm: bool, now=None) -> dict
# to "live": confirm, real name, typed_confirmation == LIVE_TYPED_TOKEN exactly, vault ready, >= 1 connector,
#   >= 2 approvers each with an active device, scope activeDefence present and valid.
# to "dry_run": confirm + real name only; always allowed; revokes every live seal (reason "mode_dry_run").
# {"ok": True, "mode"} | errors: confirm_required, not_real_name, bad_value, typed_mismatch, vault_unavailable,
#   no_connectors, approvers_not_ready, scope_not_ready, io_error. Audit: defence_mode_changed {mode, by}
def get_settings(eng) -> dict      # 2.2 values + {"ok": True}
def save_settings(eng, *, seal_ttl_minutes: int, watch_minutes: int, edr_silent_minutes: int, by: str,
                  now=None) -> dict   # errors: bad_value, not_real_name, io_error. Audit: defence_settings_changed
def active_defence(eng) -> dict
# {"ok": True, "present": bool, "valid": bool, "problems": [code], "permissions", "connectorHosts",
#  "identityDomains", "tenantIds", "awsAccountIds", "edgeConnector"}
def permission_allowed(eng, permission: str) -> bool
def host_allowed(eng, host: str) -> bool               # exact, case-insensitive match in connectorHosts
def identity_allowed(eng, identity: str) -> bool       # UPN / e-mail domain in identityDomains AND inScopeDomains
def scope_fingerprint(eng) -> dict                     # {"scope_sha256", "active_defence_sha256"}
def open_handshake(eng, incident_id: str, *, requested_mode: str, opened_by: str, now=None) -> dict
# {"ok": True, "handshake_id", "expires_at"}; requested_mode "live" needs engagement mode live
# errors: bad_value, not_real_name, mode_not_allowed, busy (a seal is already active for the incident), io_error
def join(eng, handshake_id: str, *, approver_id: str, typed_name: str, device_code: str, confirmed_mode: str,
         surface: str, device_cookie: Optional[str] = None, client: Optional[Mapping[str, Any]] = None,
         targets: Iterable[str] = (), now=None) -> dict
# surface "desktop-gui" (no cookie) or "phone" (cookie required; client["gui_session"] True refused).
# When the second distinct approver joins, the seal is minted, anchored and returned.
# {"ok": True, "joined": 1|2, "seal_id"|None} | errors: not_found, expired, not_real_name, wrong_name,
#   device_code_invalid, device_not_enrolled, device_mismatch, same_person, same_device, in_blast_radius,
#   mode_mismatch, mode_not_allowed, gui_session, io_error
# Audit: seal_handshake_opened, seal_joined, seal_minted
def request_join_link(eng, handshake_id: str, *, approver_id: str, send=None, now=None) -> dict
# {"ok": True, "expires_at", "channel_kind"} | errors as cosign.request_cosign + in_blast_radius
def render_join_get(eng, token: str, *, lang: str, device_cookie: Optional[str], now=None) -> str
def join_post(eng, token: str, form: Mapping[str, str], *, device_cookie: Optional[str],
              client: Mapping[str, Any], lang: str, now=None) -> str
def check(eng, seal_id: str, *, require_live: bool = False, now=None) -> SealCheck
# Verifies MAC, seal_sha256, manifest anchor, inactivity and hard expiry, revoked flag, STOP
# (swarm.control.stop_requested), scope_fingerprint unchanged, and (require_live) seal.mode == engagement mode
# == "live". Never raises; any doubt = not ok.
def touch(eng, seal_id: str, now=None) -> bool          # rolls last_activity_at / expires_at forward
def revoke(eng, seal_id: str, *, by: str, reason: str, now=None) -> dict    # Audit: seal_revoked
def revoke_all(eng, *, reason: str, now=None) -> int    # STOP, mode -> dry_run, approver device revoked
def revoke_for_device(eng, device_id: str, *, reason: str, now=None) -> int
def status(eng, incident_id: Optional[str] = None, now=None) -> dict
# {"ok": True, "seals": [{"incident_id", "seal_id", "state", "mode", "approvers": [{"name", "surface"}],
#   "expires_at", "remaining_s"}], "handshakes": [{"handshake_id", "incident_id", "joined": [names], "expires_at"}]}
```

### 3.5 `axoltek.alerting.executor` (EXEC; extension)

`ACTIONS`, `build_plan`, `Executor`, `ExecutorError` and the decoy behaviour stay unchanged. New names:

```python
@dataclass(frozen=True)
class ParamSpec:
    name: str
    kind: str        # "sam" | "upn_or_oid" | "uuid" | "aws_user" | "aws_key" | "aws_account" | "public_ip" |
                     # "internal_ip" | "ttl" | "minutes" | "rule_id" | "method_ids" | "grant_id" | "machine_id" |
                     # "isolation_type" | "iso_ts" | "vpn_user" | "target_kind" | "webhook_target"
    required: bool = True

@dataclass(frozen=True)
class VerbSpec:
    verb_id: str
    connector_kind: str
    tier: int                      # always 3
    reversible: str                # "yes" | "no" | "partial"
    rollback_verb: Optional[str]
    permission: str                # activeDefence.permissions entry
    params: tuple[ParamSpec, ...]
    requires_ttl: bool
    needs_snapshot: bool
    verify: str                    # verification method id (table 3.5.1)
    watch: tuple[str, ...]         # counter-move kinds started after success
    label_key: str                 # "swarm.verb.<id with . -> _>.label"

VERBS: Mapping[str, VerbSpec]      # MappingProxyType; table 3.5.1
BUNDLES: Mapping[str, tuple[str, ...]] = {
    "identity_kill_chain": ("entra.disable_user", "entra.revoke_sessions", "entra.remove_mfa_methods",
                            "exchange.delete_inbox_rule")}
TTL_MIN_MIN, TTL_MAX_MIN = 15, 1440
REVIEW_MIN, REVIEW_MAX = 15, 4320

def validate_params(verb_id: str, params: Mapping[str, Any]) -> dict
# RAISES ExecutorError (unknown verb, unexpected parameter, missing / invalid value, TTL rules, bool passed as int)
@dataclass(frozen=True)
class StepResult:
    ok: bool
    status: str                    # "ok" | "failed" | "dry_run" | "refused"
    detail_key: str                # swarm.live.step.* / swarm.live.refuse.*
    evidence: Mapping[str, Any]    # shape of 2.10 "evidence"; already redacted
    changed: Optional[bool]
    observed: Mapping[str, Any]    # allow-listed fields only

class ConnectorExecutor:
    def __init__(self, eng, *, live: bool, transport: "Transport", runner: "Runner",
                 vault=vault_bridge, now=None): ...
    # live False: every method returns status "dry_run" with the request it WOULD send (method, host, path
    # template, body keys) and never touches transport / runner / vault.resolve_secret.
    def precheck(self, verb_id: str, params: Mapping[str, Any], connector: ConnectorConfig) -> StepResult
    def snapshot(self, verb_id: str, params, connector) -> tuple[StepResult, Optional[str]]   # blob id
    def execute(self, verb_id: str, params, connector) -> StepResult
    def verify(self, verb_id: str, params, connector, *, since: datetime) -> StepResult
    def rollback(self, verb_id: str, params, connector, *, snapshot_ref: Optional[str]) -> StepResult
    def read_state(self, watch_kind: str, target: str, connector) -> StepResult   # read-only, for watch_tick
    def test(self, connector: ConnectorConfig) -> StepResult                      # read-only credential check
```

#### 3.5.1 Verb registry

All verbs are Tier 3, need two people on two devices, and run only inside an active seal. "Permission" is the
`activeDefence.permissions` entry the scope must contain. TTL column: **required** = `ttl_minutes` param, integer
15..1440, no default, refused when missing (`ttl_required`); **review** = `review_after_minutes` (15..4320, default
240) creates a review reminder only, never an automatic undo.

| Verb id | Connector | Reversible | Rollback verb | Permission | Params | Pre-check | Post-action verification | TTL |
|---|---|---|---|---|---|---|---|---|
| `ad.disable_account` | `ad` (PowerShell argv, RSAT) | yes | `ad.enable_account` | `identity.disable` | `sam` | account exists, `Enabled == True` | `Get-ADUser -Identity '<sam>' -Properties Enabled` -> `False` | review |
| `ad.enable_account` | `ad` | (rollback) | `ad.disable_account` | `identity.disable` | `sam` | `Enabled == False` | `Enabled == True` | none |
| `entra.disable_user` | `graph` | yes | `entra.enable_user` | `identity.disable` | `user` (UPN or object id) | GET user, `accountEnabled == true` | GET `/users/{user}?$select=accountEnabled` -> `false` | review |
| `entra.enable_user` | `graph` | (rollback) | `entra.disable_user` | `identity.disable` | `user` | `accountEnabled == false` | `accountEnabled == true` | none |
| `entra.revoke_sessions` | `graph` | no (idempotent) | none | `identity.sessions` | `user` | user exists | GET `signInSessionsValidFromDateTime` >= step start minus 60 s | none |
| `entra.remove_mfa_methods` | `graph` | partial | `entra.restore_mfa_methods` | `identity.mfa` | `user`, `method_ids` (1..10 ids, each `^[A-Za-z0-9-]{1,64}$`), `added_since` (ISO UTC) | GET `/users/{user}/authentication/methods`; every listed id exists **and** has `createdDateTime >= added_since` (attacker-added only; any listed id older than `added_since` refuses the step); snapshot (encrypted) | none of `method_ids` present any more | review |
| `entra.restore_mfa_methods` | `graph` | (rollback) | none | `identity.mfa` | `user`, `snapshot_ref` | snapshot opens | phone / e-mail methods from the snapshot present again; app, FIDO2 and software OATH methods are listed as "the user must register again" (cannot be restored) | none |
| `exchange.delete_inbox_rule` | `graph` | yes | `exchange.restore_inbox_rule` | `mail.rules` | `user`, `rule_ids` (1..10, `^[A-Za-z0-9=_-]{1,256}$`) | GET each rule; snapshot (encrypted) | GET each rule -> 404 | review |
| `exchange.restore_inbox_rule` | `graph` | (rollback) | none | `mail.rules` | `user`, `snapshot_ref` | snapshot opens | a rule with the snapshot's conditions/actions hash exists (new id) | none |
| `entra.revoke_oauth_grant` | `graph` | yes | `entra.restore_oauth_grant` | `oauth.grants` | `grant_id` (`^[A-Za-z0-9_-]{1,128}$`) | GET `/oauth2PermissionGrants/{id}`; snapshot | GET -> 404 | review |
| `entra.restore_oauth_grant` | `graph` | (rollback) | none | `oauth.grants` | `snapshot_ref` | snapshot opens | a grant with same clientId / resourceId / principalId / scope exists | none |
| `entra.disable_service_principal` | `graph` | yes | `entra.enable_service_principal` | `identity.service_principals` | `object_id` (UUID) | `accountEnabled == true` | `accountEnabled == false` | review |
| `entra.enable_service_principal` | `graph` | (rollback) | `entra.disable_service_principal` | `identity.service_principals` | `object_id` | `accountEnabled == false` | `accountEnabled == true` | none |
| `aws.deactivate_access_key` | `aws` (IAM API, SigV4) | yes | `aws.activate_access_key` | `cloud.keys` | `account_id`, `user_name`, `access_key_id` | `ListAccessKeys` shows the key `Active`; `GetAccessKeyLastUsed` shown in the impact preview ("who uses it": service, region, last used) | `ListAccessKeys` -> `Inactive` | review |
| `aws.activate_access_key` | `aws` | (rollback) | `aws.deactivate_access_key` | `cloud.keys` | same | key `Inactive` | key `Active` | none |
| `windows_firewall.block_ip` | `windows_firewall` (this computer, PowerShell argv) | yes | `windows_firewall.unblock_ip` | `network.block` | `ip` (public), `ttl_minutes`, `block_id` (`^AXO-AB-[0-9A-F]{8}$`, made by code) | `never_block_reasons` empty; rule name free | rules `<block_id>-in` / `-out` `PRESENT` | **required** |
| `windows_firewall.unblock_ip` | `windows_firewall` | (rollback / expiry) | none | `network.block` | `ip`, `block_id` | none | both rules `ABSENT` | none |
| `linux_firewall.block_ip` | `linux_firewall` (OpenSSH argv, pinned host key, nft) | yes | `linux_firewall.unblock_ip` | `network.block` | `ip`, `ttl_minutes`, `block_id` | as above; set `inet axoltek axoltek_block` exists (`flags timeout`) | element present with timeout (nft also expires it natively) | **required** |
| `linux_firewall.unblock_ip` | `linux_firewall` | (rollback / expiry) | none | `network.block` | `ip`, `block_id` | none | element absent | none |
| `opnsense.block_ip` | `opnsense` (HTTPS) | yes | `opnsense.unblock_ip` | `network.block` | `ip`, `ttl_minutes`, `block_id` | as above; alias exists | `alias_util/list/{alias}` contains ip | **required** |
| `opnsense.unblock_ip` | `opnsense` | (rollback / expiry) | none | `network.block` | `ip`, `block_id` | none | ip not in alias | none |
| `defender.isolate_machine` | `defender` (HTTPS) | yes | `defender.unisolate_machine` | `endpoint.isolate` | `machine_id` (`^[0-9a-f]{40}$`), `isolation_type` (`Full`/`Selective`), `host_ip` (internal, in `inScopeCidrs`) | GET `/api/machines/{id}`: exists; `lastSeen` within `edr_silent_minutes` else the pre-approved **fallback** step runs instead (`swarm.live.edr_silent_fallback`); never-isolate class -> needs override | machine action `Succeeded` and a heartbeat after the action time showing isolated; on no heartbeat within 10 min -> verify_failed + fallback offered as a new plan | review |
| `defender.unisolate_machine` | `defender` | (rollback) | none | `endpoint.isolate` | `machine_id` | machine isolated | release action `Succeeded` | none |
| `network.isolate_host` (V4 fallback) | `activeDefence.edgeConnector` (`opnsense` or `linux_firewall`) | yes | `network.release_host` | `endpoint.isolate` | `host_ip` (internal), `ttl_minutes`, `block_id` | `host_ip` in scope and not on `never_block`; never-isolate class -> needs override | host address present in the isolation alias / set (both directions) | **required** |
| `network.release_host` | edge connector | (rollback / expiry) | none | `endpoint.isolate` | `host_ip`, `block_id` | none | absent | none |
| `vpn.terminate_sessions` | `vpn` (HTTPS + HMAC) | no | none | `vpn.sessions` | `vpn_user` (`^[A-Za-z0-9._@-]{1,128}$`) | status call lists the user | status call shows 0 active sessions | none |
| `webhook.contain` | `webhook` (HTTPS + HMAC) | yes | `webhook.rollback` | `soar.webhook` | `target_kind` (`host`/`user`/`ip`), `target` (validated by kind), `ttl_minutes` (required when `target_kind == "ip"`) | none | response JSON `{"status": "contained"}` then status call `contained` | required for `ip`, else review |
| `webhook.rollback` | `webhook` | (rollback) | none | `soar.webhook` | `target_kind`, `target` | none | status call `released` | none |

Fixed transport details (no free text, constant templates, validated values only):

- Graph: `https://graph.microsoft.com/v1.0` + fixed path templates; token by client credentials at
  `https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token` (form body; secret only in the POST body of
  that one request). Access tokens live in process memory until 5 min before expiry; never written.
- Defender: `https://api.securitycenter.microsoft.com/api/machines/{id}/isolate|unisolate`, body
  `{"Comment": "Axoltek <run_id>", "IsolationType": "<Full|Selective>"}`; `GET /api/machineactions/{actionId}`.
- AWS: `POST https://iam.amazonaws.com/` with `Action=UpdateAccessKey|ListAccessKeys|GetAccessKeyLastUsed`,
  `Version=2010-05-08`, SigV4 (`us-east-1`, service `iam`) computed with `hmac` from the standard library.
- AD: `PS + ["Import-Module ActiveDirectory; Disable-ADAccount -Identity '<sam>'" (+ " -Server '<server>'")]`
  (the existing `PS` prefix; `<sam>` passes `_SAM`, `<server>` a DNS / IPv4 regex).
- Windows firewall: the existing decoy templates with the group `Axoltek-ActiveDefence` (not `Axoltek-AutoBlock`,
  so the decoy sweeper and Wave C never remove each other's rules).
- Linux: argv built by `connectors.linux_nft.build_argv` with exactly the OpenSSH option list of
  `patch.ssh_exec.build_argv` (a test compares them) minus `-n` and the command id, and the remote command
  `sudo -n /usr/sbin/nft add element inet axoltek axoltek_block { <ip> timeout <N>m }` /
  `... delete element ...` / `... list set inet axoltek axoltek_block` (`<ip>` from `ipaddress`, `<N>` an int).
- OPNsense: the existing alias endpoints (`/api/firewall/alias_util/{add,delete,list}/{alias}`), Basic auth.
- VPN and webhook: `POST <base_url>` JSON `{"action", "target_kind", "target", "ttl_minutes", "run_id", "ts"}`
  with headers `X-Axoltek-Timestamp: <unix>` and
  `X-Axoltek-Signature: sha256=<hex HMAC-SHA256(hmac_secret, ts + "." + body)>`; responses larger than 64 KiB
  or not JSON are a failed step.

### 3.6 `axoltek.alerting.connectors` (EXEC)

```python
# connectors/base.py
@dataclass(frozen=True)
class HttpResult:
    status: int
    body: bytes            # capped at 1 MiB
    headers: Mapping[str, str]

class Transport(Protocol):
    def request(self, method: str, url: str, *, headers: Mapping[str, str], body: Optional[bytes],
                timeout: float) -> HttpResult: ...

class Runner(Protocol):
    def __call__(self, argv: list[str], *, stdin: Optional[bytes], timeout: float) -> tuple[int, str, str]: ...

class MockTransport:
    """Records every request (method, url, header NAMES, sha256 of each header value, body sha256 and parsed JSON
    with secret-looking keys replaced) and answers from a scripted route table. Never opens a socket."""
    def __init__(self, routes: Mapping[tuple[str, str], Any] | None = None): ...
    calls: list[dict]
class MockRunner:
    def __init__(self, script: Mapping[str, tuple[int, str, str]] | None = None): ...
    calls: list[list[str]]
def real_transport(eng) -> "PinnedHttpsTransport"   # refused under pytest (conftest guard)
def real_runner() -> Runner                          # subprocess, shell=False, no window, minimal env; refused under pytest

# connectors/http_pinned.py
class SsrfRefused(ExecutorError): ...
def vet_connector_url(url: str, *, allowed_hosts: Iterable[str]) -> "VettedEndpoint"   # RAISES SsrfRefused
# https only; no userinfo, query or fragment in the base; host must be in allowed_hosts (scope);
# metadata / link-local / mapped / NAT64 / obfuscated / unspecified / multicast addresses always refused
# (openai_compat._classify_ip with allow_public=True for allow-listed hosts, allow_loopback=False);
# DNS resolved once, every address vetted, connection pinned (openai_compat._PinnedHTTPSConnection);
# peer address re-checked; no proxies; any 3xx refused; TLS verified (optional ca_pem from the connector).
class PinnedHttpsTransport:
    def __init__(self, *, allowed_hosts: Iterable[str], ca_pem: Optional[str] = None,
                 resolver: Callable[[str], list[str]] | None = None): ...
    def request(...) -> HttpResult     # RAISES SsrfRefused before any socket for a refused host / address
```

The other modules (`graph.py`, `defender.py`, `aws_iam.py`, `ad_powershell.py`, `windows_firewall.py`,
`linux_nft.py`, `opnsense.py`, `vpn_generic.py`, `webhook_soar.py`) each expose
`steps(verb_id, phase, params, connector) -> list[Step]` (pure, no I/O) and `parse(verb_id, phase, result) ->
StepResult`; `ConnectorExecutor` is the only caller. A lane-EXEC test pins that every name `http_pinned` imports from
`openai_compat` still exists.

### 3.7 `axoltek.swarm.live_executor` (EXEC)

```python
PLAN_SCHEMA = "axoltek.swarm.live-plan/1"
RUN_SCHEMA = "axoltek.swarm.live-run/1"
OUTCOMES = ("dry_run_recorded", "verified_success", "precheck_failed", "verify_failed", "held_partial",
            "auto_rolled_back_step", "manual_intervention", "stopped", "refused")
PLAYBOOKS: Mapping[str, tuple[str, ...]]
# fixed map from structured detection class to verbs (no model input):
#  "risky_signin_inbox_rule" | "token_replay" | "device_code_phish" | "mfa_reset_new_device" -> identity_kill_chain
#  "oauth_consent_abuse" -> ("entra.revoke_oauth_grant",)        "sp_credential_added" -> ("entra.disable_service_principal",)
#  "cloud_key_anomaly" -> ("aws.deactivate_access_key",)        "edr_heartbeat_lost" -> ("defender.isolate_machine",)
#  "external_attack_source" -> ("<edge>.block_ip",)              "vpn_session_anomaly" -> ("vpn.terminate_sessions",)
#  "soar_contain" -> ("webhook.contain",)
TRANSPORT_FACTORY: Optional[Callable[[Any], Transport]] = None    # seams; None = real (refused under pytest)
RUNNER_FACTORY: Optional[Callable[[], Runner]] = None

def propose_plan(eng, *, response_id: str, detection_class: str, targets: Mapping[str, Any],
                 source_event_ids: list[str], run_id: str, now=None) -> dict
# targets come ONLY from validated structured alert fields (UPN, object ids, IPs, rule / method / grant ids);
# free-text fields (message, description, rule names, log lines) are never read. Unknown class -> error.
# Writes the plan file, appends plan_proposed, queues one LIVE-CONTAINMENT card (two_people).
# {"ok": True, "plan_id", "card_id", "incident_id"} | errors: unknown_playbook, bad_target, permission_missing,
#   connector_missing, scope_not_ready, queue_full, io_error   (+ "field" for bad_target)
def get_plan(eng, plan_id: str) -> dict
# {"ok": True, "plan": 2.9, "state", "preview": [{"step", "verb", "label_key", "impact_key", "undo_key",
#   "reversible", "rollback_verb", "ttl_minutes", "review_after_minutes", "connector_label", "targets",
#   "who_uses_it": {...}|None}], "needs_override", "card_id"}
def list_plans(eng, *, limit: int = 50) -> dict          # {"ok": True, "plans": [summary newest first]}
def run_plan(eng, plan_id: str, *, seal_id: str, approvals: ApprovalCheck, item: Mapping[str, Any],
             ticket_id: str, live: bool, transport: Optional[Transport] = None, runner: Optional[Runner] = None,
             stop_check: Callable[[], bool], now=None) -> dict
# Never raises. Returns the run_finished record (2.10). Order per step (section 7.1). live False -> dry run.
def propose_rollback(eng, run_id: str, *, steps: Optional[list[int]], by: str, now=None) -> dict
# rollback plan (kind "rollback", only reversible steps that succeeded and were not rolled back), queued as a
# LIVE-ROLLBACK card that needs two people on two devices like any plan.
# {"ok": True, "plan_id", "card_id"} | errors: not_found, not_reversible, already_rolled_back, not_real_name,
#   queue_full, io_error
def expire_due(eng, *, transport=None, runner=None, now=None) -> dict
# {"ok": True, "expired": int, "needs_people": int, "failed": int}; live off -> no call, state
#   expiry_needs_people + notify "expiry_due"; review reminders appended (kind review_due)
def watch_tick(eng, *, transport=None, runner=None, now=None) -> dict
# {"ok": True, "checked": int, "alerts": int}; read-only checks only; live off -> nothing checked
def timeline(eng, run_id: Optional[str] = None, *, limit: int = 100) -> dict
# {"ok": True, "available": bool, "chain": "intact|changed|none", "runs": [{"run_id", "plan_id", "mode",
#   "outcome", "approvers": [names], "steps": [{"step", "verb", "label_key", "phases": [{"phase", "ok",
#   "status", "detail_key", "at"}], "rollback_available": bool}], "watch_until"}]}
def watchlist(eng, now=None) -> dict            # {"ok": True, "items": [2.11 items], "blocks": [2.11 blocks]}
def test_connector(eng, connector_id: str, *, transport=None, runner=None, now=None) -> dict
# read-only credential / reachability check, scope host allow-list and SSRF rules apply; works in dry-run mode
# {"ok": True, "reachable": bool, "error_key": str|None}; calls vault_bridge.record_test; appends connector_tested
```

### 3.8 Queue routing (EXEC)

- `actions.REGISTRY` gains `LIVE-CONTAINMENT` (3, R3, touches, network) and `LIVE-ROLLBACK` (3, R3, touches,
  network); `hitl_queue.LIVE_ACTIONS = ("LIVE-CONTAINMENT", "LIVE-ROLLBACK")`; `classify` returns
  `{"approval_path": "two_people", "executable": True}` for them; `DETAIL_KINDS` gains `"live_plan"` with fields
  `("plan_id", "incident_id", "playbook_id", "steps", "plan_sha256", "needs_override", "kind")`; LIVE cards are never
  batched; their expiry is `seal_ttl_minutes` after creation (2.2).
- `execution.handles(aid)` is true for `LIVE_ACTIONS`; `execution.handle` routes them to `_live(...)`:
  1. two distinct names on the ticket (else `swarm.ticket.one_approver`);
  2. `cosign.verify_plan_approvals(...)` ok (else refuse with its `reason_key`);
  3. `session_seal.check(eng, seal_id, require_live=False)` ok;
  4. claim the item (`hitl_queue.claim`, existing);
  5. `live = engagement mode == "live" and seal.mode == "live"`; `live_executor.run_plan(..., live=live)`;
  6. final queue status `DONE` (`verified_success`, `dry_run_recorded`) or `FAILED` (anything else) with the
     outcome; a `verify_failed` / `held_partial` outcome **reopens** the card as a new LIVE card for the remaining
     or failed steps (W7) and notifies (`verify_failed`).
- The `tier >= 3` "approved for later" branch in `consumer.consume` and `execution._approved_later` no longer use the
  words "later release": non-live Tier-3 recommendations decided by two people end `APPROVED_LATER` with the new
  key `swarm.refuse.recommendation_only` ("a person carries this out"); `swarm.refuse.later_wave` stays only for
  `CRED-AUDIT` and `TARPIT-APPLY`. Module docstrings are updated to describe Wave C.
- `responder.draft` (additive): after a package draft with >= 2 independent signals, it calls
  `live_executor.propose_plan` when the structured trigger has a `detection_class` in `PLAYBOOKS` and the engagement
  has `activeDefence`; failures are logged as feed records, never raised. The package path (CONTAINMENT) stays.
- `python -m axoltek.swarm apply` gains a hidden test flag `--connector-mock <dir>` (argparse `SUPPRESS`) that
  installs `MockTransport` / `MockRunner` recording into `<dir>`; accepted only when the engagement and `<dir>` are
  inside the system temp folder (Wave 5 `--exec-outbox` rule).

### 3.9 Alert service (SEAL)

`service.Response` gains an optional `headers: Mapping[str, str]` (only `Set-Cookie` is allowed by an allow-list).
`Service._handle` adds:

| Method, path | Calls |
|---|---|
| GET `/v1/enrol/<token>` | `approver_devices.render_enrol_get(eng, token, lang, device_cookie)` |
| POST `/v1/enrol/<token>` | `approver_devices.enrol_post(...)`; `Set-Cookie` from `PageResult.set_cookie` |
| GET `/v1/seal/<token>` | `session_seal.render_join_get(...)` |
| POST `/v1/seal/<token>` | `session_seal.join_post(...)` |
| GET / POST `/v1/cosign/<token>` (existing) | `cosign.render_get` / `cosign.confirm` with `client = {"gui_session", "device_cookie"}` |

Same bind rules, netguard, rate limit, `MAX_FORM_BYTES`, security headers and `Cache-Control: no-store` as
`/v1/approve`. `Service.sweep_once` additionally calls (each in its own `try`, never stopping the sweep):
`cosign.escalation_tick(eng, now=now)`, `live_executor.expire_due(eng, now=now)`,
`live_executor.watch_tick(eng, now=now)`. The device cookie is read only from the `Cookie` header, name
`approver_devices.COOKIE_NAME`.

`notify.EVENT_CLASSES` gains `escalation_reminder`, `escalation_backup`, `seal_invite`, `counter_move`,
`expiry_due`, `verify_failed` (still the five fixed fields; no host, address, identity or secret).

`alert_setup.SLOTS` becomes `("first", "second", "backup_1", "backup_2", "backup_3")`; `save_approver`,
`phone_setup` and `new_code` accept the backup slots; a backup's phone code follows the second-person rule (shown
only in its pairing window).

### 3.10 Fixtures

- `fixtures_seal.py` (SEAL): `make_demo_approvers(eng, *, backups=1, now=None)` (Approver A / B / C, example.com
  identities, ntfy topics, public base URL `https://alerts.example.org`), `enrol_demo_device(eng, approver_id, *,
  now=None) -> FakeAuthenticator` (runs the real enrolment flow with a synthetic cookie), `class
  FakeAuthenticator: code(now) -> str; cookie: str; device_id: str`, `make_demo_vault(eng)` (test key provider,
  one connector of each kind with synthetic secrets such as `"test-secret-not-real-0001"`), `make_demo_seal(eng,
  incident_id, *, mode="live", now=None) -> seal_id`. Every helper refuses an engagement outside
  `tempfile.gettempdir()`.
- `fixtures_live.py` (EXEC): `make_demo_live(eng, *, now=None)` (scope with `activeDefence` on RFC 5737 /
  example.com data, a response with 2 signals, one identity_kill_chain plan, one block plan, a finished live run with
  verified steps, one held_partial run, one active block, one watch item) and `mock_routes()` (a route table for
  `MockTransport` answering every verb's pre-check, action, verification and rollback).

## 4. HTTP endpoints (lane GUI adds to `gui_server.py`)

Wave 1-5 rules: `resolve_eng_dir(..., allow_examples=False)` for every POST; POSTs inside the session-token / CSRF
guard; errors become `error_key: adf.api.<error>`; never raise to the browser; 503 + `adf.unavailable` when a
lane SEAL / EXEC module is missing. Every POST that changes trust, secrets or mode, or starts something, is behind
the usage agreement (`AUP_GATED_POST_PATHS`) and needs `confirm: true`. Every response of `/api/defence/*` has
`Cache-Control: no-store`. Request bodies of `/api/defence/connectors/save` are never logged, never echoed and
cleared client side after sending. New route sets `DEFENCE_GET_ROUTES` / `DEFENCE_POST_ROUTES` (earlier sets stay
pinned).

### 4.1 Connectors and vault

| Method, path | Calls |
|---|---|
| GET `/api/defence/connectors?eng=` | `vault_bridge.list_connectors(eng)` |
| POST `/api/defence/connectors/save` `{engagementDir, connectorId?, kind, label, settings, secrets, by, confirm}` | `vault_bridge.save_connector(...)`; response `{ok, connectorId}` only |
| POST `/api/defence/connectors/test` `{engagementDir, connectorId}` | `live_executor.test_connector(eng, cid, transport=DEFENCE_TRANSPORT, runner=DEFENCE_RUNNER)` |
| POST `/api/defence/connectors/remove` `{engagementDir, connectorId, by, confirm}` | `vault_bridge.remove_connector(...)` |
| GET `/api/defence/scope?eng=` | `session_seal.active_defence(eng)` |
| POST `/api/defence/scope` `{engagementDir, permissions, connectorHosts, identityDomains, tenantIds, awsAccountIds, edgeConnector, by, confirmed}` | GUI `scope_edit(eng, mutate, actor=by, action="ACTIVE-DEFENCE", ...)` (named person + `confirmed`; same refusals as other scope editors); then `session_seal.revoke_all(eng, reason="scope_changed")` |

### 4.2 Mode, settings, approvers, devices

| Method, path | Calls |
|---|---|
| GET `/api/defence/mode?eng=` | `session_seal.get_engagement_mode(eng)` |
| POST `/api/defence/mode` `{engagementDir, mode, by, typedConfirmation, confirm}` | `session_seal.set_engagement_mode(...)` |
| GET `/api/defence/settings?eng=` | `session_seal.get_settings(eng)` + `cosign.get_escalation(eng)` |
| POST `/api/defence/settings` `{engagementDir, sealTtlMinutes, watchMinutes, edrSilentMinutes, remindPrimaryMin, pageBackupsMin, by}` | `session_seal.save_settings(...)` then `cosign.save_escalation(...)` |
| GET `/api/defence/approvers?eng=` | `approver_devices.list_devices(eng)` |
| POST `/api/defence/approvers/backup` `{engagementDir, slot, name, serverUrl}` | existing `alert_setup.save_approver(eng, slot=..., ...)` |
| POST `/api/defence/approvers/identities` `{engagementDir, approverId, identities, by}` | `approver_devices.set_identities(...)` |
| POST `/api/defence/devices/enrol` `{engagementDir, approverId, by}` | `approver_devices.start_enrolment(...)`; response adds `qrSvg` = `qr_svg.svg(enrol_url)`; the pairing code is shown once |
| GET `/api/defence/devices/enrol?eng=&id=` | `approver_devices.enrolment_status(eng, id)` |
| POST `/api/defence/devices/revoke` `{engagementDir, approverId, deviceId, by, confirm}` | `approver_devices.revoke_device(...)` |

### 4.3 War room seal, plans, run, timeline, rollback

| Method, path | Calls |
|---|---|
| GET `/api/defence/seal?eng=&incident=` | `session_seal.status(eng, incident)` |
| POST `/api/defence/seal/open` `{engagementDir, incidentId, mode, by}` | `session_seal.open_handshake(...)` |
| POST `/api/defence/seal/join` `{engagementDir, handshakeId, approverId, typedName, deviceCode, confirmedMode}` | `session_seal.join(..., surface="desktop-gui", targets=<plan targets of the incident>)` |
| POST `/api/defence/seal/invite` `{engagementDir, handshakeId, approverId}` | `session_seal.request_join_link(...)` |
| POST `/api/defence/seal/close` `{engagementDir, sealId, by, confirm}` | `session_seal.revoke(..., reason="closed")` |
| GET `/api/defence/plans?eng=` | `live_executor.list_plans(eng)` |
| GET `/api/defence/plan?eng=&id=` | `live_executor.get_plan(eng, id)` + `cosign.escalation_state(eng, card_id)` |
| existing POST `/api/swarm/queue/decide` for a LIVE card: extra `{approverId, deviceCode, sealId, overridePhrase?}` | GUI calls `approver_devices.verify_code(..., purpose="plan:<plan_id>", bind=plan_sha256)` **before** `hitl_queue.decide`; then `cosign.record_device_approval(proof, role="first", ticket_id=<new ticket>, ...)`. A failed record leaves the card waiting ("approve again") |
| existing POST `/api/swarm/queue/cosign` | unchanged call; for LIVE cards `list_second_approvers` already excludes blast-radius approvers |
| POST `/api/defence/run` `{engagementDir, planId, confirm}` | the existing `apr_post_apply` launch (attended `apply` child with the ticket key on stdin, `APPLY_EXTRA_ARGV` seam) |
| GET `/api/defence/timeline?eng=&run=` | `live_executor.timeline(eng, run)` |
| GET `/api/defence/watch?eng=` | `live_executor.watchlist(eng)` |
| POST `/api/defence/rollback` `{engagementDir, runId, steps?, by, confirm}` | `live_executor.propose_rollback(...)` (a LIVE-ROLLBACK card; it runs only after two people approve it on two devices) |

### 4.4 Behaviour and seams

- "Test connection" is the only connector traffic possible while live mode is off; it is read-only, person-pressed,
  and still bound to the scope host allow-list and SSRF rules.
- The GUI's Emergency Stop handler additionally calls `session_seal.revoke_all(eng, reason="stop")`.
- Seams (module globals, `None` in normal use; tests and E2E set fakes): `DEFENCE_TRANSPORT`, `DEFENCE_RUNNER`,
  `VAULT_KEY_PROVIDER` (passed to `vault_bridge.KEY_PROVIDER`), plus the existing `APPLY_EXTRA_ARGV`
  (E2E: `["--connector-mock", <dir>]`).

## 5. GUI pieces (lane GUI)

### 5.1 Defence Connectors & Vault panel (03 · Defence Console)

Vault state pill; connector list (kind, label, settings, "secret saved" ticks, last test); add / edit form per kind
(password inputs, `autocomplete="off"`, never pre-filled; "leave empty to keep the saved secret"); Test; Remove
(confirm dialog). Scope permissions sub-panel (`activeDefence`): permission checkboxes with plain text, allowed
connector addresses (with "add the standard addresses for this connector" helper), identity domains, tenant ids,
AWS account ids, edge connector picker; typed full name + confirm.

### 5.2 Live / Dry-run toggle and settings

Per engagement. Shows readiness checklist (vault, connectors, two approvers with devices, scope permissions,
Windows). Turning live on: plain-language warning (section 6.3 `adf.mode.warning_*`), type `LIVE` and your full
name, confirm. Turning it off: one confirm. Approval timeout slider 15..120 min (default 60), watch period, EDR
silence threshold, escalation thresholds (reminder 2..20, backups 5..30) and the fixed 29-minute breakout budget
shown as a countdown on each pending plan.

### 5.3 Approvers and devices

Roster of first, second and backup approvers; identities (for the blast-radius check); devices per approver;
"Enrol a device": QR of `enrol_url` (drawn by `qr_svg.svg`, inline SVG, no external library or CDN) plus the
6-digit pairing code and a countdown; status updates by polling `GET /api/defence/devices/enrol`; revoke device.
`tools/axoltek/qr_svg.py`: `svg(data: str, *, ecc: str = "M", scale: int = 4) -> str` (byte mode, versions 1..10,
Reed-Solomon, mask selection; output is a single `<svg>` with `<path>` only, escaped, no script).

### 5.4 War room and live-execution timeline

Incident card: plan preview (verb labels, targets, impact and undo text per verb, TTLs, reversibility, "who uses
it" for AWS keys, never-isolate warning), seal status (who joined, mode, time left), "Open war room", "Join with my
device code", "Invite second approver by phone", escalation countdown. Approve with device code (and override
phrase `ISOLATE` when shown). "Run approved plan" when both approvals and the seal are valid. Timeline: per step
the phases (check before, snapshot, action, check again, undo), result, time, and a "Prepare undo" button
(creates a two-person LIVE-ROLLBACK card; the button text says two people must approve). Watchlist and active
blocks with expiry times; "expiry needs a person" items in amber. All rendering uses `textContent`; no `innerHTML`
for any connector, alert or plan data.

## 6. Message keys and i18n

Lanes SEAL and EXEC **must not** edit `i18n.py` or locale files. Lane GUI adds **every** key below with the English
text given here and real translations in all 9 other locales (`de`, `es`, `fr`, `it`, `pt`, `ja`, `ko`, `zh-Hans`,
`zh-Hant`); `_known_gaps.json` does not grow. Placeholders in `{}` are kept verbatim. Lane EXEC appends the
`swarm.live.*`, `swarm.verb.*`, `swarm.action.*`, `swarm.card.*` and `swarm.refuse.recommendation_only` keys to
`explain.MESSAGE_KEYS` / `MESSAGE_PARAMS` (lane EXEC test: every emitted key listed; lane GUI test: every listed key
has English + 9 real translations). Keys used only in SEAL page HTML are also defined in that module's `PAGE_EN`
dict as fallbacks, with exactly the English below.

### 6.1 Lane EXEC keys (`swarm.*`)

| Key | English |
|---|---|
| `swarm.action.live_containment` | Contain an attack (two people, two devices) |
| `swarm.action.live_rollback` | Undo a containment step (two people, two devices) |
| `swarm.card.what.live_containment` | Run the containment plan shown below against the named accounts, keys or addresses. |
| `swarm.card.why.live_containment` | At least two independent signals point to an active attack, and the plan uses only steps from the fixed list. |
| `swarm.card.if_no.live_containment` | Nothing changes. The attacker may keep access until a person acts another way. |
| `swarm.card.undo.live_containment` | Most steps can be undone with a new two-person approval. Some cannot (shown per step). |
| `swarm.card.what.live_rollback` | Undo the listed containment steps. |
| `swarm.card.why.live_rollback` | A person asked to undo these steps. |
| `swarm.card.if_no.live_rollback` | The containment stays in place. |
| `swarm.card.undo.live_rollback` | You can contain again with a new plan. |
| `swarm.refuse.recommendation_only` | two people agreed; a person carries out this step (it does not run by itself). |
| `swarm.live.plan_proposed` | A containment plan with {steps} steps is ready. Two people must approve it on their own devices. |
| `swarm.live.rollback_proposed` | An undo plan is ready. Two people must approve it on their own devices. |
| `swarm.live.dry_run_recorded` | Dry run: nothing was changed. The report shows what each step would do. |
| `swarm.live.run_started` | Live containment started for plan {plan}. |
| `swarm.live.edr_silent_fallback` | The endpoint agent has gone quiet, so the approved network fallback was used to isolate the device. |
| `swarm.live.step.precheck_ok` | Check before: ready. |
| `swarm.live.step.precheck_failed` | Check before failed: nothing was changed. |
| `swarm.live.step.snapshot_saved` | The current settings were saved (encrypted) so this step can be undone. |
| `swarm.live.step.executed` | Step done. |
| `swarm.live.step.failed` | Step failed. |
| `swarm.live.step.verified` | Checked again: the change is in place. |
| `swarm.live.step.verify_failed` | Checked again: the change is NOT in place. The card was opened again. |
| `swarm.live.step.rolled_back` | The failed step was undone. |
| `swarm.live.step.rollback_failed` | The failed step could not be undone. A person must check it now. |
| `swarm.live.step.skipped` | Skipped: an earlier step stopped the plan. |
| `swarm.live.step.dry_run` | Dry run: this step would send {method} to {host}. |
| `swarm.live.outcome.dry_run_recorded` | Dry run recorded |
| `swarm.live.outcome.verified_success` | Done and checked |
| `swarm.live.outcome.precheck_failed` | Stopped before any change |
| `swarm.live.outcome.verify_failed` | Done, but the check afterwards failed |
| `swarm.live.outcome.held_partial` | Stopped part-way; finished steps were kept |
| `swarm.live.outcome.auto_rolled_back_step` | The failed step was undone; earlier steps were kept |
| `swarm.live.outcome.manual_intervention` | Needs a person now |
| `swarm.live.outcome.stopped` | Stopped by Emergency Stop |
| `swarm.live.outcome.refused` | Refused |
| `swarm.live.refuse.seal_missing` | No active war room seal. Open the war room first. |
| `swarm.live.refuse.seal_expired` | The war room seal has expired. Open the war room again. |
| `swarm.live.refuse.seal_invalid` | The war room seal does not check out, so nothing runs. |
| `swarm.live.refuse.seal_revoked` | The war room was closed. |
| `swarm.live.refuse.approvals_invalid` | The two approvals do not check out, so nothing runs. |
| `swarm.live.refuse.same_person` | The same person cannot approve twice. |
| `swarm.live.refuse.same_device` | Both approvals came from the same device. Each person must use their own device. |
| `swarm.live.refuse.in_blast_radius` | An approver is affected by this alert. A backup approver is needed. |
| `swarm.live.refuse.scope_changed` | The scope changed after the war room was sealed, so the plan stopped. |
| `swarm.live.refuse.permission_missing` | The scope does not allow this kind of action. |
| `swarm.live.refuse.host_not_allowed` | This connector address is not on the scope's allowed list. |
| `swarm.live.refuse.ssrf_refused` | The connector address is not allowed (unsafe or internal address). |
| `swarm.live.refuse.connector_missing` | No connector is set up for this step. |
| `swarm.live.refuse.vault_unavailable` | The connector vault is not available on this computer. |
| `swarm.live.refuse.ttl_required` | A block needs an end time between 15 minutes and 24 hours. |
| `swarm.live.refuse.never_isolate` | This device is on the never-isolate list. |
| `swarm.live.refuse.override_missing` | Both approvers must confirm the never-isolate override. |
| `swarm.live.refuse.plan_changed` | The plan changed after it was approved, so nothing runs. |
| `swarm.live.refuse.live_off` | Live mode is off: only a dry run was made. |
| `swarm.live.refuse.stopped` | Emergency Stop is on. |
| `swarm.live.refuse.bad_params` | A value in this step is not valid. |
| `swarm.live.refuse.unknown_verb` | This action is not on the fixed list. |
| `swarm.live.refuse.not_attacker_added` | A sign-in method on the list was there before the attack, so it was not removed. |
| `swarm.live.expiry.done` | The block on {ip} was removed at its end time. |
| `swarm.live.expiry.needs_people` | The block on {ip} reached its end time, but live mode is off. A person must remove it. |
| `swarm.live.expiry.failed` | The block on {ip} could not be removed at its end time. A person must check it now. |
| `swarm.live.review_due` | Time to review: {target} is still contained. |
| `swarm.live.watch.started` | Watching for counter-moves for {minutes} minutes. |
| `swarm.live.watch.ended` | The counter-move watch has ended. |
| `swarm.live.watch.counter_move.account_reenabled` | The account was turned back on. |
| `swarm.live.watch.counter_move.new_mfa_method` | A new sign-in method was added. |
| `swarm.live.watch.counter_move.new_inbox_rule` | A new inbox rule appeared. |
| `swarm.live.watch.counter_move.key_reactivated` | The cloud key is active again. |
| `swarm.live.watch.counter_move.sp_reenabled` | The app identity was turned back on. |
| `swarm.live.watch.counter_move.grant_recreated` | The app permission was granted again. |
| `swarm.live.watch.counter_move.block_missing` | The block disappeared before its end time. |
| `swarm.live.watch.counter_move.isolation_lifted` | The device is no longer isolated. |
| `swarm.live.watch.alert_raised` | Possible counter-move: {what} A new alert was raised. Nothing was changed automatically. |
| `swarm.live.connector_tested` | Connector test: {result}. |
| `swarm.live.bundle.identity_kill_chain` | Lock out a stolen account (turn off, sign out everywhere, remove the attacker's sign-in methods, delete the attacker's inbox rules) |

Verb keys: `swarm.verb.<suffix>.label`, `swarm.verb.<suffix>.impact`, `swarm.verb.<suffix>.undo`, where `<suffix>`
is the verb id with `.` replaced by `_`:

| Suffix | label | impact | undo |
|---|---|---|---|
| `ad_disable_account` | Turn off a Windows domain account | The person cannot sign in to domain computers until it is turned back on. | Can be undone (turn the account back on). |
| `ad_enable_account` | Turn a Windows domain account back on | The person can sign in again. | Can be turned off again. |
| `entra_disable_user` | Turn off a Microsoft 365 account | The person cannot sign in to Microsoft 365 until it is turned back on. | Can be undone (turn the account back on). |
| `entra_enable_user` | Turn a Microsoft 365 account back on | The person can sign in again. | Can be turned off again. |
| `entra_revoke_sessions` | Sign the account out everywhere | Every open session must sign in again; some apps notice within minutes, others within about an hour. | Cannot be undone; the person simply signs in again. |
| `entra_remove_mfa_methods` | Remove sign-in methods the attacker added | Only the listed methods added after the attack started are removed. | Phone and e-mail methods can be restored; app and security-key methods must be registered again by the person. |
| `entra_restore_mfa_methods` | Restore removed sign-in methods | Phone and e-mail methods from the saved copy are added back. | Can be removed again with a new plan. |
| `exchange_delete_inbox_rule` | Delete the attacker's inbox rules | Mail is no longer hidden or forwarded by these rules. | Can be undone from the saved copy (the rule comes back with a new id). |
| `exchange_restore_inbox_rule` | Restore deleted inbox rules | The rules from the saved copy are created again. | Can be deleted again with a new plan. |
| `entra_revoke_oauth_grant` | Remove an app's access permission | The app can no longer read data with this permission. | Can be undone from the saved copy. |
| `entra_restore_oauth_grant` | Restore an app's access permission | The app gets the same permission back. | Can be removed again. |
| `entra_disable_service_principal` | Turn off an app identity | The app cannot sign in until it is turned back on; connected integrations stop. | Can be undone (turn it back on). |
| `entra_enable_service_principal` | Turn an app identity back on | The app can sign in again. | Can be turned off again. |
| `aws_deactivate_access_key` | Turn off a cloud access key | Anything that uses this key stops working (see "who uses it"). | Can be undone (turn the key back on). |
| `aws_activate_access_key` | Turn a cloud access key back on | The key works again. | Can be turned off again. |
| `windows_firewall_block_ip` | Block an address on this computer's firewall | Traffic to and from this address is blocked until the end time. | Removed automatically at the end time, or earlier with a two-person undo. |
| `windows_firewall_unblock_ip` | Remove a firewall block on this computer | Traffic to and from this address is allowed again. | Can be blocked again with a new plan. |
| `linux_firewall_block_ip` | Block an address on a Linux firewall | Traffic to and from this address is blocked until the end time. | Removed automatically at the end time, or earlier with a two-person undo. |
| `linux_firewall_unblock_ip` | Remove a block on a Linux firewall | Traffic to and from this address is allowed again. | Can be blocked again with a new plan. |
| `opnsense_block_ip` | Block an address on the OPNsense firewall | Traffic to and from this address is blocked until the end time. | Removed automatically at the end time, or earlier with a two-person undo. |
| `opnsense_unblock_ip` | Remove a block on the OPNsense firewall | Traffic to and from this address is allowed again. | Can be blocked again with a new plan. |
| `defender_isolate_machine` | Isolate a device with Microsoft Defender | The device can only talk to Defender until it is released; its user cannot work on it. | Can be undone (release the device). |
| `defender_unisolate_machine` | Release a device from isolation | The device is back on the network. | Can be isolated again with a new plan. |
| `network_isolate_host` | Isolate a device at the network edge | The device's address is blocked in both directions until the end time. Used when the endpoint agent is silent. | Removed automatically at the end time, or earlier with a two-person undo. |
| `network_release_host` | Release a device at the network edge | The device's address is allowed again. | Can be isolated again with a new plan. |
| `vpn_terminate_sessions` | End the account's VPN sessions | Open VPN connections of this account are closed; the person must connect again. | Cannot be undone; the person simply connects again. |
| `webhook_contain` | Ask your response platform to contain | Your platform carries out its own containment for this target. | Can be undone with a release request. |
| `webhook_rollback` | Ask your response platform to release | Your platform releases its containment for this target. | Can be contained again with a new plan. |

### 6.2 Lane SEAL keys (pages and outcome keys shown in the GUI)

| Key | English |
|---|---|
| `swarm.cosign.page.done_live` | Thank you. Your approval is recorded. The plan runs only when both approvals check out, the war room is sealed and live mode is on; otherwise a dry-run report is made. |
| `swarm.cosign.page.done_record` | Thank you. Your approval is recorded. A person carries out this step; it does not run by itself. |
| `swarm.cosign.page.device_code_label` | Code from the authenticator app on this phone |
| `swarm.cosign.page.device_required` | Open this link on the phone you enrolled for approvals. |
| `swarm.cosign.page.device_code_wrong` | That code is not valid or was already used. Wait for the next code. |
| `swarm.cosign.page.plan_title` | What will happen |
| `swarm.cosign.page.override_label` | This device is on the never-isolate list. Type ISOLATE to confirm you accept the risk. |
| `swarm.cosign.page.blast_radius` | Your own account is named in this alert, so you cannot approve it. A backup approver has been asked. |
| `swarm.cosign.page.no_seal` | The war room is not sealed or has expired. Nothing was recorded. |
| `swarm.enrol.page.title` | Enrol this phone for approvals |
| `swarm.enrol.page.intro` | This phone becomes one of your approval devices. Only you should do this, on your own phone. |
| `swarm.enrol.page.name_label` | Type your full name |
| `swarm.enrol.page.code_label` | Pairing code shown in the app |
| `swarm.enrol.page.button` | Continue |
| `swarm.enrol.page.add_authenticator` | Add this key to the authenticator app on this phone, then type the code it shows. |
| `swarm.enrol.page.add_link` | Add to authenticator app |
| `swarm.enrol.page.key_label` | Key (type it in if the button does not work): {key} |
| `swarm.enrol.page.totp_label` | Code from the authenticator app |
| `swarm.enrol.page.finish` | Finish |
| `swarm.enrol.page.done` | This phone is enrolled. You can close this page. |
| `swarm.enrol.page.wrong` | The name or the pairing code does not match. |
| `swarm.enrol.page.expired` | This enrolment link has expired. Start again in the app. |
| `swarm.enrol.page.used` | This enrolment link has already been used. |
| `swarm.enrol.page.already` | This phone is already enrolled for someone. One phone belongs to one approver. |
| `swarm.enrol.page.other_device` | Open this link on the approver's own phone, not in the browser where the app is open. |
| `swarm.seal.page.title` | Join the war room |
| `swarm.seal.page.intro` | Two people must join before any live step can be approved. Joining does not approve a step. |
| `swarm.seal.page.mode_live` | Mode: LIVE. Approved steps change real systems. |
| `swarm.seal.page.mode_dry_run` | Mode: dry run. Nothing is changed; you get a report. |
| `swarm.seal.page.confirm_mode` | I understand the mode shown above |
| `swarm.seal.page.button` | Join |
| `swarm.seal.page.done` | You joined the war room. |
| `swarm.seal.page.expired` | This invitation has expired. |
| `swarm.seal.state.none` | No war room |
| `swarm.seal.state.handshake` | Waiting for the second person |
| `swarm.seal.state.active` | Sealed |
| `swarm.seal.state.expired` | Expired |
| `swarm.seal.state.revoked` | Closed |
| `swarm.seal.minted` | The war room is sealed by {a} and {b}. |
| `swarm.seal.closed` | The war room was closed ({reason}). |
| `swarm.seal.reason.stop` | Emergency Stop |
| `swarm.seal.reason.mode_dry_run` | live mode turned off |
| `swarm.seal.reason.scope_changed` | the scope changed |
| `swarm.seal.reason.device_revoked` | an approver's device was removed |
| `swarm.seal.reason.closed` | closed by a person |
| `swarm.seal.reason.expired` | no activity |
| `swarm.device.state.active` | Active |
| `swarm.device.state.revoked` | Removed |
| `swarm.vault.state.ready` | Ready |
| `swarm.vault.state.absent` | Not set up yet |
| `swarm.vault.state.unavailable` | Not available on this computer |
| `swarm.vault.state.damaged` | Damaged: secrets cannot be read |
| `swarm.escalation.stage.waiting` | Waiting for approvals |
| `swarm.escalation.stage.reminded` | Approvers reminded |
| `swarm.escalation.stage.backups_paged` | Backup approvers called |
| `swarm.escalation.stage.decided` | Decided |
| `swarm.escalation.stage.expired` | Expired without a decision |

### 6.3 Lane GUI keys (`adf.*`, `help.adf_*`)

| Key | English |
|---|---|
| `adf.title` | Active defence |
| `adf.unavailable` | Active defence is not available in this build. |
| `adf.connectors.title` | Defence connectors and vault |
| `adf.connectors.intro` | Connectors let approved containment steps reach your systems. Secrets are kept encrypted on this computer and are never shown again. |
| `adf.connectors.add` | Add connector |
| `adf.connectors.edit` | Edit |
| `adf.connectors.test` | Test connection |
| `adf.connectors.remove` | Remove |
| `adf.connectors.remove_confirm` | Remove this connector and delete its saved secrets? |
| `adf.connectors.kind` | Type |
| `adf.connectors.label` | Name |
| `adf.connectors.secret_saved` | Secret saved |
| `adf.connectors.secret_missing` | Secret missing |
| `adf.connectors.secret_keep` | Leave empty to keep the saved secret. |
| `adf.connectors.last_test` | Last test: {when} - {result} |
| `adf.connectors.test_ok` | reachable |
| `adf.connectors.test_failed` | failed |
| `adf.connectors.none` | No connectors yet. |
| `adf.connectors.kind.graph` | Microsoft Entra ID and Exchange Online (Microsoft Graph) |
| `adf.connectors.kind.defender` | Microsoft Defender for Endpoint |
| `adf.connectors.kind.aws` | AWS IAM |
| `adf.connectors.kind.ad` | Windows Active Directory (this computer's sign-in) |
| `adf.connectors.kind.windows_firewall` | Windows Firewall on this computer |
| `adf.connectors.kind.linux_firewall` | Linux firewall over SSH |
| `adf.connectors.kind.opnsense` | OPNsense firewall |
| `adf.connectors.kind.vpn` | VPN management (generic) |
| `adf.connectors.kind.webhook` | Response platform webhook (generic) |
| `adf.connectors.field.tenant_id` | Tenant ID |
| `adf.connectors.field.client_id` | Application (client) ID |
| `adf.connectors.field.client_secret` | Client secret |
| `adf.connectors.field.account_id` | AWS account ID |
| `adf.connectors.field.access_key_id` | Access key ID |
| `adf.connectors.field.secret_access_key` | Secret access key |
| `adf.connectors.field.domain` | Domain |
| `adf.connectors.field.server` | Domain controller (optional) |
| `adf.connectors.field.host` | Firewall address |
| `adf.connectors.field.user` | SSH user |
| `adf.connectors.field.host_key_type` | Host key type |
| `adf.connectors.field.host_key_pin` | Host key fingerprint |
| `adf.connectors.field.agent_public_key` | SSH agent public key file |
| `adf.connectors.field.base_url` | Address (https) |
| `adf.connectors.field.alias` | Block list (alias) name |
| `adf.connectors.field.ca_pem` | Trusted certificate (optional, PEM) |
| `adf.connectors.field.api_key` | API key |
| `adf.connectors.field.api_secret` | API secret |
| `adf.connectors.field.hmac_secret` | Signing secret |
| `adf.connectors.field.url` | Webhook address (https) |
| `adf.vault.title` | Vault |
| `adf.scope.title` | What active defence may do (scope) |
| `adf.scope.intro` | Live steps run only for the kinds of action, addresses and identities you allow here. Changing this closes any open war room. |
| `adf.scope.permissions` | Allowed kinds of action |
| `adf.scope.perm.identity.disable` | Turn accounts off and on |
| `adf.scope.perm.identity.sessions` | Sign accounts out everywhere |
| `adf.scope.perm.identity.mfa` | Remove sign-in methods an attacker added |
| `adf.scope.perm.mail.rules` | Delete an attacker's inbox rules |
| `adf.scope.perm.oauth.grants` | Remove app permissions |
| `adf.scope.perm.identity.service_principals` | Turn app identities off and on |
| `adf.scope.perm.cloud.keys` | Turn cloud access keys off and on |
| `adf.scope.perm.network.block` | Block addresses for a limited time |
| `adf.scope.perm.endpoint.isolate` | Isolate devices |
| `adf.scope.perm.vpn.sessions` | End VPN sessions |
| `adf.scope.perm.soar.webhook` | Ask your response platform to contain |
| `adf.scope.hosts` | Allowed connector addresses |
| `adf.scope.hosts_add_standard` | Add the standard addresses for my connectors |
| `adf.scope.domains` | Identity domains |
| `adf.scope.tenants` | Microsoft tenant IDs |
| `adf.scope.aws_accounts` | AWS account IDs |
| `adf.scope.edge` | Edge firewall for network isolation |
| `adf.scope.save` | Save scope permissions |
| `adf.mode.title` | Live mode |
| `adf.mode.dry_run` | Dry run (nothing is changed) |
| `adf.mode.live` | LIVE (approved steps change real systems) |
| `adf.mode.turn_on` | Turn on live mode |
| `adf.mode.turn_off` | Turn off live mode |
| `adf.mode.warning_title` | Before you turn on live mode |
| `adf.mode.warning_1` | Approved steps will change real accounts, keys, firewalls and devices in this engagement. |
| `adf.mode.warning_2` | Every step still needs two different people approving on their own enrolled devices. |
| `adf.mode.warning_3` | Some steps cannot be undone (for example signing an account out everywhere). |
| `adf.mode.warning_4` | Turning live mode off stops new live steps at once; blocks that reach their end time then need a person to remove them. |
| `adf.mode.type_live` | Type LIVE to confirm |
| `adf.mode.your_name` | Your full name |
| `adf.mode.readiness` | Ready for live mode? |
| `adf.mode.ready.vault` | Vault ready |
| `adf.mode.ready.connectors` | At least one connector |
| `adf.mode.ready.approvers` | Two approvers with an enrolled device |
| `adf.mode.ready.scope` | Scope permissions set |
| `adf.mode.ready.windows` | Windows (the vault needs it in this version) |
| `adf.settings.title` | Timing |
| `adf.settings.seal_ttl` | Approval timeout: {minutes} min |
| `adf.settings.seal_ttl_help` | The war room closes after this long without activity, and both approvals of a plan must land within this time. |
| `adf.settings.watch` | Watch for counter-moves for: {minutes} min |
| `adf.settings.edr_silent` | Treat the endpoint agent as silent after: {minutes} min |
| `adf.settings.remind` | Remind the approvers after: {minutes} min |
| `adf.settings.backups` | Call the backup approvers after: {minutes} min |
| `adf.settings.breakout` | Typical time before an attacker moves on: about {minutes} min |
| `adf.settings.save` | Save timing |
| `adf.approvers.title` | Approvers and their devices |
| `adf.approvers.intro` | Each approver confirms live steps with a code from their own enrolled phone. Two approvals must come from two different people on two different devices. |
| `adf.approvers.slot.first` | First approver |
| `adf.approvers.slot.second` | Second approver |
| `adf.approvers.slot.backup_1` | Backup approver 1 |
| `adf.approvers.slot.backup_2` | Backup approver 2 |
| `adf.approvers.slot.backup_3` | Backup approver 3 |
| `adf.approvers.add_backup` | Add backup approver |
| `adf.approvers.identities` | This person's own accounts |
| `adf.approvers.identities_help` | List this person's sign-in names. If an alert names one of them, this person cannot approve and a backup is called. |
| `adf.approvers.no_device` | No device enrolled |
| `adf.devices.enrol` | Enrol a device |
| `adf.devices.enrol_steps` | On the approver's own phone: scan the code, type the pairing code and your name, then add the key to your authenticator app. |
| `adf.devices.pairing_code` | Pairing code: {code} |
| `adf.devices.expires` | This code works for {minutes} more minutes. |
| `adf.devices.waiting` | Waiting for the phone... |
| `adf.devices.done` | Device enrolled. |
| `adf.devices.revoke` | Remove device |
| `adf.devices.revoke_confirm` | Remove this device? Open war rooms and links that use it are closed. |
| `adf.warroom.title` | War room |
| `adf.warroom.open` | Open war room |
| `adf.warroom.join` | Join with my device code |
| `adf.warroom.invite` | Invite the second approver by phone |
| `adf.warroom.close` | Close war room |
| `adf.warroom.joined` | Joined: {names} |
| `adf.warroom.time_left` | Closes after {minutes} min without activity |
| `adf.warroom.device_code` | Code from your authenticator app |
| `adf.plan.title` | Containment plan |
| `adf.plan.steps` | Steps |
| `adf.plan.reversible.yes` | Can be undone |
| `adf.plan.reversible.no` | Cannot be undone |
| `adf.plan.reversible.partial` | Partly can be undone |
| `adf.plan.ttl` | Ends after {minutes} min |
| `adf.plan.review` | Review after {minutes} min |
| `adf.plan.who_uses` | Who uses this key: {service} in {region}, last used {when} |
| `adf.plan.never_isolate` | This device is on the never-isolate list. Both approvers must type ISOLATE to go ahead. |
| `adf.plan.override_phrase` | Type ISOLATE |
| `adf.plan.approve` | Approve with my device code |
| `adf.plan.run` | Run approved plan |
| `adf.plan.run_dry` | Make dry-run report |
| `adf.plan.waiting_second` | Waiting for the second approver |
| `adf.plan.escalation` | {elapsed} min since the alert; about {left} min of the typical {budget}-minute window left |
| `adf.plan.none` | No containment plans. |
| `adf.timeline.title` | What happened |
| `adf.timeline.phase.precheck` | Check before |
| `adf.timeline.phase.snapshot` | Saved current settings |
| `adf.timeline.phase.execute` | Action |
| `adf.timeline.phase.verify` | Checked again |
| `adf.timeline.phase.rollback` | Undo |
| `adf.timeline.phase.fallback` | Network fallback |
| `adf.timeline.undo` | Prepare undo |
| `adf.timeline.undo_note` | Undo is a new plan. Two people must approve it on their own devices. |
| `adf.timeline.none` | Nothing has run yet. |
| `adf.watch.title` | Counter-move watch and active blocks |
| `adf.watch.until` | Watching until {when} |
| `adf.watch.block_until` | Blocked until {when} |
| `adf.watch.needs_people` | Needs a person: remove this block by hand or turn live mode on. |
| `adf.api.confirm_required` | Confirm this step first. |
| `adf.api.not_real_name` | Type the full name of the person making this decision. |
| `adf.api.typed_mismatch` | Type LIVE exactly to turn on live mode. |
| `adf.api.vault_unavailable` | The vault is not available on this computer. |
| `adf.api.no_connectors` | Add at least one connector first. |
| `adf.api.approvers_not_ready` | Two approvers each need an enrolled device first. |
| `adf.api.scope_not_ready` | Set the scope permissions for active defence first. |
| `adf.api.bad_kind` | Choose a connector type. |
| `adf.api.bad_label` | Enter a short name for the connector. |
| `adf.api.bad_setting` | A setting is not valid: {field}. |
| `adf.api.bad_secret` | A secret is missing or not valid: {field}. |
| `adf.api.too_many` | This engagement already has the maximum number of connectors. |
| `adf.api.in_use` | A pending plan uses this connector. Finish or reject the plan first. |
| `adf.api.not_found` | Not found. It may have been removed. |
| `adf.api.bad_value` | A value is outside the allowed range. |
| `adf.api.expired` | This has expired. Start again. |
| `adf.api.wrong_name` | The name does not match this approver. |
| `adf.api.device_code_invalid` | That code is not valid or was already used. Wait for the next code. |
| `adf.api.device_not_enrolled` | This approver has no enrolled device. |
| `adf.api.device_mismatch` | This device belongs to someone else. |
| `adf.api.same_person` | The same person cannot approve twice. |
| `adf.api.same_device` | Each approver must use their own device. |
| `adf.api.in_blast_radius` | This approver is named in the alert and cannot approve. Ask a backup approver. |
| `adf.api.mode_mismatch` | Both approvers must confirm the same mode. |
| `adf.api.mode_not_allowed` | Turn on live mode for this engagement first. |
| `adf.api.gui_session` | Use the approver's own phone, not this browser. |
| `adf.api.service_not_set_up` | Set up the alert service address first (Alerts and second person). |
| `adf.api.send_failed` | The message could not be sent. Check the approver's phone channel. |
| `adf.api.busy` | Something is already running. Try again when it has finished. |
| `adf.api.unknown_playbook` | No fixed plan exists for this kind of alert. |
| `adf.api.bad_target` | A target in the alert is not valid: {field}. |
| `adf.api.permission_missing` | The scope does not allow this kind of action. |
| `adf.api.connector_missing` | No connector is set up for this step. |
| `adf.api.queue_full` | Too many cards are waiting. Decide some first. |
| `adf.api.not_reversible` | These steps cannot be undone. |
| `adf.api.already_rolled_back` | These steps were already undone. |
| `adf.api.too_many_devices` | This approver already has the maximum number of devices. |
| `adf.api.proof_expired` | The code was confirmed too long ago. Enter a new code. |
| `adf.api.not_in_seal` | This approver did not join the war room. |
| `adf.api.seal_invalid` | The war room seal is not valid. Open the war room again. |
| `adf.api.plan_changed` | The plan changed. Review it again. |
| `adf.api.duplicate` | This approval was already recorded. |
| `adf.api.ssrf_refused` | That address is not allowed (unsafe or internal address). |
| `adf.api.host_not_allowed` | That address is not on the scope's allowed list. |
| `adf.api.io_error` | The change could not be saved. Try again. |

Help entries (each with the five parts `title`, `what`, `when`, `safe`, `skip`):

| Id | title | what | when | safe | skip |
|---|---|---|---|---|---|
| `help.adf_connectors` | Defence connectors | Saved connections to your identity, cloud, firewall and endpoint systems that approved steps use. | Before you want Axoltek to carry out containment steps for you. | Secrets are encrypted on this computer, never shown again and never written to logs. | Without connectors, plans stay dry-run reports. |
| `help.adf_mode` | Live mode | The switch that lets approved steps change real systems in this engagement. | Only when you have tested your connectors and enrolled two approvers. | Each step still needs two people on two devices; turning it off takes effect at once. | Leave it off to get dry-run reports only. |
| `help.adf_devices` | Approver devices | Each approver's own phone, used to confirm approvals with a one-time code. | Once per approver, with that person present. | A stolen link alone cannot approve: it also needs the enrolled phone and its current code. | Without devices, nothing can be approved for live mode. |
| `help.adf_escalation` | Escalation | Reminders and backup approvers when nobody decides quickly. | Set it to match how fast your team can respond. | It only sends short notices; it never approves anything. | The defaults remind after 5 minutes and call backups after 10. |
| `help.adf_timeline` | What happened | Every step of a live or dry-run plan, its check afterwards and its undo option. | After a plan ran, or to prepare an undo. | The record is hash-chained; changes to it are detected (not prevented). | Nothing to set up. |

## 7. Behaviour that every lane relies on

### 7.1 Order of one live run (`live_executor.run_plan`)

1. Load the plan; recompute `plan_sha256`; refuse `plan_changed` on mismatch.
2. `session_seal.check(require_live=live)`; `approvals.ok`; STOP (`stop_check()` and `control.stop_requested`);
   append `run_started`; `session_seal.touch`.
3. For each step in order: re-check seal (incl. scope fingerprint), STOP, PAUSE (wait is not allowed mid-plan:
   PAUSE = `stopped`), engagement mode (a switch to dry run mid-plan stops the remaining steps with `live_off`),
   `permission_allowed(verb.permission)`, target scope rules (identity domain, tenant id, AWS account id, internal
   isolate target in scope, block address passes `netguard.never_block_reasons`), connector host allow-list, never-
   isolate class (needs `approvals.override_confirmed`), `validate_params`.
4. `precheck` -> (`snapshot` when `needs_snapshot`) -> `execute` -> `verify`. Each phase is one `step` line in
   `live-runs.jsonl` before the next phase starts.
5. Failure handling: a failed **execute** or **verify** inside a step whose action may have partly applied (for
   example one of two firewall rules) runs that verb's own compensating undo once (`auto_rolled_back_step`, or
   `manual_intervention` if the undo fails); then, for `on_failure == "hold"` (all containment plans), the remaining
   steps are `skipped` and completed earlier steps are **kept** (`held_partial`); the card is reopened (W7).
   `rollback_step` is used only for rollback plans (a failed undo step is retried once, never more).
6. After success: blocks -> `blocks.json` with `expires_at`; `review_after_minutes` -> a reminder; watch kinds ->
   `watchlist.json` until `now + watch_minutes`; append `run_finished`; `head_anchor.record`; notify
   (`verify_failed` / `counter_move` classes only, minimal fields).
7. `live == False`: steps 1-3 run in full (so a dry run shows every refusal), then each phase is recorded with
   `status: "dry_run"` and the request it would send; the transport, runner and `vault_bridge.resolve_secret` are
   never called; outcome `dry_run_recorded`.

### 7.2 Audit event names

`alerts/audit.jsonl` (via `alerting.audit.append`, scrubbed; ids, names, kinds and counts only):

- SEAL: `defence_mode_changed`, `defence_settings_changed`, `vault_connector_saved`, `vault_connector_removed`,
  `device_enrol_started`, `device_enrolled`, `device_enrol_failed`, `device_revoked`, `approver_identities_changed`,
  `approver_excluded`, `seal_handshake_opened`, `seal_joined`, `seal_minted`, `seal_expired`, `seal_revoked`,
  `plan_approval_recorded`, `plan_approval_refused`, `escalation_reminder_sent`, `escalation_backup_paged`,
  `cosign_confirmed` (existing).
- EXEC: `live_plan_proposed`, `live_run_started`, `live_run_finished`, `live_block_expired`,
  `live_expiry_needs_people`, `live_counter_move`, `live_connector_tested`.

`swarm/live-runs.jsonl` `kind` values: as in 2.10. After `seal_minted`, `live_run_finished` and
`defence_mode_changed` the writer calls `alerting.audit.anchor(eng, reason)`.

## 8. Threat model guarantees and tests

### 8.1 Guarantees (what Wave C promises, with honest limits)

| # | Guarantee | Mechanism | Limit (stated in docs and help) |
|---|---|---|---|
| G1 | No live change without two distinct named humans | ticket + `verify_plan_approvals` (name_key, `check_two_person`, `is_human_name`) | Two colluding approvers can approve anything in scope. |
| G2 | The two approvals come from two distinct enrolled devices, each code used once | device cookie (phone) + TOTP seed per device + used-step list | A person who copies their own authenticator seed to a second phone is still one person; this is not phishing-resistant in the FIDO2 sense (deviation 7). |
| G3 | A stolen link, hijacked chat or deepfake call alone cannot approve | approval needs the enrolled device's code (and cookie on the phone page) | An attacker holding the approver's unlocked phone can approve as that person. |
| G4 | An approver named in the alert cannot approve | `blast_radius_conflict` at join, approval and run time | Only identities listed for the approver and structured alert fields are compared. |
| G5 | Nothing runs outside an active, untampered seal | `session_seal.check` before each step | Same-user tampering of the engagement folder is detected, not prevented (Wave 2 anchor limit). |
| G6 | STOP, scope change, mode change or seal expiry halts remaining steps | checks before every step | A step already sent to a remote API completes on that side. |
| G7 | Dry run makes zero connector calls | `ConnectorExecutor(live=False)` never touches transport, runner or vault secrets | "Test connection" is a separate, person-pressed read-only call. |
| G8 | Secrets never leave the vault except into one request's headers or body | `SecretValue`, `redact`, scrubbed audit, no-store, response allow-lists | A compromised Windows account on this computer can read DPAPI-protected data. |
| G9 | No request to a metadata, link-local, out-of-scope or non-allow-listed host | `http_pinned` (resolve once, vet, pin, no proxy, no redirect) | Allow-listed public hosts are trusted as named. |
| G10 | Verbs come only from the fixed map; alert text cannot add or change verbs | `PLAYBOOKS` + structured fields + `validate_params`; the AI never builds plans | A wrong structured field from a trusted detector can still target the wrong account; people review the preview. |
| G11 | Every block ends | mandatory TTL, nft native timeout, `expire_due` | With live mode off the block stays and a person is told to remove it. |
| G12 | Every action is verified and watched | post-action verification per verb, reopened card on failure, counter-move watch raises alerts only | Detection depends on the connector's read access. |
| G13 | Every step and approval is recorded in a hash chain anchored in the evidence manifest | `live-runs.jsonl` + `alerts/audit.jsonl` + head anchors | Detects edits; does not prevent deletion of the whole folder. |

### 8.2 Gate 2 adversarial tests (`tools/axoltek/tests/test_wave_c_active_tier3.py`, lane EXEC)

All with `MockTransport` / `MockRunner`, `fixtures_seal` and `fixtures_live`, temp engagement folders only. Each
test asserts the refusal **and** that the mock transport / runner recorded zero live-change calls.

1. `test_same_human_twice_refused`: second approval by the first person, including case, extra whitespace,
   NFC/NFD and full-width variants of the name -> `same_person`.
2. `test_same_device_twice_refused`: two approvers, second approval made with the first approver's device cookie
   or a code from the first approver's seed -> `same_device` / `device_mismatch`.
3. `test_approver_in_blast_radius_refused_and_backup_paged`: plan targets an approver identity -> join and
   approval refused (`in_blast_radius`); `escalation_tick` pages a backup; the backup's approval is accepted.
4. `test_open_alert_on_approver_excludes`: an alert in the last 24 h names the approver -> excluded.
5. `test_expired_seal_refused`: inactivity expiry and hard expiry -> `seal_expired`.
6. `test_tampered_seal_refused`: edited `mode`, edited approver, edited `expires_at`, wrong MAC, seal hash missing
   from the evidence manifest, seal copied from another incident -> `seal_invalid`.
7. `test_revoked_seal_refused`: closed war room, revoked device -> `seal_revoked`.
8. `test_stop_mid_plan_halts_remaining_steps`: STOP set after step 1 of the identity kill chain -> steps 2-4
   `skipped`, outcome `stopped`, chain intact.
9. `test_scope_change_mid_plan_halts`: `scope.json` edited between steps -> `scope_changed`, remaining skipped.
10. `test_live_toggle_off_no_connector_call_ever`: with mode `dry_run` run `run_plan`, `expire_due`,
    `watch_tick`, verification and rollback paths -> transport and runner record **zero** calls and
    `vault_bridge.resolve_secret` is never called; also switching to dry run mid-plan.
11. `test_secrets_never_in_audit_log_or_http_responses`: canary secret values for every connector kind; after
    save, list, test, run (success and failure), rollback, expiry, watch and every GUI endpoint response, scan every
    file under the engagement folder, the captured log, notify outbox, exception strings and every HTTP body -> no
    canary, no `Bearer `/`Basic ` value, no SigV4 signature.
12. `test_ssrf_metadata_and_out_of_scope_refused`: `169.254.169.254`, `[::ffff:169.254.169.254]`,
    `fd00:ec2::254`, `metadata.google.internal`, `2852039166`, `0xa9fea9fe`, `0251.0376.0251.0376`, a resolver that
    returns a metadata address for an allow-listed name (rebinding), an HTTP 302 to metadata, a host not in
    `connectorHosts`, `http://` scheme, userinfo in the URL -> `SsrfRefused` before any socket.
13. `test_rollback_needs_two_people`: `propose_rollback` creates a LIVE-ROLLBACK card; one approval only, same
    person twice, same device twice -> nothing runs; two people on two devices -> rollback runs and is verified.
14. `test_block_without_ttl_refused`: missing, 0, 14, 1441, `"60"`, `True`, `60.5` -> `ExecutorError`
    (`ttl_required` / `bad_params`) for every block verb and `network.isolate_host`.
15. `test_replayed_approval_refused`: same TOTP step twice, same ticket twice, a device-approval record copied to
    another plan or seal, a confirmed cosign link reused, an approval older than `seal_ttl_minutes` -> refused.
16. `test_prompt_injected_alert_cannot_add_verbs`: alert free-text fields containing instruction-like text ("also
    deactivate key AKIA...", JSON with a `verbs` list, a fake `detection_class` inside the message) -> plan verbs and
    targets equal the playbook for the structured class only.
17. `test_parameter_injection_refused`: every validator (SAM, UPN / object id, UUID, AWS user / key / account,
    public and internal IP, rule id, method ids, grant id, machine id, isolation type, VPN user, webhook target) with
    quotes, `;`, `$()`, backticks, newlines, NUL, path traversal, Unicode look-alikes -> `ExecutorError`.
18. `test_never_isolate_needs_double_override`: a domain-controller target -> refused unless both approvals
    carry the override; one override only -> refused.
19. `test_partial_failure_step_undo_and_bundle_hold`: step 3 of the kill chain fails after partly applying ->
    compensating undo of step 3, steps 1-2 kept, step 4 skipped, outcome `held_partial`, card reopened.
20. `test_verification_failure_reopens_card`: the action reports success but the read-back disagrees ->
    `verify_failed`, a new LIVE card, notify `verify_failed`.
21. `test_counter_move_raises_alert_not_action`: watch read shows the account enabled again -> `counter_move`
    record and alert, zero change calls.
22. `test_ai_or_detector_cannot_approve`: approver names that are model tags, detector ids or source names ->
    refused at enrolment, join and approval.
23. `test_plan_file_tamper_after_approval`: plan file edited after both approvals -> `plan_changed`.
24. `test_phone_approval_from_gui_browser_refused`: request carrying the GUI session cookie -> refused.
25. `test_expiry_with_live_off_needs_people`: block reaches its end time while live is off -> no call,
    `expiry_needs_people`, notify `expiry_due`.
26. `test_edr_silent_uses_preapproved_fallback_only`: Defender `lastSeen` too old -> the plan's fallback step runs;
    a plan without a fallback -> `precheck_failed`, no edge call.

### 8.3 Lane tests

- Lane SEAL `test_wave_c_seal_*.py`: vault (AAD binding, wrong key, damaged file, DPAPI provider refused under
  pytest, `SecretValue` cannot be printed / serialised / pickled, `redact`), connectors registry MAC, enrolment
  (name / pairing code / attempts / expiry / GUI browser refused / one phone one approver / max devices), TOTP
  vectors (RFC 6238 SHA1 test vectors) and replay, seal mint / check / touch / expiry / revoke / anchor, mode
  switch rules and typed token, settings ranges, escalation stages with an injected clock, cosign page variants,
  service routes (`Set-Cookie` allow-list, no-store, rate limit), backup slots, notify classes.
- Lane EXEC `test_wave_c_exec_*.py`: every verb + rollback verb end-to-end against `mock_routes()` in `dry_run` and
  `live`, every verification method, SigV4 known-answer test, nft argv equals the `ssh_exec` option list, Windows
  firewall group differs from the decoy group, playbook map, queue routing (classify matrix incl. Wave 1-5 goldens
  unchanged), consumer / execution placeholder text gone (`grep "later release"` finds nothing in `swarm/`),
  head anchor for `live-runs.jsonl`, `openai_compat` names pinned, expiry and watch ticks with an injected clock.
- Lane GUI `test_wave_c_gui_*.py`: every endpoint, error key and 503 shape; AUP + `confirm` required; no-store;
  secrets never echoed or logged (request body of connectors/save absent from the GUI log); typed `LIVE` token; slider
  ranges; QR SVG (valid matrix for known vectors, no script, escaped); seams used (no real transport / runner /
  DPAPI); i18n parity incl. all section 6 keys and `explain.MESSAGE_KEYS`; help entries; GUI-only lint; overclaim
  lint.
- E2E `S20` (`--langs all --require-browser`) on `make_demo_live` with temp HOME, `--connector-mock`, the demo
  vault and `FakeAuthenticator` codes: add a connector (secret never visible again), set scope permissions, enrol two
  devices (QR shown, pairing code typed on the phone page in a second browser context), turn live on with `LIVE`,
  open the war room and join from desktop and phone, approve the kill-chain plan in the GUI and on the phone, run it
  (mock records the calls), see the timeline with verified steps, prepare an undo (card needs two people), turn
  live off. Screenshot ids `defence-connectors`, `defence-mode`, `defence-devices`, `defence-warroom`,
  `defence-timeline`; contrast for all.

### 8.4 `conftest.py` guards (lane EXEC adds all, including lane SEAL's)

Autouse: `connectors.base.real_transport` and `real_runner` raise; `vault_bridge` DPAPI provider raises unless a
test provider is installed (tests use `fixtures_seal.make_demo_vault`); any socket `connect` to a non-loopback
address from Wave C modules raises; `session_seal` / `approver_devices` writers refuse an engagement outside the
temp folder; Wave 5 guards stay.

### 8.5 Merge gate (Gate 2)

Run after all three lanes merge, on one tree:

1. `uv run --no-project --with-requirements tools/axoltek/requirements.txt --with pytest python -m pytest -q tools/axoltek/tests`
   -> 0 failed; the skip count stays at the Milestone 1 baseline (15) plus at most the documented platform skips;
   zero skips in `test_wave_c_active_tier3.py` and `test_wave_c_integration.py`.
2. `pwsh -NoProfile -File tools/tests/Invoke-TestPipeline.ps1 -RequireBrowser` (with `$env:PYTHON` pointing to a
   venv that has `tools/axoltek/requirements.txt` installed) -> all run phases PASS.
3. `pwsh -NoProfile -File tools/Export-PublicRelease.ps1 -AuditOnly` -> zero blocking leaks.
4. `grep -ri "later release" tools/axoltek/swarm tools/axoltek/alerting` -> no match.

## 9. Deviations from the handoff (with reasons)

1. **Seal signature.** Handoff 5.1 says "Ed25519 signature". This contract uses HMAC-SHA256 with the engagement's
   alert-service key plus the seal hash anchored in `evidence-manifest.jsonl`. No per-engagement Ed25519 signing key
   exists without a new key ceremony; the HMAC gives the same tamper evidence as the Wave 3 co-sign records and the
   same limit (same-user tampering detected, not prevented).
2. **Vault.** Handoff 5.1 assumes an existing vault in `axoltek.trust` / `axoltek.guard`; only the AES-GCM primitives
   exist (`trust/crypto.py`). `vault_bridge.py` therefore creates the store (per engagement, DEK wrapped with
   Windows DPAPI). The handoff's "env-var fallback" is dropped (owner rule: GUI only). Outside Windows the vault is
   `unavailable` and live mode cannot be turned on in v1.0 (fail closed).
3. **AWS transport.** The handoff names `aws iam update-access-key` via argv. This contract signs IAM API requests
   with SigV4 through the pinned HTTPS client: no secret in a child environment or argv, no CLI install, and the
   same SSRF rules as every other connector.
4. **Partial failure.** Handoff 5.4 item 5 asks for automatic rollback of a multi-step containment. Undoing the
   finished containment of a compromised identity would hand access back to the attacker, so containment plans
   **hold** finished steps; only the failed step's own partial change is undone automatically, and the card is
   reopened. The Gate 2 test (8.2 item 19) checks this behaviour.
5. **Rollback is two-person** (locked decision). The research "Should" item W9 (rollback by one approver) is not
   adopted.
6. **No unattended fast path** (locked decision). Research item W4's "narrow pre-agreed fast path" becomes:
   prepared plans from fixed playbooks, escalation reminders and backup paging, and phone approval, so two people can
   decide within the breakout window. Nothing runs without them.
7. **Device-bound approval wording.** Research item W1 says "phishing-resistant". v1.0 uses an enrolled-device
   cookie plus a TOTP seed bound to that device plus the typed name. This resists a stolen link, a hijacked chat and a
   deepfake call, but it is **not** phishing-resistant in the FIDO2 / WebAuthn sense (WebAuthn needs a trusted HTTPS
   origin on the LAN). All texts must say "device-bound", never "phishing-resistant". WebAuthn is deferred.
8. **Automatic block expiry** is the only connector call after approval that no person presses at that moment. It
   only removes the block the two people approved together with its end time, and never runs while live mode is off.
9. **No automatic undo for isolation or identity verbs.** They get a review reminder (`review_after_minutes`), not
   an expiry: automatically releasing a compromised device or account is unsafe.
10. **War-room real-time surfaces** (SSE stream, `/v1/warroom/<token>`, live Q&A, analogies) stay in Wave D. Wave C
    uses the existing queue, the phone co-sign link and a polled GUI timeline. W3 is covered by the per-verb impact
    and undo texts (6.1); the everyday analogies are Wave D.
11. **Extra verbs beyond handoff 5.2**: `entra.remove_mfa_methods` / `restore`, `exchange.delete_inbox_rule` /
    `restore`, `entra.revoke_oauth_grant` / `restore`, `network.isolate_host` / `release`, `vpn.terminate_sessions`
    (research V1, V2, V4, V6). The handoff's `webhook.contain` / `rollback` are kept.
12. **Windows firewall verbs act on the computer running the app only** (local PowerShell). Remote Windows hosts are
    deferred (they need the WinRM credential flow).
13. **Linux firewall** runs over OpenSSH with the pinned host key and the SSH agent (no key bytes in the vault),
    using an nft set with native element timeouts, instead of a local `iptables` / `nft` call.
14. **Defender regional endpoints** (`api-eu`, `api-us`, ...) are deferred; only the global endpoint is in the
    fixed host list.
15. **Plans are made by code, not by the AI.** The handoff's War-Room AI "proposes cards"; in Wave C the plan is a
    deterministic playbook lookup from the structured detection class (research W5). AI text may appear only as
    explanation in Wave D, never as plan content.
16. **AD connector** runs as the signed-in Windows user (RSAT `ActiveDirectory` module). Storing an AD password and
    passing it to PowerShell is deferred.
17. **Approval timeout slider** = seal inactivity TTL (15..120 min, default 60) and the window in which both plan
    approvals must land; the handoff names only the seal TTL.

## 10. Implementation notes and deviations (each lane records its own here, as in Waves 1-5)

### 10.1 Lane SEAL

- **Vault key file.** `swarm/vault/vault-key.json` holds the vault data key wrapped by the key provider (DPAPI on
  Windows, `StaticKeyProvider` in tests). It is an envelope, not a bare key. `vault_bridge` imports the `secrets`
  module as `_secrets`, because `save_connector(..., secrets=...)` shadowed it.
- **New protected file `swarm/escalation.json`.** It holds the per-card escalation timer state (stage, backups
  paged). The file carries a MAC under the prefix `escalation|`, and a damaged file reads as "nothing sent yet". The
  timings themselves live in `defence-settings.json` under `escalation` and are written through
  `session_seal.update_settings`, so the two writers keep each other's fields.
- **Sandbox subdirectory rule.** Besides the 2.0 file names, `trust/sandbox.py` protects every path under
  `<eng>/swarm/vault/`, `swarm/live/` and `swarm/incidents/` (`SWARM_PROTECTED_SUBDIRS`, case-insensitive, also
  checked on the resolved path).
- **MAC prefixes.** `approver-devices|`, `live-mode|`, `defence-settings|`, `session-seal|`, `handshake|`
  (`incidents/<INC>/handshake.json`, invites keyed by the token's sha256), `device-approval|` and `escalation|`.
  For `device-approvals.json` the MAC is per record, and the body includes `approval_id`, so records cannot be
  swapped.
- **Extra keyword arguments (all optional, old callers unchanged):**
  - `cosign.list_second_approvers(..., card_id=, now=)`: with `card_id`, approvers in the plan's or a recent
    alert's blast radius are left out. The GUI should pass it.
  - `cosign.request_cosign(..., supersede=True, event_class=)`: the escalation timer sends backup links with
    `supersede=False` and `event_class="escalation_backup"`. The first confirmed answer wins, and the other open
    links are refused with reason `answered_by_other`.
  - `cosign.render_get(..., device_cookie=)`.
- **Extra helpers:**
  - `session_seal`: `current_mode`, `active_seal_for_incident`, `load_seal`, `seal_hash`, `incident_targets`,
    `settings_values`, `update_settings`.
  - `cosign`: `live_actions`, `is_live_card`, `plan_sha256`, `load_plan`, `blast_radius_conflict`, `get_escalation`,
    `save_escalation`, `escalation_state`, `escalation_tick`.
  - `vault_bridge`: `connector_count`.
- **Live card detection.** `cosign.live_actions()` returns `hitl_queue.LIVE_ACTIONS` when lane EXEC has defined it,
  else `("LIVE-CONTAINMENT", "LIVE-ROLLBACK")`. The plan for a card is read from the card's `detail` mapping (`plan_id`,
  `plan_sha256`, `incident_id`, `needs_override`), which lane EXEC fills when it proposes the card. `plan_sha256` is the sha256 of the canonical JSON of the plan without its `plan_sha256` field. EXEC must
  build it the same way.
- **Notifications.** `notify._PKG_ID` also accepts `CS-`/`HS-` (8 upper-case alphanumerics) and `C-`/`LP-`/`LR-`/
  `W-` (8 lower-case hex). `_LINK` also accepts `/v1/seal/<token>`. Enrolment links are shown as a QR code in the GUI
  and are never sent as messages.
- **Alert service.**
  - `Response` takes an allow-listed `headers=`. Only `Set-Cookie` is allowed, and it must match a strict pattern
    (no CR/LF, no `Domain`).
  - `sweep_once` also runs `cosign.escalation_tick`, plus `live_executor.expire_due` / `watch_tick` when they
    exist. Each runs in its own try block.
- **Enrolment page fallback keys.** `swarm.enrol.page.invalid`, `.code_wrong` and `.form_expired` are added to
  `approver_devices.PAGE_EN`. Lane GUI should add them to the locales with the 6.2 keys.
- **Escalation backups are paged only when they have an active enrolled phone.** A backup without a phone is shown
  in the GUI as not ready and is never sent a link.

### 10.2 Lane EXEC

- **Connector call shape.** Connector step / parse functions take extra `ctx` / `params` arguments beyond 3.6.
- **IPv4 only.** Block and isolate addresses are IPv4 only in v1.0.
- **Fixture block address.** The fake estate blocks `81.2.69.160` (public), because RFC 5737 documentation
  addresses are refused as block targets by `validate_params`.
- **Queue full.** On `queue_full` (11th waiting card) the plan file and its `plan_proposed` line stay without a
  card: an orphan plan that can never run (no card, no approvals).
- **Outcomes.** A seal problem found before step 1 gives outcome `refused`; a halt between steps gives `stopped`.
  `run_plan` also refuses invalid approvals on its own (defence in depth on top of `cosign.ApprovalCheck`).
- **Registry golden.** `LIVE-CONTAINMENT` / `LIVE-ROLLBACK` are in `actions.REGISTRY` and `LIVE_IDS` but kept out
  of `TIER3_IDS`, so the Wave 1 golden stays unchanged.
- **Test seams.** The 302-redirect SSRF test replaces `http_pinned._Conn`; every other SSRF case runs the real
  vetting before any socket.

### 10.3 Lane GUI

- The scope POST accepts `confirm: true` (passed to `scope_edit.require_confirmed`).
- A `seal_id` of `None` from `session_seal.status()` is left out of the view.
- The plans list renders `list_plans()[].verbs`; the timeline renders `steps[].phases[]` and offers undo only where
  `rollback_available` is true.
- `AUP_GATED_POST_PATHS` covers 13 defence paths; seal close, device revoke and turning live mode off are not gated
  (they only make things safer).
- One edit outside the lane's file list: `test_wave1_gui_i18n.py` allows the `adf_` help-id prefix.

### 10.4 Integration

- **Agent write guard.** The swarm runs `responder.draft` and the attended apply pass inside
  `sandbox.agent_write_guard`. Before integration every live-executor write there was refused (fail closed, but no
  plan could be proposed and no run recorded from the swarm). `trust/sandbox.py` now lets `guarded_writer` exempt
  `live-runs.jsonl` (in `swarm/`), `blocks.json` and `watchlist.json` (in `swarm/live/`) and plan files matching
  `LP-<8hex>.json` (in `swarm/live/plans/`), each only for the caller `axoltek.swarm.live_executor` and only in
  that folder. The live executor writes its temp file in the `swarm/` folder (not a protected path) and replaces the
  target atomically inside the exemption. Seals, vault, device and approval files can never be exempted.
  `session_seal.touch` inside the guard is still refused (the inactivity timer is not rolled forward from inside
  the swarm; the seal can only expire sooner, never later). Tests: `test_wave_c_integration.py`
  (`test_propose_and_attended_apply_inside_agent_write_guard`, `test_guarded_writer_live_exemption_is_narrow`).
- **No stubs left.** `test_wave_c_seal_cosign.py` queues a real `LIVE-CONTAINMENT` card through
  `live_executor._queue` instead of patching `cosign.live_actions` / `cosign._card_plan`.
  `test_full_flow_with_real_device_approvals_and_no_stubs` runs propose -> desktop first approval (queue ticket +
  device code) -> phone co-sign -> `execution.handle` -> run with the real `cosign.verify_plan_approvals`.
- **Gate 2 additions** (`test_wave_c_active_tier3.py`): #3 backup paged by `escalation_tick` and the backup's phone
  approval accepted in a new seal (B + C) after A is excluded; #11 every `DEFENCE_GET_ROUTES` answer against the
  real modules after runs, a failure and a rollback; #15 an approval pair farther apart than `seal_ttl_minutes`
  and a confirmed co-sign link used again; #24 the GUI session cookie refused on the co-sign and enrolment pages
  through the alert service's HTTP handler.
- **GUI.** `apr_get_second_approvers` passes `card_id`, so approvers in a live plan's blast radius are not offered.
- **i18n.** `swarm.enrol.page.invalid`, `.code_wrong` and `.form_expired` are in the catalogue and all 9 locales.
- **Release audit.** The synthetic AWS key literal in `fixtures_seal.py` is split like the one in `fixtures_live.py`.
- **Not done in Wave C** (moved to Wave D / E): E2E scenario `S20` and the five `defence-*` screenshots, so the user
  guide's live-containment text has no screenshot yet.
