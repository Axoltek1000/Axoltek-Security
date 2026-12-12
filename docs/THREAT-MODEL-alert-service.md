<!-- SPDX-License-Identifier: Apache-2.0 -->
# Threat model: alert intake service, approval push and decoy auto-response (Wave 4 slice)

Status: design approved by the maintainer on 2026-11-18. This is an **addition**. Nothing that exists
today is removed, renamed or reordered: `response/containment.py`, `response/governance.py`,
`deception/register.py` and `safety/never_touch.py` keep their current behaviour and are reused.

## 1. What is being added

| # | Component | Summary |
|---|-----------|---------|
| A | **Alert intake service** (`python -m axoltek.alerting serve`) | Own stdlib `http.server` (no framework). Binds `127.0.0.1` by default; a LAN bind needs an explicit `--bind` plus config opt-in. Receives honeytoken/deception alerts, SIEM webhooks and Axoltek handheld device events. |
| B | **Containment package + approval push** | On a qualifying alert, builds a containment package through the existing `containment.evaluate_request` / `render_runbook` path and notifies two approvers (ntfy self-hosted or ntfy.sh, Teams/Slack incoming webhook, SMTP email, generic webhook). Approval is by single-use, per-approver links. Containment still needs two distinct humans, expires after 4 h, refuses never-touch assets and is never triggered by LLM output. |
| C | **Decoy auto-response (narrow exception)** | When a **registered, active** decoy (`deception/register.py`, status `deployed` or `verified`, not expired) is used: disable that decoy credential/account and block the source IP for **1 hour**, automatically. Opt-in per engagement, reversible, logged, expiry enforced by code with verified removal. |

Data flow: `source -> intake (auth, parse, dedupe, rate limit) -> classifier -> {decoy auto-response | containment proposal} -> notifier -> approver link -> governance gates -> executor (dry-run by default) -> audit log -> evidence manifest`.

## 2. Decision record

* **Requirement row 19 (two-person containment) still holds for every real asset.** Nothing in this
  slice lets one person, one signal, an automated rule or an LLM contain a real host, user or service.
* **The decoy exception is a documented, maintainer-approved carve-out (2026-11-18).** Rationale: no
  legitimate person ever uses a decoy, the action only touches the decoy itself plus a time-boxed
  block, and both are reversible. It is off unless the engagement opts in
  (`scope.alerting.decoyAutoResponse.enabled: true`, set by a named person and recorded).
* The carve-out is narrow on purpose: it applies only to the decoy object that fired and to an
  external source IP. Anything else (internal source, protected range, unregistered/expired decoy,
  missing opt-in) falls back to the normal two-person proposal.
* No LLM is in the decision path. A local model may later draft human-readable summaries, but its
  output is never an input to classification, package building, approval or execution.

## 3. Trust boundaries

1. Network -> intake listener (untrusted bytes).
2. Intake -> engagement files (scope, deception register, approvals, evidence manifest).
3. Service -> third-party notification channels (ntfy.sh, Teams/Slack, mail relay): treated as
   **untrusted for confidentiality**.
4. Approver phone/browser -> approval endpoint (untrusted until the token, binding and typed name check).
5. Service -> executor -> firewall / identity provider (high-impact side effects).

## 4. STRIDE

### Spoofing
| Threat | Mitigation |
|--------|-----------|
| Forged alert posted to the intake (fake "decoy used" to trigger a block) | Per-source shared secret; HMAC-SHA256 over `timestamp + "." + nonce + "." + raw body`, compared with `hmac.compare_digest`. Unsigned or unknown-source requests are rejected (401) and logged. Secrets live outside the repo (env / engagement secrets file), min 32 bytes. Canary-token callbacks that cannot sign are accepted only on their own path and only if the token id matches a registered decoy. |
| Replay of a captured genuine alert | Timestamp window of +/- 300 s; nonce cache (bounded, TTL >= window) rejects duplicates; event id dedupe. |
| Spoofed source IP (attacker makes us block a partner, gateway, DNS or DC) | Source IP is taken from the TCP peer. `X-Forwarded-For` / `Forwarded` / `X-Real-IP` are ignored unless the peer is in the configured `trusted_proxies` list; then only the right-most untrusted hop is used. For alerts relayed by a SIEM, the attacker IP is taken from the signed body, never from headers. Every candidate IP passes the **never-block deny-list** (section 5) before any auto-block. |
| Forged approver | Approval link token is per approver, bound to approver id + package hash; the approver must also type their name (the confirmation page does not show it), matched with `governance.same_person` against the named approver. Each approver must have their own notification channel and destination: `config.validate` reports two approvers that share a channel name or resolve to the same destination (ntfy url+topic, webhook url/urlEnv, SMTP recipient), and `serve` refuses to start (exit 2) on any such two-person problem, because one person holding a shared destination would receive both links. `governance.check_two_person` enforces two distinct people; LLM / detector identities are refused (`llm_origin`, `is_detector_source`). |
| Fake handheld device | Device events need the device's own HMAC key (paired once, stored on the host); unpaired devices are rejected. |

### Tampering
| Threat | Mitigation |
|--------|-----------|
| Package changed between notification and approval | Approval is bound to the SHA-256 of the canonical package JSON; any change voids existing approvals. |
| Audit log edited after the fact | Append-only JSONL, each record carries `prev_hash`; chain head is appended to the engagement evidence manifest. A broken chain is reported by `verify`. The tail read + append (and anchoring) run under an OS-level exclusive file lock (`alerting/locking.py`: `msvcrt.locking` / `fcntl.flock`), so `serve` and concurrent CLI commands cannot fork the chain. |
| Lost update of service state across processes (`serve` + CLI `sweep` / `confirm-removal` / `provision-device` / GUI) | Every load-modify-save of `blocks.json`, approval packages and `tokens.json` runs under the same cross-process lock. A block is reserved (`applying`) before the firewall command runs; `sweep` snapshots due blocks, runs the slow unblock + read-back without the lock, then merges results by block id into a fresh load, so no block created meanwhile can be lost (and become permanent). |
| Register / scope edited by the service | The service writes only to its own state files, the audit log and the decoy entry `history` / status via `register.py` functions. It never edits scope or never-touch config. |

### Repudiation
Every received event (accepted or rejected), classification, notification, approval click,
execution, dry-run, reversal and expiry check is logged with UTC time, actor, package hash and
outcome in the hash-chained log. Decoy auto-actions record the decoy id, source IP, rule version and
the scheduled + verified removal.

### Information disclosure
| Threat | Mitigation |
|--------|-----------|
| Notification channels leak incident data (ntfy.sh topics are public by name; Teams/Slack/email are third-party) | Messages carry **minimal data**: engagement short id, severity, event class, package id and a link. No secrets, credentials, decoy values, hostnames, user names, raw payloads or IPs in the message body. ntfy topics are long random strings; self-hosted ntfy with auth is recommended. |
| Approval link captured (mail scanner, chat preview, shoulder-surf) | Links are single-use, per-approver, bound to approver + package hash, expire with the package (max 4 h, default shorter for links). GET only shows a confirmation page; the decision needs a POST with typed name and a CSRF token, so link-preview bots cannot approve. Guidance: expose the approval endpoint on LAN/VPN only. |
| Secrets in logs | HMAC secrets, link tokens and decoy secret values are never logged; logs store token hashes only. |
| Error leakage | Generic error bodies; detail goes to the local log. |

### Denial of service
| Threat | Mitigation |
|--------|-----------|
| Alert flood exhausts CPU/disk or buries real alerts | Body size cap (64 KiB), per-source and global token-bucket rate limits, bounded in-memory queue (overflow -> 429 and a single summary audit record), socket timeouts, threaded server with a worker cap. Other rejections (400/401/404/411/413) are coalesced too: the first per (status, reason) per minute is written in full, repeats only increment a counter that is written as one `request_rejected_summary` (bounded number of reason keys). |
| Notification storm to phones | Dedupe/coalesce per package; per-channel rate limit; a max of open packages per engagement. |
| Block-list exhaustion / mass blocking | Cap on concurrent auto-blocks per engagement (default 20) and per hour; beyond the cap, raise a two-person proposal instead. |
| Attacker uses the decoy repeatedly to keep extending blocks | A repeat hit inside the window logs and may renew the 1 h block at most once (never past 2 h from the first hit); further hits go to the two-person path. This includes hits after the block expired or was removed: within 24 h of the first automatic block of that address (`config.REPEAT_LOOKBACK_HOURS`) a hit never starts a fresh automatic block. |

### Elevation of privilege
| Threat | Mitigation |
|--------|-----------|
| Executor misuse / command injection | Fixed command map keyed by action id; arguments passed as an argv list, never through a shell; every parameter validated (IP via `ipaddress`, account ids by pattern from the register entry). Unknown action -> refuse. |
| Real-world change by default | Executor runs in **dry-run by default**; live execution needs an explicit engagement flag and, for non-decoy actions, two valid approvals. |
| LLM output becomes an action | Classifier, package builder and executor never accept fields whose origin is an LLM (`governance.llm_origin`); there is no code path from model text to the command map. |
| Decoy carve-out used to hit a real asset | Auto-response acts only on the decoy object named in the register entry (not on any account named in the alert) and only on an external source IP that passed the deny-list. Never-touch assets are refused via `governance.never_touch_class`. |

## 5. Never-block deny-list (auto-block guard)

Before an automatic block, the source IP is refused for auto-block if it is in any of:

* RFC 1918, loopback, link-local, CGNAT (100.64/10), multicast, unspecified, and IPv6 equivalents
  (ULA fc00::/7, fe80::/10, ::1);
* configured gateways, DNS servers, domain controllers and any host in the never-touch class;
* the engagement in-scope internal ranges;
* a configured allow-list of partners, monitoring, ISP and critical third parties;
* the address of the Axoltek host, the approvers' configured networks and trusted proxies.

An internal or protected source **never** produces an auto-block. It produces a two-person
containment proposal instead (normal row-19 path). The decoy itself is still disabled, because that
touches nothing real.

## 6. Decoy auto-response lifecycle

1. Event matched to a register entry by token/decoy id (not by name text in the alert).
2. Preconditions: engagement opted in; entry status `deployed` or `verified`; not expired
   (`register.is_expired`); event authenticated; source IP passes section 5.
3. Actions (via the fixed command map): disable decoy credential/account; add a block for the source
   IP with `expires = now + 1 h`.
4. Removal: a code-enforced sweeper removes the block at expiry and **verifies** the rule is gone
   (read-back). Failure to verify is a loud alert and stays open until a human confirms.
   Verification is decided by the presence read-back only (unblock is idempotent; removing rules
   that are already gone is not a failure). A block applied live is only removed by a live
   executor: if execution is no longer live it stays `removal_unverified` and alerts, because a
   dry run proves nothing. A failed or partial apply is rolled back at once and verified; an
   unverified rollback stays open (`removal_unverified`) for the sweeper and alerts.
   A live decoy disable counts only when its read-back confirms it; otherwise the outcome is
   `disable_unverified` and a critical `manual_action_required` notice is sent.
5. Re-enable of the decoy is a human action (register history), not automatic.
6. Everything is logged and linked to the evidence manifest; approvers are notified after the fact.

## 7. Out of scope

* Containment of real assets without two humans (unchanged: not allowed).
* Running the intake on the public internet; TLS termination (use a reverse proxy listed in
  `trusted_proxies` or a VPN).
* Hosting ntfy, a mail relay or Teams/Slack; securing approvers' phones.
* Firewall / IdP vendor integrations beyond the fixed command map; SOAR-style playbooks.
* Any LLM-driven triage or decision.
* HTTP delivery from the handheld to a loopback sink: `provision-device` warns (`http_delivery: false`)
  when the sink URL host is loopback/unspecified, because on the handheld that address is the device
  itself. Set `service.publicBaseUrl` to a LAN/VPN address of this host, or rely on the serial bridge.
  A device provisioned while `serve` is running is picked up without a restart (the device list is
  reloaded when `alerting.json` changed and a signature matches no known device).
* With fewer than two approvers configured, `serve` reports the configuration problem at start-up, and each
  package that cannot reach two approvers is audited as `package_unrouted` with a
  `manual_action_required` notice. Shared approver channels/destinations are fatal for `serve`.

## 8. MUST rules (test contract)

1. The service MUST bind to `127.0.0.1` by default; a non-loopback bind MUST require an explicit option and config opt-in, and MUST log a warning.
2. Every inbound alert MUST carry a valid HMAC-SHA256 over timestamp, nonce and raw body, verified with constant-time comparison; missing or bad signatures MUST be rejected (401) and logged.
3. Alerts with a timestamp outside +/- 300 s or a previously seen nonce MUST be rejected as replays.
4. Request bodies over 64 KiB MUST be rejected (413); malformed JSON MUST be rejected (400) without a stack trace in the response.
5. Per-source and global rate limits and a bounded queue MUST apply; overflow MUST return 429 and MUST NOT grow memory without bound.
6. The source IP MUST come from the TCP peer; `X-Forwarded-For`/`Forwarded`/`X-Real-IP` MUST be ignored unless the peer is a configured trusted proxy.
7. An automatic IP block MUST NOT be applied to any address in the never-block deny-list (private, loopback, link-local, CGNAT, multicast, ULA, gateways, DNS, DCs, never-touch hosts, in-scope internal ranges, configured allow-list, own host, trusted proxies).
8. An internal or protected source MUST produce a two-person containment proposal instead of an auto-block.
9. Decoy auto-response MUST run only when the engagement has opted in, and only for a decoy that is registered in `deception/register.py`, has status `deployed` or `verified`, and is not expired; otherwise it MUST fall back to a two-person proposal.
10. Decoy auto-response MUST act only on the decoy object from the register entry and on the source IP; it MUST NOT disable or block any account or host named elsewhere in the alert.
11. An automatic block MUST expire after exactly 1 hour, a repeat hit MAY renew it at most once (never past 2 hours from the first hit; later hits go to the two-person path), and removal MUST be read back and verified; an unverified removal MUST raise an alert and stay open.
12. The number of concurrent automatic blocks MUST be capped per engagement; beyond the cap the service MUST raise a two-person proposal.
13. Containment of any real asset MUST require two distinct, named humans (`governance.check_two_person`), Tier-3 governance and a ticket, as today; one approver, a detector identity or an LLM identity MUST NOT satisfy it.
14. A containment package or action MUST NOT be created from LLM-originated input (`governance.llm_origin`); a single signal MUST NOT trigger containment of a real asset.
15. Never-touch assets (`safety/never_touch.py`, `governance.never_touch_class`) MUST be refused for both auto-response and containment packages.
16. Containment packages MUST expire 4 hours after creation; approvals after expiry MUST be refused.
17. Approval links MUST be single-use, per approver, bound to the approver id and the package SHA-256, and MUST expire no later than the package.
18. A GET on an approval link MUST NOT approve; approval MUST require a POST with the typed approver name (matched by `governance.same_person`) and a CSRF token.
19. Any change to a package MUST change its hash and void all existing approvals for it.
20. Notifications MUST contain only engagement short id, severity, event class, package id and link; they MUST NOT contain secrets, credentials, decoy values, raw payloads, hostnames, user names or IP addresses.
21. HMAC secrets, approval tokens and decoy secret values MUST NOT appear in logs, responses or notifications (only hashes may be stored).
22. The executor MUST use a fixed action-to-command map with argv lists (no shell), MUST validate every parameter, and MUST refuse unknown actions.
23. The executor MUST default to dry-run; live execution MUST require an explicit engagement flag.
24. Every received event, rejection, classification, notification, approval, execution, dry-run, reversal and expiry check MUST be written to an append-only, hash-chained audit log, and the chain head MUST be appended to the engagement evidence manifest; a verify command MUST detect a broken chain.
25. Existing modules, CLI commands, RPC commands and endpoints MUST keep their current behaviour; the slice MUST only add new code paths.

## 9. Wave C GUI (active defence panels)

The Defence console adds `/api/defence/*` (docs/dev/MILESTONE2-WAVE-C-CONTRACT.md section 4). These are GUI
notes; the MUST rules above stay as they are.

* Spoofing: every POST needs the per-launch session token; approving a LIVE card from this computer also needs a
  current code from the approver's own enrolled device, checked before the queue decision (a device-bound
  approval). Two different named people on two different devices are always required.
* Tampering: changes go through lane SEAL / EXEC only; the scope's `activeDefence` block is written through the
  one GUI scope write path (named person, confirmation, backup copy) and any change closes every war room.
* Information disclosure: connector secrets and device codes are removed from the request as soon as they are
  handed on; they are never logged, echoed or returned. Lane errors are logged by exception type only. Every
  answer is sent with `Cache-Control: no-store`. The QR code is drawn locally (no CDN, no telemetry).
* Elevation of privilege: live mode is off by default; turning it on needs the typed word LIVE, a real name,
  confirmation and the usage agreement. Trust, secret and start actions are behind the usage agreement; closing a
  war room, removing a device and turning live mode off never are, because they only make things safer.
* Denial of service / fail closed: a missing lane module answers 503 `adf.unavailable`; unknown errors become
  `adf.api.bad_value`; Emergency Stop also closes every war room and never raises.


## 10. Milestone 3: live war room, phone link, SSE and the AI helper

Contract: `docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md` (sections 3.5, 4 and 8). These notes add to the MUST rules above;
none of them is relaxed.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted input (data, never instructions)"]
        L[Imported logs / UAL / EDR / SIEM alerts]
        N[Notes and questions typed by people]
        M[Local AI model output]
    end
    subgraph Host["This computer"]
        D[Warning checks D1-D9<br/>structured fields only]
        P[Fixed playbook to plan]
        T[(Hash-chained thread<br/>+ index head + audit anchor)]
        C[Decision card<br/>template text]
        AI[AI helper<br/>explain / reword only]
        G[Desktop GUI<br/>session token]
        S[Alert service<br/>/v1/warroom/&lt;token&gt;]
    end
    subgraph LAN["Same local network"]
        PH[Phone or tablet<br/>enrolled device + cookie]
    end
    L --> D --> P --> C --> T
    N --> T
    T -- fenced excerpts --> AI
    M --> AI -- checked display text --> T
    T -- SSE --> G
    T -- SSE --> S --> PH
    G -- first Go + device code --> X{Two different people<br/>two different devices}
    PH -- second Go + device code --> X
    X -- both valid --> R[Live step via fixed connector]
    AI -. no path .-> X
```

### 10.1 SSE stream (desktop and phone)

* Every frame is read from the verified thread snapshot; a reader that lands between "line written" and "index head
  moved" looks again under the writers' lock, so a healthy thread is never reported as changed, and a changed
  thread is reported and the stream ends (`integrity` + `bye`).
* `Last-Event-ID` is parsed per incident; another incident's id or a malformed one is refused (400) and never
  returns that incident's data. Replay after a reconnect is gap-free and in order.
* Limits: three streams per device, five desktop streams, a fixed total; beyond that the answer is 503 `busy` and
  other routes keep working. A heartbeat comment is sent at least every 15 s and carries nothing else.
* The phone stream re-checks the link, the device and the approver list on every tick: a revoked link, a revoked
  device or an approver removed from the approver list ends the stream (`bye: link_revoked` / `device_revoked`).

### 10.2 Phone link

* A link is a bearer token **plus** the enrolled device's cookie and a current device code for any decision; the
  token alone shows nothing. It goes only to the approver's own alert channel, expires, and is revoked when the war
  room closes, the scope changes, Emergency Stop is pressed or the approver is removed.
* The token never appears in audit or log lines: every token route is written as `/v1/warroom/<token>/...`.
* The page is served with a per-response CSP nonce, no inline handlers, no CDN and no third-party requests; untrusted
  text is shown with `textContent` only.
* The minimal `warroom_update` notice ("there is a new card", "a second approval is needed") carries the engagement
  short id, severity, class and the card id only: no link, host, person or detail.

### 10.3 Prompt-injection boundary

* Plans and their targets come only from structured fields and the inventory (for example D7 takes a computer's
  address from the inventory, never from a heartbeat's self-reported address). Free text (`detail`, notes,
  questions) can never add a target or a step.
* Evidence excerpts reach the model only inside nonce fences, after screening (including spaced-out and look-alike
  letters and common "ignore the instructions" phrasings in several languages); a flagged excerpt is withheld.
* A model answer is published only if it contains no link, e-mail address, IP address, key id or host name that is
  not one of the incident's own targets, no request to pass on a code, password or PIN, and no markup or
  instruction-like text. Otherwise the plain facts answer is shown instead.
* The AI helper has no state-changing path (enforced by an import check and runtime tripwires in the tests).

### 10.4 Honest limits (Gate 3)

These are the limits stated in the contract (8.1); the product text must not promise more.

1. Two people are required for every live step; the war room adds ways to see and decide, not shortcuts.
2. An AI answer can be **wrong**. It is labelled, and people decide.
3. Screening reduces, but does not remove, the chance that a model is misled; a misled model can only produce wrong
   words, never an action.
4. Changes to the thread are **detected, not prevented**.
5. A person holding both an unlocked enrolled phone and its link can see the war room until the link or the device
   is revoked.
6. The warning checks are heuristics over the records you imported: they can miss attacks and can raise false
   alarms. No third-party block list ships with Axoltek.
7. Axoltek's own safety check looks only at this computer and Axoltek's own settings.
