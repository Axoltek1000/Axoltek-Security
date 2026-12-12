# Autonomous Runner

The safe engine for running the read-only (Tier 1) parts of an engagement largely
unattended. Governed by the [`autonomous-runner`](../../plugins/assessment-orchestrator/skills/autonomous-runner/SKILL.md)
skill.

## Files

| File | Role |
|---|---|
| `Invoke-SafeScan.ps1` | **The scope guard.** Every active command routes through it. Validates target/flags/window/STOP and fails closed, logs to `engagement/activity-log.md`, then runs the tool. |
| `invoke-safescan.sh` | Bash port of the guard for Linux/macOS scan hosts (needs `jq`). Same policy: CIDR containment, mandatory zone-qualified window, tool allowlist, no target-injecting flags, rate cap, exact expiring approvals, `--dry-run` / `--check-only`, hash-chained evidence manifest. Tool arguments go after `--` as a real argv array. On hosts with `pwsh`, calling `Invoke-SafeScan.ps1` is preferred. |
| `run-engagement.ps1` | The engagement driver: nmap host discovery + service/version scan (each call passed through the guard), host posture, approved Tier-2/3 tasks, then the post-scan steps (see [After the scans](#after-the-scans-credentialed-collection-and-offline-matching)) and the report. Dry-run by default. Never writes `scope.json` (see [Scope proposals](#scope-proposals)). |
| `ToolResolve.ps1` | Dot-sourced helper: resolves each tool to the full path of the real binary (and checks its identity), so a same-named program earlier on `PATH` is never run. |
| `Get-ArgsSha256.ps1` | Computes the `argsSha256` that binds a Tier-2/3 approval to one exact argument list. |
| `Invoke-CompromiseCollector.ps1` | Read-only host compromise and call-home telemetry collector (Tier 1), used in the host posture phase. |
| `Start-Interactsh.ps1` | Plans (and optionally starts) a self-hosted interactsh server for nuclei out-of-band checks. Its token comes from the variable named in the scope's `oast.token_env`. |
| `CloudSync.ps1` | Dot-sourced cloud-sync checks (DOM-15): engagement folders inside OneDrive, Dropbox and similar are refused unless overridden. |
| `New-CollectorScope.ps1`, `Export-CollectorBundle.ps1` | Distributed scanning: split a master scope into signed collector slices (with each slice's SSH host-key pins), and package a finished collector engagement as a signed bundle. See `docs/DISTRIBUTED-SCANNING-DESIGN.md`. |
| `../../data/task-catalog.json` | The Tier-2/3 task catalogue (schema `axoltek.task-catalog/1`) the runner loads and `easy-run.ps1` reads for task-ID discovery. See [Task catalogue](#task-catalogue). |
| `scope.example.json` | Machine-readable scope the guard enforces. Copy to `engagement/scope.json` and fill in (it is inert until you do: placeholder approver, empty window). |

## Quick start

```powershell
# 1. Create your engagement folder and machine-readable scope
mkdir engagement
copy tools\runner\scope.example.json engagement\scope.json
#    edit engagement\scope.json: real approver, in/out-of-scope, window (with a
#    time zone offset, e.g. 2026-08-01T18:00:00+12:00), rate cap
tools\Test-Scope.ps1 -ScopePath engagement\scope.json

# 2. Plan first: writes state.plan.json/state.plan.md only; no correlation or
#    reporting, so the last real report is never overwritten
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement

# 3. When the plan looks right, execute Tier-1 recon
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement -Execute
```

### Tier 2/3: approve named tasks

Tier-2/3 tasks run only for task IDs a human names. `ALL` / `*` is refused by the
runner, by `easy-run.ps1` and by the GUI.

```powershell
# Runner: approve two Tier-2 tasks for 24 h (recorded in engagement\approvals.json)
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement -Execute `
  -ApproveTask "T2-VLAN-ISOLATION-01,T2-CRED-AUDIT-01" -ApprovedBy "Jane Smith"

# Guided launcher: the same approval (one comma-separated string of IDs)
tools\easy-run.ps1 -Tier 2 -NonInteractive -AdminName "Jane Smith" -ApproveTasks "T2-VLAN-ISOLATION-01,T2-CRED-AUDIT-01"

# Tier 3 (needs the human-edited tier3Governance flags; Admin and CISO must differ)
tools\easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "CHG-2026-4410" -AdminName "Jane Smith" `
  -CisoName "Alex Chen" -RollbackPlan "Create engagement\STOP, revert CHG-2026-4410" `
  -ApproveTier3Tasks "T3-HARDENING-FINAL-01"
```

- `easy-run.ps1 -ApproveTasks` takes Tier-2 IDs (Tier 2 or 3); `-ApproveTier3Tasks`
  takes Tier-3 IDs (Tier 3 only). Each ID must be one the runner defines; an unknown
  ID stops the run. In interactive mode the launcher lists the known IDs and asks.
- With no IDs, nothing new is approved: only tasks already approved and unexpired in
  `approvals.json` run.
- The Tier-3 approval record (`report\tier3-authorization-certificate.html`) is
  written only after `approvals.json` shows the runner accepted the Tier-3 approval
  for every named task.
- `easy-run.ps1 -PlanOnly` (Tier 1/2) calls the runner without `-Execute`, records no
  approvals and writes a bannered `report\posture-report.dryrun.html`; the last real
  report is restored. It is refused for Tier 3.
- The GUI offers the same choice as task checklists (nothing ticked by default) and
  passes only the ticked IDs as `-ApproveTasks` / `-ApproveTier3Tasks`.

#### Nuclei tier (`-NucleiTier`)

The per-host nuclei exposure scan runs at `-NucleiTier 1` by default (autonomous; the guard
always adds `-etags dos,intrusive,fuzz,brute`). With `-NucleiTier 2` it is **not** run during
discovery: each host gets a `T2-NUCLEI-<target>` task in `approvals.json` (status
`AWAITING_APPROVAL`) that runs only after a human names it, like every other Tier-2 task:

```powershell
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement -Execute `
  -NucleiTier 2 -ApproveTask "T2-NUCLEI-192-0-2-10" -ApprovedBy "Jane Smith"
```

Pass the same `-NucleiTier 2` on every run while such an approval is pending: the queue is
rebuilt each run, and a run without it drops the per-host nuclei entries. (`easy-run.ps1` and
the GUI do not pass `-NucleiTier` yet, so they always run nuclei at Tier 1.)

### Task catalogue

`data/task-catalog.json` lists the Tier-2/3 tasks (one entry each: `taskId`, `tier`, `domain`,
`title`, `description`, `tool`). The runner validates it at start-up and **refuses to run** if
the file is missing or not JSON, the `schema` is not `axoltek.task-catalog/1`, any field is
unknown (only `$comment*` keys are allowed besides those above), an ID does not match
`^T[23]-[A-Z0-9-]+$` or is duplicated, `tier` is not the number in the ID prefix, a text field
is empty, or `tool` is not allowlisted (`Invoke-Tier2And3Validation.ps1`). The catalogue only
names and describes tasks: tier, target and arguments are still set by the runner, and approval
state (approver, CISO sign-off, rollback plan, expiry) lives only in `approvals.json`.

### Task IDs and `-Resume`

Per-target Tier-1 task IDs are derived from the target, not its position in the host list:
`T1-DISC-192-0-2-0-24` (discovery sweep), `T1-SVC-192-0-2-10` (service scan),
`T1-NUCLEI-192-0-2-10` / `T2-NUCLEI-192-0-2-10` (nuclei). A hostname target becomes its
uppercased slug plus a 6-hex-digit hash (`T1-SVC-WEB-EXAMPLE-COM-1A2B3C`). `-Resume` therefore
skips the right tasks even when discovery returns hosts in a different order. State files
written before this change use positional IDs (`T1-SVC-HOST-001`); those tasks are re-run once.

### Scope proposals

The runner never widens `scope.json`. It writes **proposals** to
`engagement/scope-proposals.json` (shared with the GUI, schema `axoltek.scope-proposals/1`)
and a human decides them in the GUI or with `tools\Resolve-ScopeProposal.ps1`:

- **Empty or placeholder scope.** No `inScopeCidrs` and no `inScopeHosts`, or the single
  shipped placeholder CIDR (`192.168.1.0/24` / `10.0.0.0/24`) while this machine is on a
  different `/24`: the runner proposes the local `/24` as `initialScope`, runs nothing and
  exits `4` (scope needs review, the same code `easy-run.ps1` uses).
- **Discovered hosts.** A live host already inside `inScopeHosts`/`inScopeCidrs` is
  queued for the service scan with no proposal. A host in `outOfScope` is dropped. Any other
  host gets an `addHost` proposal (plus one `addCidr` per `/24`) and is **not scanned**.

Each proposal is `{ id, kind, value, source: "runner", reason, evidence, proposedAt (UTC),
status: "PENDING", decidedBy: "", decidedAt: "" }` with
`id = "SP-" + first 12 hex of SHA-256(kind + "|" + value)`. The file is append-only by id:
an existing id is never re-added or changed, whatever its status, so a rejected proposal is
never proposed again. The runner never changes a status. Writes are atomic; if the file is
unreadable or has another schema, it is left untouched and no proposal is recorded.

### After the scans: credentialed collection and offline matching

After discovery, service scans, host posture and approved tasks, an executed run (`-Execute`)
runs these steps in this order. The design contract calls this block "Phase 5"
(`docs/CREDENTIALED-DEPTH-DESIGN.md` section 8). Each step runs in its own `try`, logs one
`PHASE5 <module> exit <code>` line to `activity-log.md`, and never stops the next step.

1. Local OS and application patch posture (`axoltek.patch.os_patch`, this machine only).
2. Evidence correlation (`ConvertTo-Findings.ps1` → `assets/inventory.json`).
3. Device fingerprinting and insecure exposed services (`axoltek.patch.device_fingerprint`,
   `axoltek.patch.exposure_rules`; read-only, no new network activity).
4. **Credentialed collectors (target contact, Tier 2 or 3 only).** Each needs the `-CredentialedScan`
   switch (passed by `easy-run.ps1` only on a Tier 2 or 3 run that executes, so stray variables alone
   cannot start it) **and** its one-run credentials (`docs/CONFIGURATION.md`):
   - Windows over WinRM (`axoltek.patch.remote_patch`): `AXOLTEK_CRED_USER` and `AXOLTEK_CRED_PASS`;
   - Linux over SSH (`axoltek.patch.linux_ssh`): `AXOLTEK_SSH_USER` and `AXOLTEK_SSH_KEY` or
     `AXOLTEK_SSH_AGENT=1`; a key only, never a password;
   - read-only cloud posture (`axoltek.cloud.cloud_posture`): the provider's own reader credentials.

   The STOP flag is checked before each collector starts. The Windows and Linux collectors then check
   again, themselves, the tier, the `authorization` record in `scope.json`, scope membership, the
   testing window, retention, the STOP flag and (for SSH) the approved host keys, and refuse without
   contacting anything if one fails. The cloud step checks the tier, the authorized cloud tenants and
   the STOP flag.
5. Offline matching, no target contact: `axoltek.intel.vuln_correlate` (potential, from service
   banners) → `axoltek.intel.host_vuln_match` (credentialed inventory) → `axoltek.intel.eol` (end of
   vendor support) → `axoltek.patch.hardening_rules` (collected configuration).
6. The report (Phase 6), which also applies the credentialed results to the earlier potential matches.

**Re-checking with newer vulnerability data (`-RematchOnly`).** After downloading newer data
(`tools\Update-Utilities.ps1 -UpdateVulnContent`), re-run only step 5 and the report against an
existing engagement:

```powershell
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement -RematchOnly
```

`-RematchOnly` skips discovery, scans and every collector, contacts no target and reads no
credentials (it drops `-CredentialedScan` even if given). It stops with an error when the engagement
folder or its `scope.json` does not exist.

Call the guard directly for any single command:

```powershell
tools\runner\Invoke-SafeScan.ps1 -Tool nmap -Target 10.20.5.21 -ToolArgs @('-sV','-T3') `
  -ScopePath engagement\scope.json -EngagementDir engagement
```

## Safety model

- **Fails closed.** No scope file, unparseable scope, unknown target, expired
  window, or a `STOP` file → the command is refused.
- **Retention ends the engagement.** When `engagement/retention.json` has a
  `destroyBy` date in the past (or is malformed), the guards deny every command and
  `run-engagement.ps1` / `easy-run.ps1` refuse to start (exit `2`), pointing to
  `tools\new-engagement.ps1 -EngagementDir <dir> -Archive -ArchiveDestination <non-synced folder> [-DestroyAfterArchive]`.
  Only a human may move `destroyBy`, and only if the contract allows it.
- **Out-of-scope always wins.** A target inside both an in-scope supernet and an
  out-of-scope subnet is refused. Enumerate clean sub-ranges instead.
- **Mandatory testing window.** `window.start`/`window.end` need an explicit offset
  (`+12:00` or `Z`); a missing, zone-less or expired window (or an active
  `window.blackouts` entry) refuses everything.
- **Exact address math.** Targets and exclusions are canonical IPv4/CIDR only
  (leading-zero/octal forms are refused); a CIDR sweep that overlaps an exclusion
  runs only if `--exclude` fully covers it. Hostnames in `outOfScope` are excluded
  by their resolved addresses too; while such a name does not resolve, **every**
  scan is refused (listing its IP as well does not lift this), so fix DNS or replace
  the name with its IPv4 address(es). IPv6 is refused (not supported).
- **Names are checked by address.** A hostname must resolve (failure = refused);
  `inScopeDomains` match exactly (`*.example.com` for subdomains) and every resolved
  address must lie in `inScopeCidrs`/`inScopeHosts`.
- **Tool allowlist and derived tier.** Only allowlisted tools run; the guard derives
  the minimum tier from the tool and its arguments, refuses extra targets in the
  arguments (`-iL`, `-iR`, positional IPs, `-u`, …) and caps rates at `maxRatePps`.
  nmap single-dash options are parsed the way nmap's getopt does: a token that is not
  an exact long option is a short-option cluster, so `-bhost`, `-nbhost`, `-6n`,
  `-niL`, `-sI…` and attached addresses (`-D1.2.3.4`) are refused; an unrecognised
  cluster or abbreviated single-dash long option is refused too (use `--long-name`).
- **Destructive flags are blocked** (DoS scripts, `-T5`, brute, exploit, flood…).
- **Approvals are state, not commands.** `approvals.json` records who approved which
  task and until when (Tier 2: 24 h, Tier 3: 4 h). Tool, target, tier and arguments
  always come from the code; an approval counts only for the exact
  taskId + tool + target + tier and only until `expiresAt`. `ALL` is refused.
  A hand-edited entry also needs a zone-qualified `approvedAt` that is not in the
  future, at most 24 h (Tier 2) / 4 h (Tier 3) before `expiresAt`, and real (not
  `REPLACE`/`EXAMPLE`/`TODO`/`TBD`/`CHANGEME`) approver names, or it is ignored.
- **Emergency brake:** drop a file named `STOP` in the engagement folder — the guard
  refuses everything until it is removed.
- **Everything is logged** to `engagement/activity-log.md` (append-only). Each run
  appends a hash-chained entry to `engagement/evidence/evidence-manifest.jsonl`
  (SHA-256 of the output, the tool's own output files, `scope.json` and
  `approvals.json`; engagement-relative paths; each entry records the hash of the
  previous one). `evidence-manifest.json` is a derived array view. Evidence files are
  never overwritten: a rerun gets a timestamped name. If the JSONL is missing while the
  view holds chained entries, the view is kept as `.orphan-<timestamp>`, a
  "possible tampering" warning is logged and the new chain's first entry records
  `chainRestart: true` with the orphaned view's SHA-256 (the chain is never rebuilt).
- **Runner exit codes:** `0` plan/run finished, `2` refused by policy (e.g. retention
  ended), `3` operator STOP flag, `4` scope needs human review (nothing ran; see
  [Scope proposals](#scope-proposals)); a thrown error (e.g. invalid task catalogue) exits `1`.
- **Exit codes:** `0` approved (and the tool exited 0), `2` denied by policy (reserved:
  never a tool result), `10` the tool itself exited 2 (e.g. a usage error), `1`
  execution error, anything else is the tool's own exit code. The raw tool exit code
  is always in the manifest entry and the `DONE` log line. The runner records guard
  exit `2` as `DENIED` and `10` as `FAILED (tool exit 2)`, so a tool's usage error is
  never counted as a policy denial. `-CheckOnly`
  (`--check-only`) runs every policy check and executes nothing.
- **Tier 2/3 needs a human.** The runner never exploits, tests credentials, touches
  WiFi RF, or writes to systems on its own; Tier-2/3 tasks run only with a recorded,
  unexpired approval (Tier 3 also needs the unlocked `tier3Governance` gate and two
  different people).

> The runner is Windows PowerShell (your primary shell). On Linux/macOS use
> `pwsh -File tools/runner/Invoke-SafeScan.ps1`, or the bash guard:
> `tools/runner/invoke-safescan.sh --tool nmap --target 10.20.5.0/24 --scope engagement/scope.json --engagement engagement -- -sn -T3`
