<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Axoltek platform threat model

This document covers the whole platform as shipped in this repository: the local web GUI, the
PowerShell runners, the report engine, the LLM assistants, the distributed collector workflow, the
package installers and the host-side bridge to the handheld RF device. The alert intake service has
its own, more detailed model in [THREAT-MODEL-alert-service.md](THREAT-MODEL-alert-service.md).
The device firmware is a separate project and is out of scope here. This document describes only
what the host side sends to the device and what it enforces itself. The credentialed collectors,
the vulnerability feeds and the auditor evidence pack are specified in
[CREDENTIALED-DEPTH-DESIGN.md](CREDENTIALED-DEPTH-DESIGN.md) (sections 5 and 3.14); rows B13 to B16
below summarise their boundaries.

Last reviewed: 2026-11-22 (P3 pre-release security review). Updated 2026-11-28: credentialed
collection over WinRM and SSH, vulnerability content feeds, evidence pack (B13 to B16).

## 1. Assets

| Asset | Why it matters |
|---|---|
| Engagement authorisation: `scope.json`, `approvals.json`, `*.sig`, `operator.pub` | Decide what may be scanned and at what tier. If an attacker can change them, the platform scans or attacks targets nobody authorised. |
| Operator Ed25519 private key (`~/.axoltek/keys/`) and its passphrase | The trust root for signed scopes, approvals and collector slices. |
| Collector keys and evidence bundles | Integrity of the results from distributed scans. |
| Engagement evidence, findings and reports | Confidential client data: hosts, credentials found, vulnerabilities. |
| GUI session token and cookie | Grant full operator rights on the local API. |
| Device secrets: Wi-Fi password, LLM/voice API keys, pairing PIN, Wi-Fi session token | Can be abused if they leak or are sent in cleartext. |
| Cloud LLM API keys | Cost and data-exfiltration risk. |
| Regulatory and legal controls: transmit gate, region band allowlist, acceptable-use acknowledgement, transmit activity log | Stop illegal radio transmissions and record operator intent. |
| Release artifacts (installers, packages) and the third-party tools the installer fetches | Supply chain for everyone who installs Axoltek. |
| Credentialed-scan secrets: the Windows service-account password, the SSH scan key (or the agent holding it) | A privileged account on every in-scope host. If it leaks, an attacker can sign in wherever Axoltek could. |
| SSH host-key pins (`credentialed/ssh-host-keys.json`) and the `authorization` record in `scope.json` | Decide which servers the SSH collector trusts and record who approved signed-in access. A swapped pin lets an impersonated server receive the scan key's sign-in. |
| Collected host data: software inventories, host configuration, local admin names, sshd settings, command outputs under `evidence/credentialed/` | Confidential client data and a map of what is unpatched where. |
| Downloaded vulnerability data (`data/intel-cache/msrc/`, `osv/`, `eol/`, `nvd/`) | Decides whether a host is reported as vulnerable or patched. Poisoned data could hide a real vulnerability. |
| The auditor evidence pack (`auditor-evidence-pack.zip`) | A portable copy of findings, evidence and the authorization summary that leaves the operator's machine by design. |

## 2. Trust boundaries

```
 Browser (operator) --HTTP 127.0.0.1, token+cookie+Host/Origin--> GUI server (gui_server.py)
 GUI server --argv arrays--> PowerShell runners / install.ps1 / Update-Utilities.ps1
 GUI server / assistants <--> LLMs (local Ollama, LAN Ollama, cloud BYOK)
 GUI server --device bridge--> handheld: USB serial (trusted cable) | Wi-Fi pairing AP (open, plain HTTP)
 Collectors --signed bundle .tgz--> aggregator;  operator --signed slice (+ filtered SSH pins)--> collectors
 Runner Phase 5 --WinRM (Negotiate/Kerberos, optional HTTPS)--> Windows hosts (read-only probes, Tier 2+)
 Runner Phase 5 --system OpenSSH, pinned host keys, key sign-in--> Linux hosts (allow-listed commands, Tier 2+)
 Operator-started sync --HTTPS, allow-listed hosts--> MSRC, OSV.dev, endoflife.date, NVD (feed caches)
 Auditor evidence pack --> auditor or client (leaves the machine)
 Report engine --> HTML/MD deliverable opened by the client in any browser
 Packages / tools.json / PyPI / PSGallery / winget / scoop / choco --> operator workstation
```

| # | Boundary | Main threats | Mitigations (file references) |
|---|---|---|---|
| B1 | Browser and GUI server | CSRF, DNS rebinding, other local users or web pages calling the API, XSS in the GUI | Loopback bind, Host/Origin check, launch token plus session cookie on every POST (`OrchestratorHandler._guard`, `tools/gui_server.py`); JSON-only bodies with a size cap; CSP on raw responses (`default-src 'none'; sandbox`), including `/api/compromise/map.svg`. Device-supplied strings are added to the DOM as text, never parsed as markup. |
| B2 | GUI server and runners/installers | Command injection, unconfirmed egress, running two jobs at once | Every child process gets an argv array (no shell, no `Invoke-Expression`). Ids are allow-listed (`_TOOL_ID_RE`, catalog lookup). Internet jobs (`/api/update-templates`, `/api/check-updates`, `/api/intel/update`, `/api/install-tool`) need `confirm: true`, use the resolved interpreter (`detect_pwsh()`), take the `MAINT` lock, are refused while an assessment runs, and are logged. |
| B3 | Runners and engagement files | A tampered scope or approval, or a broken signature check, widening what gets scanned | Scope guard enforces CIDR/host containment. Once `operator.pub` exists, `run-engagement.ps1` calls `python -m axoltek.trust.keys verify-engagement` with an argv array. Both `scope.json` and `approvals.json` must carry a valid `.sig`, and any failure, including a check that cannot run, exits 6 (`tools/axoltek/trust/keys.py: verify_engagement_signatures`). AI agents cannot write control files (`trust/sandbox.py: agent_write_guard`). |
| B4 | Operator and collectors (distributed) | A malicious master file injecting code or paths, tar-slip in bundles, forged bundles | Collector ids must match `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`. All ids are checked, and every slice directory must stay inside the output directory, before anything is written (`distributed/scope_split.py`). Slices are signed through a fixed CLI (`python -m axoltek.trust.keys sign`), never through generated code (`tools/runner/New-CollectorScope.ps1`). Bundles accept regular files and directories only, check containment against a path boundary (`is_relative_to`), extract with `filter="data"`, and refuse interpreters without filters (`distributed/bundle.py: _safe_extract`). Then come the pinned-key Ed25519 manifest signature, the content digest and the evidence-chain checks. |
| B5 | Key custody | Passphrase exposure through process listings, logs or transcripts | The wrappers take `[SecureString]` or prompt for the passphrase. It reaches the child only through `AXOLTEK_KEY_PASSPHRASE`, which is removed afterwards, or through stdin. There is no `--passphrase` argv option (`Export-CollectorBundle.ps1`, `New-CollectorScope.ps1`, `bundle.py`, `keys.py: read_passphrase`). |
| B6 | LLMs and actions | Prompt injection turning into device or scan actions, data sent to third parties without consent | LLM output is never parsed into commands. The RF chat route classifies intent deterministically (`llm_assistant.infer_intent_and_command`). The server-side transmit gate then runs, and the assistant executes exactly the gated action and parameters (`gated_command`). The RF assistant accepts only known providers and Ollama URLs on loopback or a private LAN IP. A cloud provider needs an explicit `cloudConsent`, and cloud keys are never read from the environment (`rf/llm_assistant.py: configure_llm`, `validate_rf_ollama_url`). Assessment AI egress follows the engagement `aiProcessing` consent and `scrub_ai_keys`. Remediation commands come from a fixed safe map, never from model text. |
| B7 | Platform and device over USB serial | A local process impersonating the device, unsafe actions | Serial is treated as the trusted channel. Transmit-class actions still pass the host gate (B9). |
| B8 | Platform and device over Wi-Fi | Sniffing or MITM on the open pairing AP, stolen session token | The pairing PIN and a 128-bit session token are required for `/rpc`. Every secret-bearing or state-changing RPC is USB-serial only (`rf/device_bridge.py`): the secret-bearing actions `wg_config` and `set_alert_sink` (`SECRET_SERIAL_ONLY_ACTIONS`), the bridge commands `save_wifi` and `save_secret` (`SECRET_SERIAL_ONLY_COMMANDS`), `wifi_llm_config` when it carries `api_key` (`_checked_rpc(secret=True)`), and every state-changing module RPC (`MUTATING_SERIAL_ONLY_ACTIONS`). `save_secret` targets are allow-listed and replies only ever carry a masked value. |
| B9 | Operator and radio regulations (LB-03) | Transmitting outside the allowed bands, skipping the confirmation, missing audit entries | `rf_transmit_gate` (`tools/gui_server.py`) requires the typed word `TRANSMIT` and a region from the allowlist. The band check uses the frequency that is actually sent (`params.freq`, else the cached tune). An unknown or non-numeric frequency is refused. `nav` menus are classified after the bridge's own normalisation, and out-of-range or missing indexes count as transmit. Every attempt goes to `~/.axoltek/rf-activity-log.jsonl`. The confirmed region is forwarded to the device on both `/api/rf/command` and the chat route. |
| B10 | Acceptable use (LB-07) | Running device or assessment actions without the recorded acknowledgement | `aup_gate_refusal` returns 428 for `/api/run-assessment`, `/api/rf/command` (except status/stop), `/api/device/feature`, `/api/device/alerting/link`, `/api/rf/guided-step` and `/api/rf/chat-route` until the current policy version is accepted. |
| B11 | Report and client browser | Stored XSS from scan, GeoIP or intel data, a CSP that whitelists injected script | Jinja autoescape. Model-derived SVG text is HTML-escaped (`report/map.py`). The CSP hash is pinned to the single control script, and rendering fails (`ReportIntegrityError`) when the HTML holds more than one `<script>` (`report/renderer.py`). The CSP adds `object-src 'none'; base-uri 'none'; form-action 'none'`. Report masking applies before writing. |
| B12 | Supply chain (tools, CI, releases) | Malicious or hijacked package versions, unverified installers | Python dependencies are hash-locked (`tools/axoltek/requirements.txt`, `tools/packaging/runtime-requirements.txt`). Tests and CI run against that lock (`Invoke-TestPipeline.ps1`). CI installs with `--require-hashes`, runs pip-audit from its own hash-locked venv (`tools/ci/ci-audit-requirements.txt`), and uses SHA-pinned actions with `persist-credentials: false`. `install.ps1` refuses `go` without a version and `git` without a tag. git entries also need `git_commit` (the 40-hex commit the tag points to, confirmed against the upstream repository when pinned): `install.sh` and `install.ps1` refuse an entry without it, and after the shallow clone `HEAD` must be exactly that commit or the clone is deleted and the install fails, so a moved tag or a same-named branch (which `git clone --branch` prefers) cannot install other code. An existing folder at the clone path is reused only when it is a plain clone whose `.git/HEAD` file names the pinned commit (read as text; git is not run in it); otherwise it is refused and named in the result. pip, pipx and PSGallery packages without a pin need `-AllowUnpinned`, which the GUI turns into an explicit confirmation (every shipped entry is pinned). Downloads need a SHA-256. GitHub `release` archives are hash-checked on a locked file handle before one named binary is extracted, and never executed. The `installer` method is a separate execution boundary: it runs a downloaded vendor setup program, so it is limited to an allow-listed URL (`nmap.org/dist/` or a GitHub release asset, `$installerUrl` / `_INSTALLER_URL_RE`); the pinned SHA-256 and then the expected Authenticode signer (Status must be `Valid`) are checked on the same locked handle, and only then is it started interactively with no arguments from Axoltek, behind its own UAC prompt (`tools/install.ps1`). A Scoop `<bucket>/<app>` id is only used when the user has added that bucket; Axoltek never adds buckets or package managers. A per-OS `prefer` list can only reorder managers already in that OS's reviewed order (unknown names are ignored), so it cannot add an install channel; Nikto and testssl.sh use it on Linux to take the pinned git tag before the lagging apt package. Lynis is deliberately not installed from git: its audits run as root, so on Linux its only one-click method is the root-owned distribution package (apt, which Axoltek uses only when already root or with `install.sh --allow-sudo`; otherwise it shows the `sudo apt-get install -y lynis` command), and the pinned tag + commit appear only as manual (i) steps that clone as root into `/opt/lynis`, check the commit and run it from there. A git entry with `git_bin` makes `install.sh` write a launcher in `<tools-home>/bin` after the shallow clone: `git_bin` must be a strict relative path (no `..`, no leading `-` or `/`, no control characters) or the method is refused before cloning; after cloning it must be an executable regular file reached without any symbolic link or the clone is deleted; the launcher is a fixed two- or three-line `sh` script whose paths are single-quoted (a quote in the tools folder cannot inject a command), a `--tools-home` with control characters is refused, and an existing file at the launcher path is replaced only if it is an Axoltek launcher. Nothing from the clone is executed during install; the clone first runs when the GUI's identity check or a scan starts it, like any installed tool. Identity checks (GUI, `invoke-safescan.sh`, `ToolResolve.ps1`) run with a fresh private working folder and `PWD` set to it, never the shared temp folder: Nikto 2.6.1 takes its plugin folder from `$PWD/plugins` when that exists, so `/tmp/plugins/nikto_core.plugin` planted by another local user would otherwise run as the operator. The Nikto launcher (`git_bin_pwd`) also pins `PWD` to Nikto's program folder (the working directory is unchanged), so a manual run from any folder is safe too; Debian's package sets `EXECDIR` in `/etc/nikto.conf`. Every launcher refuses to run as root unless the clone and the launcher are owned by root and not writable by group or others: the clone lives in the user's `~/.axoltek-tools`, so running it as root would let any process of that user run code as root. Residual: the user still owns `~/.axoltek-tools` and its `bin` folder, so a process of that user can replace a launcher itself; the git-installed tools (Nikto, testssl.sh) are normally run as that same user, and the one tool normally run as root, Lynis, never gets a user-owned clone or launcher (see above), so this no longer gives a path to root. On macOS and Linux the (i) release steps check the pinned SHA-256 as well as the publisher's checksums file. The model-pull policy enforces the saved engagement policy, and an unknown policy id means deny. The Windows build refuses runtimes older than 3.13, needs `-SignCommand` (Authenticode on the installer and uninstaller) unless `-AllowUnsigned` is given, and writes `SHA256SUMS`. The deb and pkg builds write checksums and sign when a key is configured. |

| B13 | Credentialed collection over WinRM (Windows) | Credential theft or relay, downgrade to weak authentication, changes to the target or the operator's machine, the password showing up in process listings or logs, hostile probe output | Runs only with `-CredentialedScan` (Tier 2 or 3 runs that execute) and after `CredentialGate.preflight()` passes: tier, STOP, scope, the `authorization` record, testing window, retention, exclusions (`safety/cred_gate.py`, `safety/authorization.py`); `check()` runs again before each host. Authentication is `Negotiate`, or `Kerberos` when the record says so, plus `-UseSSL` for `winrm-https`; never CredSSP, Basic or `AllowUnencrypted`, and Axoltek never changes TrustedHosts, WSMan, firewall or services on either side (a refusal that would need TrustedHosts is reported as `winrm_trust_required`). The PowerShell child is started by absolute path only and reads the password once from stdin as UTF-8; `PSModulePath` and `AXOLTEK_CRED_PASS` are removed from its environment, and the GUI removes the run's credential variables when the run ends. Probe scripts are constants; a static test asserts that no write cmdlet, `Win32_Product`, `TrustedHosts` or `CredSSP` token appears (`patch/win_inventory.py: FORBIDDEN_TOKENS`). Output is capped and parsed with strict patterns, never evaluated. `CommandRecorder` checks every byte it writes for the password and redacts the file if it is found (`patch/collector_evidence.py`). Per-user (`HKCU`) software can make a host look vulnerable but never rules a vulnerability out. |
| B13a | WinRM to Windows computers that are not on a domain (workgroup, local accounts; owner decision W5) | NTLM relay or credential capture by an impostor computer, a man in the middle on the local network, a trusted self-signed certificate abused for impersonation, weakening remote UAC to make an administrator account work, a local account reused on several computers | Only when the scope says `credentialedScope.domain.joinType: "workgroup"` (closed set; an invalid value refuses before contact) and the authorization record's method is `winrm-https`; otherwise nothing is contacted (`patch/remote_patch.py: _join_type_refusal`, `WORKGROUP_METHODS`). NTLM (Negotiate) runs **only inside TLS** to port 5986; there is no HTTP, Basic, CredSSP or TrustedHosts path. Certificate validation stays on: no `-SessionOption`, never `SkipCACheck`/`SkipCNCheck` (unit test); the listener certificate must chain to a root the scanning user trusts and name the address used, so an impostor without that certificate's private key fails the TLS check before any NTLM exchange. Trust is the owner's explicit step (export, compare the thumbprint, import into `Cert:\CurrentUser\Root`, remove afterwards); Axoltek never imports or pins a certificate itself. Certificate, access-denied and remote-UAC failures map to plain-language classes with next steps. Axoltek never changes `LocalAccountTokenFilterPolicy`; the guide recommends a standard account in *Remote Management Users* (some settings are then "not evaluated") and documents turning remote UAC off as the owner's decision and risk. The account name is validated (local-account form; `user@domain` refused) and the password follows B13 (stdin only). **Residual:** a certificate in the user's Trusted Root store can vouch for other certificates: if it is not limited, whoever holds its private key could issue certificates the scanning user trusts for any computer or website (CryptoAPI is lenient with a root that has no Basic Constraints), not only impersonate that one computer. The guide's setup therefore marks it as an end entity (`2.5.29.19` critical, `ca=false`) and limits it to server authentication (EKU `2.5.29.37`), keeps the key non-exportable on the target with 30-day validity, and the clean-up removes it by thumbprint; a certificate made another way must not be imported. The setup also turns on Windows Remote Management (`Enable-PSRemoting -SkipNetworkProfileCheck`, which on a Public network opens the built-in HTTP rule to the local subnet): it removes the HTTP listener and switches the built-in HTTP rules back off at once, saves the earlier state, and the clean-up restores it (remoting, rules and service off again if they were off); a shared local account name and password across computers widens the impact of one compromise (use a separate, disabled-when-idle account; the guide's clean-up removes it). |
| B14 | Credentialed collection over SSH (Linux) | Impersonated server (trust on first use), command injection on either side, argument injection through sudo, scan-key theft, hostile output | System OpenSSH client only, found by absolute path, with a fixed argv list: no shell, `-F none` so the user's ssh config is ignored, `BatchMode=yes`, `StrictHostKeyChecking=yes`, a run-private `known_hosts` built from the pins, `HostKeyAlgorithms` pinned, no forwarding, no proxy, no password or keyboard-interactive sign-in (`patch/ssh_exec.py: build_argv`). **Trust on first use is resolved by a person:** `ssh-keyscan` collects the host keys, the operator compares and approves the fingerprints (`patch/ssh_hostkeys.approve_pins`; the GUI approval card is being added this release), and the pins are stored with a hash anchored in the evidence chain; a pin file that does not match its anchor stops the collector. A **changed key** blocks that host for the rest of the run and cannot be approved without an explicit replace. Remote commands are constants from `patch/linux_commands.py`; a static test checks every string (no placeholders, balanced quotes, shell characters only inside single quotes). **sudo:** off by default; it needs `credentialedScope.linux.sudoAllowed: true` in the scope **and** `AXOLTEK_SSH_SUDO=1` for the run, and then only the five allow-listed `sudo -n /absolute/path` commands with exact arguments run; no pager, editor, shell or `sudo -S`. Key file or agent only, never a password; the child environment is minimal with every `AXOLTEK_*` removed. Limits: 45 s per command, 240 s per host, bounded output. Distributed collectors receive only their own hosts' pins, bound to the signed slice (`distributed/scope_split.write_slices`, `ssh_hostkeys.distributed_pins_binding`). |
| B15 | Vulnerability content feeds (MSRC, OSV.dev, endoflife.date, NVD) | Download from a spoofed or redirected host, oversized or malformed data, zip bombs, a poisoned advisory that marks a vulnerable version as fixed, stale data presented as current | HTTPS only, to the hosts in `intel/feed_fetch.py: ALLOWED_HOSTS` (redirects too), default TLS verification, at least one second between requests to a host. Downloads stream to a temporary file with a size cap per feed, are validated per feed, then replace the cache atomically; on any failure the previous cache is kept. Zips are read in memory only, with member-name, member-size, total-size and ratio caps. Feed URLs and hosts are code constants, not settings. The freshness manifest records source, licence, fetch time and snapshot hash; stale or missing data produces "no data" notes, never a "patched" claim. Only the operator starts a sync, and OSV ecosystem selection reveals only distribution release names to the feed host. |
| B16 | Evidence pack and credentialed evidence | Confidential client data leaving the machine, secrets inside evidence, a tampered pack | The auditor pack is masked by default (account names, SSIDs and hostnames replaced by tokens; CSV cells made formula-safe). Raw evidence copies and the signed authorization document are included only with `--include-evidence` / `--include-authorization-doc`, and binaries only when `credentialDisclosure` is `full`. Every path is confined to the engagement folder and symlinks are refused. The pack carries per-file SHA-256 hashes, an evidence-chain re-check and a chain-of-custody record, and can be signed with the operator key (`--sign`). Credentialed evidence never contains the password or key path (B13). The pack is still sensitive: treat it like the report and share it only with the people the engagement names. |

## 3. Residual risks and follow-ups

| Risk | Status |
|---|---|
| Signature verification is off for an engagement that has no `operator.pub`, and the public key sits in the folder it protects. Someone with write access to the engagement folder can delete both. | Accepted for now (opt-in trust layer). Follow-up: pin the operator key fingerprint in per-user state outside the engagement folder. `trust/sandbox.py` still treats a missing `.sig` as optional unless `require_signatures` is set. |
| Bundles are extracted (safely, into a dedicated folder) before the manifest signature is checked. | Accepted: extraction is restricted to regular files under the extract directory. Follow-up: verify the manifest before extracting the rest. |
| apt, snap, brew, Chocolatey and Scoop entries in `tools.json` are not version-pinned (they install whatever the channel carries), Gophish's download has no published checksum (empty `sha256`, so it fails closed and is guided only), and `git_ref` values are tags, not commit SHAs. All pip, pipx, PSGallery, winget, Go, release and installer entries are pinned. | Mitigated: those channels sign or hash their own packages, an unpinned registry entry needs the `-AllowUnpinned` acknowledgement, and tests keep the shipped pins in place. Follow-up: pin git commit SHAs and re-check versions before each release. |
| The Python runtime bundled in the installer only stays current when the release manager picks the newest patch. | Release floor 3.13.0 is enforced. Follow-up: raise the floor every release and record the version in the SBOM (`bundled-runtime-windows.json`). |
| No binary release has been signed yet (code-signing certificate and GPG key not provisioned). | Builds refuse to run unsigned without `-AllowUnsigned`. Release gate: do not distribute an unsigned installer. |
| The handheld's own transmit gate and RPC authentication are implemented in the separate firmware project. | Out of scope. The host-side gate (B9) and the serial-only secret rule (B8) do not depend on them. |
| A compromised operator account or local administrator can bypass every local control. | Out of scope (same trust level as the operator). |
| The GUI launch token can be stolen by local malware running as the same user. | Accepted. Session lifetime is limited and the server binds to loopback only. |
| Operator key rotation. Creating a new operator key replaces `operator.pub` and re-signs the control files, which invalidates earlier signatures; old private keys stay in `~/.axoltek/keys/`. | Mitigated: `/api/trust/init-keys` refuses (409) when a key exists unless `rotate: true` is sent, requires a passphrase unless an unencrypted key is explicitly accepted, never stores the private key inside the engagement folder, and rolls back on failure. Follow-up: revocation list for retired keys. |
| The acceptable-use acknowledgement is checked by the GUI and `easy-run.ps1`, not by `run-engagement.ps1` when called directly. | Accepted: a click-through acknowledgement is advisory in an open-source codebase. Scope, tier, approval and signature checks apply on every path. |
| MSRC, OSV.dev and endoflife.date publish no signatures Axoltek can check, so a compromised publisher, or TLS interception trusted by the operator's machine, could feed wrong data. | Accepted for this release: the host allow-list, TLS, size caps and validation limit the damage, and the snapshot hash in the manifest shows which data a report used. Follow-up: cross-check fixed versions between sources where they overlap. |
| A distributed collector slice that is not signed (`New-CollectorScope.ps1` without `-SignWith`) has no protection against its pin file being swapped in transit, and a slice that received no pins still lets that collector's operator approve keys locally. | Accepted: filtered pin distribution is the confirmed default (contract section 10, item 1). Always sign collector slices. Follow-up: a signed pin file checked by the gate. |
| The SSH scan key is a credential on every in-scope Linux host, and an unencrypted key file can be copied by anyone who can read it. | Mitigated by guidance: prefer ssh-agent, a dedicated account, an `authorized_keys` line restricted with `from=` and `no-pty`, and disabling the account when not scanning. The scan-key helper warns when it creates an unencrypted key. |
| The WinRM password reaches PowerShell on stdin, read with an explicit UTF-8 StreamReader (not `[Console]::In`, which uses the OEM code page). | Checked on Windows PowerShell 5.1 and PowerShell 7 with a local, non-remoting harness and a dummy password (`tests/test_remote_patch_stdin_local.py`); `PSModulePath` is removed from the child so 5.1 loads its own modules. Closed (contract section 10, question 11). |
| Credentialed data (software inventories, local admin names, sshd settings) stays in the engagement folder. | Accepted: the engagement's retention date (`retention.json`, `destroyBy`) applies to it like any other evidence, and reports mask it. |

### Operational robustness

These gaps do not bypass a gate, but they can leave a scan running unsupervised or leave the
engagement files in an unexpected state. Details and roadmap: `docs/ARCHITECTURE.md` section 13.

| Risk | Status | Operator workaround |
|---|---|---|
| GUI exits during a run (Ctrl+C, closed terminal, SIGTERM/SIGHUP) and leaves scanners running or `scope.json` hydrated with client details. | Mitigated: a shutdown hook (normal exit, `atexit`, SIGTERM/SIGHUP on POSIX) kills the runner's process tree, places the `STOP` flag, waits for the worker to restore `scope.json`, stops maintenance jobs and records pending HITL proposals. A hard kill of the GUI process (Task Manager, `kill -9`, power loss) still skips it. | After a crash, check for leftover nmap/nuclei processes and compare `scope.json` with your copy. |
| The GUI rewriting a signed `scope.json` (breaking the signature) or replacing an unreadable one. | Fixed: a signed scope is never rewritten (differences are reported); an unreadable one is copied to `scope.json.unreadable-<time>` and left unchanged. | Re-sign after editing a signed scope. |
| Two writers updating `scope-proposals.json` at once. | Fixed: the cross-process lock fails closed (HTTP 503 / no proposal recorded) instead of writing without the lock. | Retry. |
| Two orchestrators driving the same engagement (second GUI with `--new-instance`, CLI beside the GUI, synced folder). | Open: no engagement-level run lock. | Run one orchestrator per engagement folder. |
| A stalled scanner step keeps the run in RUNNING. | Open: no per-task wall-clock limit (maintenance and install jobs do have a 30-minute watchdog). | Emergency Stop. |
| A device command with no USB reply being sent a second time over Wi-Fi. | Fixed: after a USB write only read-only queries are re-sent; others report that the command may have run. | Check the device before repeating a command. |
| Finding files that cannot be read silently missing from the report. | Fixed: the report states how many finding files could not be read. | Fix or re-create the files and rebuild the report. |

## Addendum: adaptive defence with a local AI model (Wave 2, Unreleased)

- **Assets added:** the per-user Defence AI settings (`swarmAi` in the GUI settings file), the model check
  results under the per-user state folder (`swarm-eval`, hash-checked; an edited file counts as "not
  checked"), the run's AI settings snapshot and the presence heartbeat in the engagement's `swarm` folder.
- **Trust boundary: model output.** Model answers are untrusted data. They may only order IDs from
  Axoltek's own Tier 1 list and cite existing evidence; anything else is discarded and the fixed rules
  decide (recorded as `deterministic-fallback`). Evidence text is screened and capped per source before a
  model sees it. Notes are shown as English text, escaped, never as markup.
- **Trust boundary: local AI service.** Only a loopback address is used; models are never pulled or
  downloaded. Model choice is limited by the engagement's AI policy; an unreadable policy means AI off.
- **AI-written scripts (residual risk).** Read-only discovery scripts written by a model pass a strict
  safe-list check, get network access only through Axoltek's checked helper and run as the signed-in
  Windows user. The sandbox is process-level, not a separate locked-down account or container. Mitigations:
  off by default, never on Gentle, only for a run a person started in the app and only while that person
  is present (30-second heartbeat from a visible, used page; 10 minutes idle, hiding or closing the page
  means away), two failed attempts fall back to the fixed check. A full isolation layer is a follow-up.
- **AI-written script scope.** A script may use only the safe-list commands and only the probes Axoltek
  lists for that step: the required check plus at most 3 other open services of the same device from the
  inventory, as literal values. A script that names any other port, probe type or address is refused
  before it runs (recorded as `REJECTED_ALLOWLIST`).
- **Resident models.** At most 1 local model stays loaded on Gentle and Normal and at most 2 on Fast; the
  settings page refuses more, and extra roles use the fixed rules.
- **Cloud explanations (not built).** Sending explanation text to a cloud AI service is not built in this
  wave; the Defence AI settings show it as "not available" and no text leaves the computer for AI. If it is
  added later it stays off by default, per feature, with names and addresses removed, and only to a service
  the engagement's AI policy allows.
- **Default-on gate.** The run switch starts ticked only after Axoltek's hashed AI release check passes
  (the shipped result or a local recording from "Check an AI model"); watch mode never starts by itself;
  Tier 2 without a signed policy stays a recommendation.
- **Hash-only release check and model check results (residual risk).** These results are protected by a
  SHA-256 checksum, not a signature, until the owner key ceremony is done. A checksum detects accidental
  damage and simple edits, but someone who can write to the per-user state folder or the install folder
  could replace a result and its checksum together. Mitigations: the files sit in per-user folders, the
  result only changes a default tick (a person still starts every run), Tier 2 and Tier 3 execution stay
  disabled until the key ceremony, and AI answers are still limited to Axoltek's own Tier 1 IDs.

## Addendum: approvals, phone confirmation and signed Tier-2 policy (Wave 3, Unreleased)

- **Assets added:** the engagement's approval list and decisions (`swarm/hitl-queue.jsonl`,
  `swarm/hitl-decisions.jsonl`, hash-chained), the phone confirmation records (`swarm/cosign.json`, only a
  hash of each one-time link is stored), the signed Tier-2 policy (`t2-policy.json`) and its usage count.
- **Session approval key.** The GUI makes a new signing key for each app session and keeps it in memory
  only. Only its public half leaves the app: on the runner's standard input, one line, never in a file, a
  log or an environment variable. A ticket from an earlier session, or one signed by any other key, is
  refused. Someone who controls the signed-in Windows user while the app is open could use the app as that
  person; this is the same boundary as the rest of the local GUI (loopback only, per-session token).
- **Two different people for Tier 3.** The first approval is typed in the app; the second comes only from
  a one-time link sent to the second approver's own phone by the alert service. The link is never returned
  to the browser, shown, or logged by the app; it ends after 15 minutes by default (setting
  `packages.cosignLinkTtlMinutes`, at most 60) or with the card, whichever is first. Two names typed in the
  same app session are not accepted, and the confirm page refuses a browser that carries the app's session
  cookie. The confirmation is bound to the current first approval and signed with the alert service key,
  so a hand-written or old confirmation is not accepted. Names that mix scripts are refused and look-alike
  letters count as the same person. The app checks that the alert service is running before it sends
  anything. Tier 3 steps other than live containment plans are only recorded as approved. Containment plans
  (Milestone 2, Wave C) run only in live mode, inside a war-room seal, after two distinct people approved on two
  enrolled devices; see [THREAT-MODEL-alert-service.md](THREAT-MODEL-alert-service.md) section 9 and
  `docs/dev/MILESTONE2-WAVE-C-CONTRACT.md` section 8.
- **Signed policy.** The policy wizard builds a policy only from fixed lists (Axoltek's own step classes,
  in-scope devices, at most 30 days, at most 50 uses), shows it in plain words, and signs it with the
  engagement's operator key; the passphrase is sent once over the loopback connection, used to unlock the
  key and dropped, never stored or logged. If the engagement has no operator key, the wizard can create one:
  it needs a typed name and a passphrase of at least 10 characters (never an unencrypted key), never rotates an
  existing key, needs a readable scope (which it signs at once, so the app no longer changes it) and refuses
  while a run is in progress. The catalogue-signing key for fix commands is not created by the app (owner
  key ceremony). "Unattended" cannot be chosen, so nothing Tier 2 runs while nobody is at the app.
- **AI and approvals.** AI cannot approve, sign or add anything here: it may only propose, and every card
  is built and tiered by Axoltek's code. Fix commands are not run in this version (plans only).
- **Edited files (residual risk).** As with the run feed, an edit to the newest line of the approval list
  cannot be seen from the hash chain alone. Execution does not rely on it: every ticket is signed by the
  session key and is checked against the step's own values again before anything runs, so an edited item
  or ticket is refused. A broken chain is shown on the card and stops the list from being used.

## Addendum: predict and watch (Wave 4, Unreleased)

- **Assets added:** predicted routes and stage coverage (`swarm/routes.json`, `swarm/coverage.json`), the
  watch heartbeat and state (`swarm/watch.json`), imported log files and their index (`swarm/imports/`), the
  approvers and public address of the alert service (`alerting.json`, including each person's phone topic,
  which works like a password) and the per-user watch settings (`gui-settings.json`, `swarmWatch`).
- **Watch child.** Started only by **Start watching** after the person chose watch mode in the card and
  accepted the usage agreement; refused while STOP is present or another watch is running. The app checks
  the command itself (our Python, the `watch` subcommand, never `--attended` or `--ticket-key-stdin`), so
  the child can only do Tier 1 checks and write cards. It uses local AI only when the Defence AI settings
  allow it for a session with nobody at the app and the AI release check passed; otherwise fixed rules. The
  app keeps track of the child, stops it on **Stop watching**, STOP and app exit, and its watchdog ends a
  child whose heartbeat is stale.
- **Windows task.** Made only after the person confirmed (`confirm: true` is required by the server as well
  as the dialog), with a typed name recorded. One task per engagement, run as the signed-in user with
  least privilege and no stored password, starting one light pass (`--speed gentle --once`). Only
  `schtasks.exe` is run, with a fixed argument list and no shell. Someone who can already change the
  user's scheduled tasks could point the task elsewhere; that is outside the app's boundary. Tests and the
  E2E run use a fake task runner, so nothing is registered on the test computer.
- **Alert service start / stop.** The app starts the service with a fixed command that listens on this
  computer only and tracks the child it started; **Stop** refuses a service the app did not start. The
  public address must be https, or http on this computer or a private network address. Phone topics are
  returned only on request (**Show phone setup**) with `Cache-Control: no-store`, and never logged.
- **Log import (untrusted input).** The body length is checked before anything is read (64 MB limit), the
  content type must be `application/octet-stream`, the file name is used only as a label, and the file is
  parsed as data by fixed parsers; it is never run, and its text never becomes a command or an AI
  instruction. Text from imported logs is shown with `textContent` only. The E2E test imports a file with
  HTML and prompt-injection text and checks that nothing runs and nothing is added to the page.
- **Tarpit file.** Offered as a download to review, never applied by the app. The name must match a strict
  pattern and the path must stay inside the engagement's `swarm/tarpit` folder (256 KB limit, `nosniff`).
- **Predictions are labelled as predictions.** Routes are built from the engagement's own results and are
  shown and reported as predictions, not events. The public report shows numbered routes only, without
  device names.
- **Residual risks.** Watch mode runs between runs on the owner's computer while the app is open; a
  compromised local user account could use it as that user (same boundary as the rest of the GUI). The
  decoy auto-response opt-in still has no app panel (read only).

## Addendum: respond and close the loop (Wave 5, Unreleased)

- **Assets added:** the owner's fix catalogue key and the signed list of fixes (`~/.axoltek/catalogue-trust`),
  the results of fixes that ran (`swarm/exec-results.jsonl`, chained to the approval logs), response packages,
  decoy plans, sample-attack results and the safety box check record.
- **Key ceremony.** Performed only by the owner, in the GUI: read the list, type a name and a passphrase of at
  least 12 characters twice, tick that the list was read, confirm, sign. The server checks the list
  fingerprint the person reviewed, so a list changed after reading cannot be signed. The passphrase is sent
  once over the local connection, cleared from the page straight away, never logged, never returned and never
  written to disk; tests check this with a marker passphrase. Tests and the E2E run perform the ceremony
  only in a temporary sandbox folder, never on the real key store, and no agent performs it on the owner's
  behalf. Withdrawing the key stops every fix; a changed list stops every fix until it is signed again.
- **Execution.** Commands come only from the fixed, signed list, never from an AI. A fix runs only on this
  computer, only after a person approved its card (Tier 3 needs two different people; Tier 2 without a
  signed policy is a recommendation only) and only when a person presses **Do approved steps now**; never
  unattended. Each fix has a check before, a check after and an undo; results are hash-chained and the app
  shows when a chain no longer matches. **Undo this fix** only makes a new card.
- **Two-person release.** Response packages and decoys need two different people. Axoltek never isolates a
  device itself and never places a decoy; a person does, and records it. Every decoy has an end date.
- **Sample attacks.** Made-up events are played through the detection rules inside the app. Nothing is sent
  over the network and no device is touched.
- **Script safety box.** AI help is off by default. AI check scripts run only while a person is at the app
  (and never on Gentle) until the safety box check has passed; only then can the owner allow them while away.
  The check uses one harmless test program through injectable backends; tests use fakes, so nothing on the
  test computer is changed and no background service is started. The firewall rule is shown, never added.
- **Downloads.** Response files are served only from a fixed allow-list of names inside the engagement, as
  attachments with `Cache-Control: no-store` and `nosniff`.
- **Residual risks.** Someone who can already act as the owner on this computer and knows the passphrase can
  sign a list; the key protects against changes to the list, not against the owner's own account. The safety
  box is only as strong as the operating system features it uses; when a check cannot be made the box stays
  unverified and scripts stay attended-only.

## Addendum: tool installs and local engagement folders (Unreleased)

- **One-click installs.** The GUI offers an install only when `resolve_install_plan` finds an
  available, validated method (same priority and rules as `install.ps1` / `install.sh`). New
  `release` channel (Windows): official `https://github.com/<org>/<repo>/releases/download/`
  URLs only, SHA-256 pinned in `tools.json` at review time (never fetched from the release at
  install time), verified before the archive is opened, exactly one named `.exe` extracted to a
  name chosen by the installer (no archive paths, `..` entries or links honoured), and never
  executed. The installer runs with `-NonInteractive` and stdin closed, so it cannot hang on a
  hidden prompt; unpinned PowerShell Gallery installs stop instead of trusting the gallery.
  After an install, only fixed per-user tool folders and the user's own registry PATH are
  searched, and only the folder that holds the detected binary is added to the GUI's PATH.
- **Local engagements (DOM-15).** `local:<slug>` resolves under one per-user folder only
  (`[A-Za-z0-9._-]`, max 64; realpath + commonpath + direct-child check, so symlinks and
  junctions that leave the folder are refused). The run blocks only when the engagement folder
  is synced; nothing run-related is written under the repository. The override reason is
  stripped of control characters and capped at 300 characters before it reaches logs or the
  runner command line, and it is recorded with the approver name.
