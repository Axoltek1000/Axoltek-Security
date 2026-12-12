<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Configuration: environment variables

Axoltek needs no environment variables for normal use: the GUI, the runners and the report engine
work with their defaults. This page lists every `AXOLTEK_*` variable the code and configuration templates under `tools/` and `data/` read, so you can see
what changes behaviour and what carries a secret.

**Security-sensitive** marks a variable that either holds a secret or turns on something that sends
data off the machine or weakens a check. Never put a secret variable in a shell profile, a script
in the repository or a CI log. The runners pass credentials to child processes through the process
environment or stdin only (never on the command line or on disk) and remove them afterwards.

Adding a variable? Add a row here in the same pull request (see `CONTRIBUTING.md`, section 4).
`tools/axoltek/tests/test_configuration_doc.py` checks this page against the code and fails when:

- a name that starts with `AXOLTEK_` appears in a code or configuration file under `tools/`, a
  configuration template under `data/` (such as `data/alerting/alerting.template.json`) or a root
  `easy-*` launcher, and is not on this page;
- a name on a line that reads or sets the environment (`os.environ`, `getenv`, `env.get(...)`,
  `$env:`, `${NAME:-...}`, a `*_ENV = "..."` constant and similar) has no table row here, unless it
  is listed under [Names that are not environment variables](#names-that-are-not-environment-variables);
- a table row names a variable that nothing under `tools/` or `data/` uses any more.

## Normal use and advanced use

Normal use never needs an environment variable. Each row below falls into one of two groups:

- **Normal use: set by a GUI control.** The app sets these for one run and removes them afterwards;
  you never type them. They are the credentialed-collection variables (`AXOLTEK_CRED_USER`,
  `AXOLTEK_CRED_PASS`, `AXOLTEK_CRED_DOMAIN`, typed into the Windows sign-in step), the SSH variables
  (`AXOLTEK_SSH_USER`, `AXOLTEK_SSH_KEY`, `AXOLTEK_SSH_AGENT`, `AXOLTEK_SSH_AGENT_PUB`, chosen in the
  Linux sign-in step) and `AXOLTEK_SSH_SUDO`, an internal transport the runner sets from the
  **Use administrator (sudo) read-only checks on Linux for this run** tick box (console:
  `-AllowSudoThisRun`). The sudo double opt-in is unchanged: the scope must also allow it.
- **Normal use: Report AI settings.** The **Report AI settings** box on the dashboard (local model,
  *Reword fix steps with local AI*, *Translate the report text with local AI*, *Also translate into
  other languages*) replaces `AXOLTEK_REMEDIATION_LLM`, `AXOLTEK_REMEDIATION_MODEL`,
  `AXOLTEK_LLM_BODY_TRANSLATE`, `AXOLTEK_TRANSLATE_MODEL` and `AXOLTEK_CLOUD_TRANSLATE`. The app saves
  the choice in its per-user settings file (`gui-settings.json` in the per-user state folder) and
  sets these variables only for the runs and report re-renders it starts. Everything is off by
  default. The local options stay greyed out until a local model is installed and chosen.
  *Also translate into other languages* sets `AXOLTEK_CLOUD_TRANSLATE` (the name is historical): it
  lets the SAME local model translate into ja/ko/zh/fr/de/it/pt, where it is less reliable; nothing
  is sent to a cloud service, and it only works together with local body translation. The Ollama
  address is confined to this computer: an `OLLAMA_HOST` that is not a loopback address is ignored
  by the GUI and by the report renderer. **The GUI setting wins:** a value of these variables inherited from the console that
  started the GUI is removed at start-up and never applies silently. The rows in the table below
  describe the console (advanced) use without the GUI.
- **Advanced / console only.** Every other variable on this page: operator settings, the alert
  service adapters' secrets, values the platform sets for its own child processes, and the
  maintainer, build and test variables. A person who uses only the app never needs them.

## Advanced / console only: operator settings <!-- advanced -->

| Variable | Purpose | Default | Read by | Security-sensitive |
|---|---|---|---|---|
| `AXOLTEK_DEBUG` | `1` makes the GUI log the exception type of failures that best-effort code otherwise swallows (to the console and the GUI log file). | off | `tools/gui_server.py` | No (no secrets are logged) |
| `AXOLTEK_LLM_BODY_TRANSLATE` | **Experimental.** `1` lets a language model machine-translate the report body (finding titles, descriptions, fix steps and the AI narrative written by `Invoke-AiSynthesis.ps1`) of the posture report, its Markdown copy and the remediation plan. Off by default: the body is shown in English in every language, the headings, labels and catalogue text are translated, and each non-English report says so. With it on, the local model handles Spanish only, other languages also need `AXOLTEK_CLOUD_TRANSLATE=1`, translated text is labelled as machine-translated, and the audience versions stay English. Output is not deterministic and is not reviewed. | off (body in English) | `axoltek/report/renderer.py`, `tools/Invoke-AiSynthesis.ps1` | Yes (changes report content) |
| `AXOLTEK_CLOUD_TRANSLATE` | `1` also allows report body translation into the languages the local model is less reliable for (ja/ko/zh-*/fr/de/it/pt); for the report body it only takes effect together with `AXOLTEK_LLM_BODY_TRANSLATE=1`. The name is historical: the report body is translated by the same LOCAL Ollama model (the address is confined to this computer; a non-loopback `OLLAMA_HOST` is ignored), so this setting by itself sends nothing anywhere. The AI narrative (`Invoke-AiSynthesis.ps1`) follows the same language rule; which model writes the narrative is chosen by the AI synthesis step, not by this setting. GUI: *Also translate into other languages*. | off | `axoltek/report/renderer.py`, `tools/Invoke-AiSynthesis.ps1` | Yes (less reliable wording) |
| `AXOLTEK_TRANSLATE_MODEL` | Local Ollama model used for report body translation when `AXOLTEK_LLM_BODY_TRANSLATE=1`. | `llama3.2:3b` | `axoltek/report/renderer.py` | No |
| `AXOLTEK_REMEDIATION_LLM` | `1` lets the local model write the wording of Tier 1 guided remediation steps. Commands always come from the fixed safe map in `data/remediation-commands.json`, never from model text. | off | `axoltek/report/renderer.py` | Yes (changes report content) |
| `AXOLTEK_REMEDIATION_MODEL` | Local Ollama model used when `AXOLTEK_REMEDIATION_LLM=1`. | `llama3.2:3b` | `axoltek/report/renderer.py` | No |
| `AXOLTEK_CATALOGUE_PUBKEY` | An extra trusted public key for verifying the signed remediation catalogue (checked alongside `<engagement>/operator.pub` and `data/keys/remediation-catalogue.pub`). | none | `axoltek/remediation/catalogue.py` | **Yes** (trust anchor) |
| `AXOLTEK_KEY_PASSPHRASE` | Passphrase for the operator signing key: signing scopes and approvals, collector slices and bundles, and (with `--sign`) the auditor evidence pack manifest. Set only by the wrappers for one child process, then removed. Prefer the interactive prompt or `--passphrase-stdin`. | none | `axoltek/trust/keys.py`, `axoltek/distributed/bundle.py`, `axoltek/report/auditor_pack.py`, `axoltek/report/cli.py`, `tools/runner/Export-CollectorBundle.ps1`, `New-CollectorScope.ps1` | **Yes** (secret) |
| `AXOLTEK_PACK_KEY_PASSPHRASE` | Passphrase for the key that signs home remote packs. | none | `axoltek/home/pack.py` | **Yes** (secret) |
| `AXOLTEK_TOOLS_HOME` | Folder where `install.sh` / `Reset-Workspace.ps1` keep per-user scanning tools. | `~/.axoltek-tools` | `tools/install.sh`, `tools/Reset-Workspace.ps1` | No |
| `XDG_DATA_HOME` | Linux only: base of the per-user engagements folder (`$XDG_DATA_HOME/axoltek/engagements`). Not an `AXOLTEK_*` variable; listed because it changes where engagements live. | `~/.local/share` | `tools/gui_server.py`, `tools/runner/CloudSync.ps1` | No |
| `AXOLTEK_PYTHON` | Python interpreter for the Tier 2/3 respond-lane helpers. | `python` on `PATH` | `tools/Invoke-Tier2And3Validation.ps1` | No |
| `AXOLTEK_INTERACTSH_TOKEN` | Auth token for a self-hosted interactsh (OAST) server. The variable name can be changed in the scope's `oast.token_env`. | none | `tools/runner/Start-Interactsh.ps1` | **Yes** (secret) |
| `AXOLTEK_GRAPH_TOKEN` | Microsoft Graph token for the alert service's Entra adapter (name configurable as `tokenEnv`). | none | `axoltek/alerting/executor.py` | **Yes** (secret) |
| `AXOLTEK_OPNSENSE_KEY`, `AXOLTEK_OPNSENSE_SECRET` | OPNsense API key and secret for the alert service's firewall adapter (names configurable as `keyEnv` / `secretEnv`). | none | `axoltek/alerting/executor.py` | **Yes** (secret) |
| `AXOLTEK_BLOCK_WEBHOOK_URL`, `AXOLTEK_BLOCK_WEBHOOK_TOKEN` | URL and bearer token for the alert service's generic webhook block adapter (names configurable as `urlEnv` / `tokenEnv` in the alerting config, `data/alerting/alerting.template.json`). | none | `axoltek/alerting/executor.py` | **Yes** (secret) |

## Credentialed collection (sign-in scans of Windows and Linux hosts)

These are read only during a credentialed run (`run-engagement.ps1 -CredentialedScan`, Phase 5). They
live for one run and are removed afterwards. Before any host is contacted, the shared gate
(`axoltek/safety/cred_gate.py`) and the authorization record check (`axoltek/safety/authorization.py`)
must pass, whatever these variables say. Details: `docs/CREDENTIALED-DEPTH-DESIGN.md` sections 5.3 to 5.5.

| Variable | Purpose | Set by | Read by | Security-sensitive |
|---|---|---|---|---|
| `AXOLTEK_CRED_USER`, `AXOLTEK_CRED_PASS`, `AXOLTEK_CRED_DOMAIN` | Windows (WinRM) service-account user name, password and optional domain, typed into the GUI for one credentialed run. The password reaches the PowerShell child on stdin only: `AXOLTEK_CRED_PASS` is removed from the child's environment. The variables alone start nothing: the runner also needs `-CredentialedScan`, which `easy-run.ps1` passes only on a Tier 2 or 3 run that executes. | `tools/gui_server.py` for one run (removed again when the run ends); for a command-line `easy-run.ps1` run, you, in the shell that starts it | `tools/runner/run-engagement.ps1` (only to decide whether to start the collector), `axoltek/patch/remote_patch.py` | **Yes** (secret) |
| `AXOLTEK_SSH_USER` | Linux (SSH) account name for the read-only SSH collector. | the GUI's Linux sign-in step, for one run (any `AXOLTEK_SSH_*` already in the environment is removed first); for a command-line `easy-run.ps1` run, you, in the shell that starts it | `tools/runner/run-engagement.ps1`, `axoltek/patch/linux_ssh.py` | Yes (account name) |
| `AXOLTEK_SSH_KEY` | Path to the private key file for SSH key sign-in. Only the path is passed to `ssh -i`; the key itself is never read into Axoltek, logged or stored. | as above | `tools/runner/run-engagement.ps1`, `axoltek/patch/linux_ssh.py` | **Yes** (points at a secret) |
| `AXOLTEK_SSH_AGENT` | `1` uses a key held by your running ssh-agent instead of a key file. | as above | `tools/runner/run-engagement.ps1`, `axoltek/patch/linux_ssh.py` | No |
| `AXOLTEK_SSH_AGENT_PUB` | With `AXOLTEK_SSH_AGENT=1`: path to the `.pub` file of the one agent key to offer (`IdentitiesOnly=yes`, so no other agent key is tried). | as above | `axoltek/patch/linux_ssh.py` | No (public key) |
| `AXOLTEK_SSH_SUDO` | Internal: set by the runner for its own child processes, never by you. In the app, tick **Use administrator (sudo) read-only checks on Linux for this run** under **Ready to run?**; on the console, pass `-AllowSudoThisRun` to `easy-run.ps1`. `1` is the run-time half of the sudo double opt-in. The allow-listed `sudo -n` commands run only when this is `1` **and** `scope.json` `credentialedScope.linux.sudoAllowed` is `true`. Any other value means off. | as above | `axoltek/safety/cred_gate.py` | Yes (widens what is collected) |

The read-only cloud posture step of the same phase uses each provider's standard variables instead
(`AWS_ACCESS_KEY_ID`, `AZURE_CLIENT_ID`, `GOOGLE_APPLICATION_CREDENTIALS` and their companions). The
GUI sets them for one run only and removes them afterwards; they are not `AXOLTEK_*` variables.

There is no SSH password variable: the Linux collector signs in with a key only. A test passes a
made-up `AXOLTEK_SSH_PASSWORD` and checks that it is ignored and nothing is started. The SSH child
process gets a minimal environment with every `AXOLTEK_*` variable removed.

**Fixed on purpose (no variable):** the vulnerability feed URLs and their allowed hosts
(`axoltek/intel/feed_fetch.py`), the collector time limits and output caps, the Linux and sudo command
allow-lists (`axoltek/patch/linux_commands.py`) and the SSH options are constants in the code, so a
changed environment cannot widen them. The feed cache folder is `data/intel-cache/` and can be
changed per command with `--cache-dir` (`python -m axoltek.intel.vuln_content_sync`,
`host_vuln_match`, `eol`, and `--cache-dir` on the aggregator). The SSH host-key store is the
engagement file `credentialed/ssh-host-keys.json` (see the files table below); each run writes its
own private `known_hosts` from those pins under `evidence/credentialed/<run_id>/` and never reads or
changes your own `~/.ssh/known_hosts` or ssh config (`ssh -F none`). Auditor evidence pack
options are command-line flags of `python -m axoltek.report.cli` (`--frameworks`, `--include-evidence`,
`--include-authorization-doc`, `--sign`, `--passphrase-stdin`), not variables.

## Set by the platform for its own child processes (do not set them yourself) <!-- advanced -->

| Variable | Purpose | Set by | Read by | Security-sensitive |
|---|---|---|---|---|
| `AXOLTEK_TARGET_HOST` | The one host a read-only WinRM probe runs against. | `axoltek/patch/remote_patch.py` | the same module's PowerShell child | No |
| `AXOLTEK_BROKER_PORT`, `AXOLTEK_BROKER_TOKEN` | Port and bearer token of the local guard broker that AI-generated probe scripts must call. | `axoltek/gate/runner.py` | `tools/gate/ProbeLibrary.ps1` | **Yes** (token) |
| `AXOLTEK_ENGAGEMENT_DIR` | Engagement folder for a gated probe script. | `axoltek/gate/runner.py` | `tools/gate/ProbeLibrary.ps1` | No |

## Maintainer, build and test only <!-- advanced -->

| Variable | Purpose | Read by | Security-sensitive |
|---|---|---|---|
| `AXOLTEK_LEAK_PATTERNS_FILE`, `AXOLTEK_LEAK_HASHES_FILE` | Location of the maintainer's private, git-ignored leak deny-list (default `.local-audit/`). Some tests also read the patterns file to check their fixtures. | `tools/Export-PublicRelease.ps1`, `tools/axoltek/tests/test_home_r2_*.py` | Yes (the file contents are private) |
| `AXOLTEK_EXPORT_DIR` | Use an existing public export instead of creating one. | `tools/packaging/build-deb.sh`, `build-pkg.sh` | No |
| `AXOLTEK_ALLOW_WORKTREE` | `1` builds a package from the working tree instead of the leak-gated export (local test builds only; never distribute). | `tools/packaging/build-deb.sh`, `build-pkg.sh` | **Yes** (skips the leak gate) |
| `AXOLTEK_GPG_KEY` | GPG key id that signs the `.deb`. | `tools/packaging/build-deb.sh` | No (the key stays in the keyring) |
| `AXOLTEK_PKG_SIGN_IDENTITY` | Developer ID that signs the macOS `.pkg`. | `tools/packaging/build-pkg.sh` | No |
| `AXOLTEK_PAIR_PIN` | Pairing PIN for the hardware acceptance harness (typed by the operator; prefer `--pin`). | `axoltek/rf/acceptance_v29.py` | **Yes** (secret) |
| `AXOLTEK_REFUSED_PORTS` | Comma-separated serial ports the hardware acceptance harness must never open. | `axoltek/rf/acceptance_v29.py` | No |
| `AXOLTEK_REGEN_GOLDEN` | `1` rewrites the remediation exporter golden files (review the diff before committing). | `tools/axoltek/tests/test_remediate_exporters.py` | No |
| `AXOLTEK_E2E_SANDBOX` | Test hook, set by the GUI E2E and screenshot harnesses: the throwaway sandbox folder, which must be a sub-folder of the system temp directory, where the GUI runs against simulated hosts and replayed feeds. The test-only launcher refuses to start without it. The audit-anchor store also reads it, only to REFUSE: while it is set, an anchor folder outside the temp directory is never written (a helper that lost its sandbox home cannot touch the real profile). | `tools/tests/e2e/gui_sim_launcher.py`, `tools/axoltek/agent/audit_anchor.py`, `tools/axoltek/tests/test_e2e_launcher.py` | No (test-only; it can only refuse, it enables nothing) |
| `AXOLTEK_TEST_RUN` | Test hook, set for the whole pytest session by `tools/axoltek/tests/conftest.py`. While it is set the audit-anchor store refuses any folder outside the system temp directory, so no test, module fixture or background thread can write anchors into the real profile. | `tools/axoltek/tests/conftest.py`, `tools/axoltek/agent/audit_anchor.py` | No (test-only; it can only refuse, it enables nothing) |
| `AXOLTEK_SHOTS_GUI_PORT` | Test hook, set and read only inside the screenshot capture's own launcher child (`tools/tests/capture-gui-screenshots.mjs`, never by the product): the GUI port that is the one loopback port a screenshot run may connect to, so a local service on another port cannot shape a picture. Set from the child's first argument; you do not set it yourself. | `tools/tests/capture-gui-screenshots.mjs` | No (test-only; enables nothing in the product) |
| `AXOLTEK_HARNESS_OAST_TOKEN` | Fixed test token used by the guard harnesses. | `tools/tests/Test-GuardArgs.ps1`, `tools/tests/test-guard-args.sh` | No (test value) |
| `AXOLTEK_I18N_STRICT_FINAL` | `1` turns the translation test into its final gate: any recorded translation gap in `tools/axoltek/locales/_meta/_known_gaps.json` (or the file existing at all) fails. Without it the test runs in ramp mode. | `tools/axoltek/tests/test_i18n_parity_strict.py` | No |
| `AXOLTEK_BROWSER_TESTS` | `1` runs the headless-browser half of the war-room gate 3 test inside pytest when `CI` is set (the GUI E2E CI job sets it). Outside CI the test runs whenever Node and a local Chrome or Edge are found. | `tools/axoltek/tests/test_wave_d_warroom_gate3.py`, `.github/workflows/ci.yml` | No (test-only) |
| `AXOLTEK_OVERCLAIM_STRICT` | `1` makes the overclaim lint fail on any allow-list entry still marked `pending` (release gate). | `tools/axoltek/tests/test_overclaim_lint.py` | No |
| `AXOLTEK_PRIVATE_STD_TITLES` | Path to the maintainer's private, never-committed list of licensed standard titles; enables the check that no control text copies a standard word for word. Skipped when unset. | `tools/axoltek/tests/test_no_verbatim_standard_text.py` | Yes (the file is licensed, private material) |

## Names that are not environment variables

Some `AXOLTEK_*` names in the code are constants, template placeholders or output markers:

- `AXOLTEK_SUBMENUS`, `AXOLTEK_TRANSMIT_SUBMENUS`: device menu tables (Python and dashboard constants).
- `AXOLTEK_LOGO_URI`: a Python constant in `tools/gui_server.py` holding the logo data URI.
- `__AXOLTEK_LOGO_IMG__`, `__AXOLTEK_SCRIPT_HASH__`: report template placeholders.
- `AXOLTEK_RESULT`: the prefix of the one-line JSON result that `install.ps1` / `install.sh` print and
  the GUI parses.
- `AXOLTEK_CRED` and `AXOLTEK_SSH` on their own (also written `AXOLTEK_CRED_*` in comments): name
  prefixes that tests search for (for example, to prove the runner's re-match path never touches
  credentials).
- `AXOLTEK_SSH_PASSWORD`: a made-up name used only by a test to prove that no SSH password path exists.

## Advanced / console only: adaptive defence switch <!-- advanced -->

Normal use: the GUI tick box **Adaptive defence (Tier 1, automatic safe checks)**, just above the Run
button, turns it on for one run. It is off by default and never remembered. No environment variable
turns it on.

From a console the same is the switch `-AdaptiveAgent` on `tools/easy-run.ps1` or
`tools/runner/run-engagement.ps1`. It only applies to an executed run (it is ignored for Plan only and
for `-RematchOnly`). After collection and before offline matching the runner calls
`python -m axoltek.swarm run <engagement> --mode per-run --tier 1` (plus `--no-network` in demo mode).
Wave 1 is rule-based and uses no AI; only Tier 1 actions run, everything else is written down as a
recommendation for a person. The Defence console tab shows the run, and STOP (the emergency stop)
ends it.

Wave 2 adds three Advanced parameters that the app sets from its **Defence AI settings** card (normal
use never needs them):

- `-AdaptiveAi off|local` (default `off`): `local` lets a checked local AI model help, as saved in the
  card. The app writes the run's AI settings into the engagement's `swarm` folder before the run starts;
  without that file, or when it is not valid, the run uses fixed rules only.
- `-AdaptiveSpeed gentle|normal|fast` (default `gentle`): how many model calls a round may make and its
  time limit. It never changes what may run (Tier 1 only).
- `-AdaptiveAttended`: the app sets it only for a run a person started in the app (never for a
  schedule). AI-written check scripts additionally need Normal or Fast and a fresh "present" signal
  from the open app.

The runner passes them on as `--ai`, `--speed` and `--attended`, only with `-AdaptiveAgent` on an
executed run. A loopback `OLLAMA_HOST` (Advanced) is the address of the local AI service; any other
address is ignored. No parameter or variable can switch on cloud AI, AI-written scripts or Tier 2.

Wave 3 adds one more Advanced switch that the app sets itself (normal use never needs it):

- `-TicketKeyStdin`: the app passes the public half of its session approval key on the
  runner's standard input, one line, read once at the start. The runner hands it on to
  `python -m axoltek.swarm run` (and `apply` for **Do approved steps now**) as `--ticket-key-stdin`. It is
  never written to a file, a log or an environment variable. Without it nothing a person approved is run;
  Tier 1 steps and new cards still work. `tools/easy-run.ps1` passes it through only with
  `-AdaptiveAgent` on an executed run.

Approving steps, the phone link for a second person and the signed Tier-2 policy are done only in the
app's **Needs your OK** and **Signed Tier-2 policy** cards; no parameter or variable can approve a step or
sign a policy.

Wave 4 adds watch mode, the Windows task, the alert service and log import. All of it is set up in the
Defence tab (**Watch mode**, **Alerts and second person**, **Import logs**); none of it needs a
variable or a file. For reference only:

- The app's watch settings are kept per user in `gui-settings.json` under `swarmWatch`
  (`enabled`, `speed` = `gentle|normal|fast`, `schedule.on`, `schedule.cadence` = `daily|weekly`,
  `schedule.time` = `HH:MM`). Watch mode is off until you choose **Per run and watch between runs** in the card.
- **Start watching** runs `python -m axoltek.swarm watch <engagement> --speed <speed> --ai off|local` as a child
  of the app, on this computer only. It never gets `--attended` or `--ticket-key-stdin`, so it can only do Tier 1
  safe checks and write cards for a person; it writes a heartbeat the app shows, and the app stops it (and
  kills it if the heartbeat is stale) on **Stop watching**, on STOP and when the app closes. Local AI is used
  only when the **Defence AI settings** card allows it and the release gate passes.
- **Keep watching when the app is closed** asks first, then registers one Windows task (with `schtasks.exe`,
  no shell) that runs `python -m axoltek.swarm watch <engagement> --speed gentle --once` as you, with
  least privilege and no stored password. **Remove the Windows task** asks first and deletes it. Nothing else in the
  computer's task list is changed.
- The alert service is started and stopped by **Start the alert service** / **Stop the alert service** in
  **Alerts and second person**. The
  copyable `python -m axoltek.alerting serve` line under **Advanced** in the Devices tab is for people who
  run it by hand; it listens on this computer only.
- `python -m axoltek.swarm import-log <engagement> <path> [--kind <kind>]` imports one exported log
  file from a console, the same as **Import logs**. Files are read as data, never run; the limit is
  64 MB per file.
- No parameter or variable can make watch mode approve a step, run Tier 2 or Tier 3, or run AI-written
  scripts without a person.

- `packages.cosignLinkTtlMinutes` (alert service settings, advanced): how long a phone link for a second
  person stays valid. Default 15 minutes, at most 60; a link also ends when its card ends. You do not need to
  change it for normal use.

Wave 5 adds the fix catalogue key, fixes that ran, response drafts, decoys, the sample attacks and the
script safety box. All of it is done in the Defence tab; none of it needs a variable or a file. For
reference only:

- The key and the signed list are kept per user under `~/.axoltek/catalogue-trust`. The passphrase is
  never written to disk, logged or sent back by the app. There is no variable or file that makes or
  replaces the key: only the owner, in the **Fix catalogue key** card, does that.
- Fixes run only inside **Do approved steps now** (`python -m axoltek.swarm apply <engagement> --attended`).
  Its `--exec-outbox <file>` option is for tests only: the run then records each command instead of running
  it. No parameter can make a fix run without the owner's key, an approval and the fixed list of fixes, or on
  any computer other than this one.
- **Advanced: firewall rule for the safety box** shows a Windows firewall rule you may add yourself to block
  network access for the safety box's helper program. The app never adds, changes or removes firewall rules.
  If this computer offers no rule, the card says so.
- For developers and tests only, the app reads a few injectable fakes (the ceremony folder, the safety box
  folder, test backends and a test launcher). They are set by the test harness, never by users, and the real
  safety box is never started by the test suite.

## Files that hold configuration

| File | What it controls |
|---|---|
| `tools/aup-policy.json` | Version of the acceptable-use policy that operators must accept (GUI and `easy-run.ps1`). |
| `data/model-policy-profiles.json`, `data/model-catalog.json` | Jurisdiction policies and the vetted model list for local model downloads. |
| `data/remediation-commands.json` | The fixed safe command map for remediation steps. |
| `<engagement>/scope.json` | What may be tested, at which tier, and reporting consent (`reporting.aiProcessing`, `reporting.credentialDisclosure`). Credentialed runs also use `credentialedScope` (including `linux.sudoAllowed`), the `authorization` record (who approved signed-in access, on what basis) and `reporting.frameworks` / `reporting.cde` for the framework gap views. |
| `<engagement>/credentialed/ssh-host-keys.json` | Approved SSH host-key pins (one per host). Written only by `patch/ssh_hostkeys.save_pins` / `approve_pins` after operator approval (GUI step 3 "Save trusted servers"), with a hash-anchored copy in the evidence chain; a pin file that does not match its anchor stops the SSH collector. |
| `data/intel-cache/` (`msrc/`, `osv/`, `eol/`, `nvd/`, `manifest.json`) | Downloaded vulnerability and end-of-life data, and `manifest.json`, its licence and freshness record. The `msrc/`, `osv/`, `eol/` and `nvd/` folders are runtime downloads: never committed or shipped. The small attributed seed files and the initial `manifest.json` ship with the repository. |
| `data/hardening/windows.json`, `data/hardening/linux.json` | Declarative hardening rules checked against collected host configuration. Rule texts are English; per-language text goes in an optional per-rule / per-control `i18n` map (not present in the shipped files yet; filled in the P4 translation pass; see CREDENTIALED-DEPTH-DESIGN.md sections 3.9 and 3.11). |
| `data/controls/*.json`, `data/check-control-map.json` | Framework control catalogues and the check-to-control map used by the gap views and the auditor pack. Control titles are English data today; per-language text goes in an optional per-rule / per-control `i18n` map (not present in the shipped files yet; filled in the P4 translation pass; see CREDENTIALED-DEPTH-DESIGN.md sections 3.9 and 3.11). |
| `~/.axoltek/aup-ack.json` | The accepted policy version and time (no personal data). |
| `~/.axoltek/keys/` | Operator private signing keys (outside every engagement folder). |
| `tools/tools.json` | The tool catalogue: install methods per OS, version pins, `release` assets with pinned SHA-256, and `detect` names used to tell whether a tool is installed. |
| `tools/tool-install-guides.json` | The manual install steps shown by the GUI's **i** button (reviewed data, rendered as text). |
| `~/.axoltek-tools/bin` | Binaries extracted from verified official releases; appended (never prepended) to the PATH of the GUI, `easy-run.ps1`, `run-engagement.ps1` and `check-prereqs.ps1`. Not on your own terminal's PATH unless you add it. |
| Per-user engagements folder | `local:<name>` engagements: `%LOCALAPPDATA%\Axoltek\engagements` (Windows), `~/Library/Application Support/Axoltek/engagements` (macOS), `$XDG_DATA_HOME/axoltek/engagements` or `~/.local/share/axoltek/engagements` (Linux). |
| `<engagement>/cloud-sync-overrides.jsonl` | Audit record of every DOM-15 cloud-sync override: `overrideBy` (the name and role typed in the override dialog), `engagementApprover` (the run form's approver, recorded separately), reason, provider, time. |
| `<user state dir>/axoltek-gui/gui.log` | The GUI console log (`%LOCALAPPDATA%` on Windows, `$XDG_RUNTIME_DIR` or `~/.cache` elsewhere). |
