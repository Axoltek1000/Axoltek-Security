<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Engagement data handling, retention and destruction

Engagement data is a map of how to breach the assessed environment. It also
usually holds personal information: staff account names, device owners, email
addresses, sometimes password hashes. This page sets the default rules for where
that data lives, how long it is kept, and how it is destroyed. A contract or the
client's own policy can make these rules stricter, never looser.

## 1. Where engagement data may live

**Allowed:** a local folder on a full-disk-encrypted drive (BitLocker, FileVault,
LUKS) on the assessment workstation, or a client-approved encrypted store.

**Not allowed by default:**

- **Consumer cloud-synced folders**: OneDrive (personal or "Known Folder Move" of
  Documents/Desktop), Dropbox, iCloud Drive, Google Drive. Anything written there is
  uploaded within seconds and kept in the provider's version history and recycle bin
  (OneDrive keeps deleted files for 30 days on personal accounts and up to 93 days
  on work accounts). Files On-Demand / "Free up space" does not stop the upload.
- **Git**, including a private repository. Git history is permanent, and clones,
  forks and backups keep it. `.gitignore` keeps `engagement/`, `scope.json`,
  evidence, findings and reports out, but it cannot protect files that are already
  tracked (for example under `examples/sample-engagement/`).
- **Chat tools, tickets and email** for raw evidence or credential material.

### Cloud-synced folders (OneDrive, Dropbox, Google Drive, iCloud, Box, ...)

What matters is **where the engagement folder is**: scans, evidence, findings, reports and
the activity log are all written there. The GUI's own log lives in your user profile
(`%LOCALAPPDATA%\axoltek-gui` on Windows), signing keys in `~/.axoltek/keys`, and the
repository itself only holds code and public threat-intelligence caches.

- **An engagement folder inside a synced folder blocks the run** (DOM-15). The GUI then
  shows a dialog instead of an error:
  - **Use a local folder (recommended).** One click creates a private per-user folder,
    copies only the control files the run needs (`scope.json`, `scope.md`, `retention.json`,
    `ai-policy.json`, `scope-proposals.json`, `approvals.json`, `operator.pub` and their
    `.sig` files, byte for byte so signatures stay valid), switches the GUI to it and shows
    the path. Evidence, findings and reports are **not** copied. If a local copy with the
    same `scope.json` already exists, the GUI switches to it instead of making another one,
    and it never reuses a local folder that already contains files.
  - **Override with a reason** (advanced). You tick "I am authorised to store this client's
    evidence in <provider>", type the name and role of the person who authorises the
    override and a reason of at least 10 characters. That name and role (`overrideBy`) and
    the reason are recorded in the GUI log, in the engagement's `activity-log.md` and in
    `cloud-sync-overrides.jsonl`. The run form's engagement approver is recorded in a
    separate field and is never named as the person who approved the override. The runner
    records the override in `activity-log.md` too.
    Use it only when the contract allows that cloud.
- **A synced repository with a local engagement folder is only a warning**: nothing from the
  run is written under the repository.
- **New engagements default to the local folder** when the repository is synced: the GUI
  preselects it, and `easy-run.ps1` / `new-engagement.ps1` use it when you do not pass
  `-EngagementDir`.

The per-user engagements folder is:

| OS | Folder |
|---|---|
| Windows | `%LOCALAPPDATA%\Axoltek\engagements\<name>` (not roamed, not moved by OneDrive Known Folder Move) |
| macOS | `~/Library/Application Support/Axoltek/engagements/<name>` |
| Linux | `$XDG_DATA_HOME/axoltek/engagements/<name>` (default `~/.local/share/axoltek/engagements/<name>`) |

The GUI refers to these as `local:<name>` and refuses any other absolute path, `..`, or a
link/junction that points outside the folder. If a device-management policy syncs that
folder too, the GUI says so and only the override remains.

Check where your repository is (read-only):

```powershell
tools\check-prereqs.ps1     # row "repo not cloud-synced"
```

If you used a synced engagement folder before, delete its evidence when you close out,
then empty the provider's recycle bin and remove old versions from its web interface,
otherwise the cloud copy remains.

## 2. What is kept, and for how long

Defaults (use the contract's values when they differ, and record them in the
"Data handling, retention & AI processing" block of `scope.md`):

| Data | Default retention | Notes |
|---|---|---|
| Credential material (hashes, cracked values, tokens, keys) | Destroy as soon as the client confirms resets, and within 7 days of report delivery | Never in the main report; see `password-and-credential-audit` |
| Sign-in accounts for credentialed checks (password, scan key) | Disable or delete the account, and remove the scan key's line from `authorized_keys`, when the engagement ends | Never stored by Axoltek; see section 6 |
| Credentialed evidence (`evidence/credentialed/`), inventory and settings (`assets/software-inventory.json`, `assets/host-config.json`, `assets/host-vuln-status.json`) | Same as raw evidence: 90 days after report delivery | Contains personal information (section 6) |
| SSH host-key approvals (`credentialed/ssh-host-keys.json` and its snapshots) | Same as the engagement | Part of the evidence chain |
| Vulnerability feed caches (`data/intel-cache/msrc/`, `osv/`, `eol/`) | Replaced on each update; delete whenever you like | Public data, not engagement data (section 7) |
| Raw evidence (`evidence/`, tool output, packet captures) | 90 days after report delivery | Long enough to answer questions and support a retest |
| Findings, `assets/`, `activity-log.md`, `approvals.json`, `scope.*` | 90 days after report delivery, then hand over or destroy | The activity log and approvals are the authorization record |
| Final report | As agreed with the client | The client owns it; keep only what the contract allows |
| Close-out record (section 4) | Kept by the assessor | Contains hashes and dates only, no findings |

`tools\new-engagement.ps1` records the retention period when it scaffolds an
engagement: `-RetentionDays <n>` (1-3650, default 90) writes `retention.json`
(`retentionDays` and a `destroyBy` date) and a "destroy by" line in `scope.md`. The
default destroy-by date is the creation date plus the retention period; change it to
report delivery plus the contract period once you know the delivery date. When
`new-engagement.ps1 -Force` is run on a folder whose destroy-by date has passed, it
warns and points to the close-out command in section 4. The runner does not yet
refuse to run past the destroy-by date (roadmap item 11), so check it yourself.

Only collect what the assessment needs. If you find personal records (HR files,
customer data), record that they exist, where, and how many; do not copy the
contents.

## 3. AI processing

AI synthesis is off by default (`-AiProvider none`). `auto` only uses a local
(loopback) Ollama. A cloud provider needs both `scope.reporting.aiProcessing`
(`allowed: cloud`, the provider list and `approvedBy`) and
`-IAcknowledgeThirdPartyTransfer`; identifiers are redacted before the call.
Sending findings to an offshore AI provider is a disclosure of client data (and
usually personal information) to a third party in another country. Get the client's
written approval first.

Reports are not sent to any AI model for translation by default: in a non-English
report the finding details stay in English and only the headings, labels and
catalogue text are translated. Machine translation of the report body is an
experimental opt-in (`AXOLTEK_LLM_BODY_TRANSLATE=1`, see `docs/CONFIGURATION.md`);
for languages other than Spanish it also needs `AXOLTEK_CLOUD_TRANSLATE=1`, which
sends report text to a third party. The AI narrative (`Invoke-AiSynthesis.ps1`) follows the
same gate: without `AXOLTEK_LLM_BODY_TRANSLATE=1` it is written in English whatever the
report language, and `AXOLTEK_CLOUD_TRANSLATE=1` alone does not change its language.

## 4. Close-out and destruction

### With the tool (preferred)

```powershell
# Archive: freeze, hash, bundle and verify. The working copy is kept.
tools\new-engagement.ps1 -EngagementDir .\engagement -Archive -ArchiveDestination D:\closeout

# Archive and then delete the working copy (asks for confirmation first):
tools\new-engagement.ps1 -EngagementDir .\engagement -Archive -ArchiveDestination D:\closeout -DestroyAfterArchive
```

`-Archive` does the following, and refuses to start if `-ArchiveDestination` is
inside the engagement folder, inside the repository or in a cloud-synced folder:

1. drops a `STOP` file in the engagement folder (freeze: the runner refuses to start);
2. writes `closeout-manifest.csv` (SHA-256, size and relative path of every file);
3. builds `<engagement>-closeout-<UTC time>.zip` in `-ArchiveDestination` and checks
   that every manifest entry is in the zip with the same size; if the check fails,
   the working copy is not touched;
4. writes `<bundle>.closeout.json` next to the bundle: the close-out record (bundle
   SHA-256, file count, dates, and later the destruction date and method; no
   findings), and prints the bundle's SHA-256.

**The bundle is not encrypted** (`"encrypted": false` in the record). Use a
destination on an encrypted, non-synced drive, and encrypt the bundle (for example a
7-Zip AES-256 archive, or the client's preferred method) before it leaves the
workstation; send the password by a different channel.

`-DestroyAfterArchive` deletes the working copy only after a verified archive, and
asks for confirmation (PowerShell `ShouldProcess`; `-Confirm:$false` skips the
prompt). It updates the close-out record with the destruction time and method. It is
a logical delete: the steps below for the Recycle Bin, cloud version history, SSDs
and backups stay manual, and so do hand-over (step 3) and destroying the local bundle.

### By hand (fallback)

Use this when the tool cannot run (for example no PowerShell on the host), or to do
the steps the tool leaves to you:

1. **Freeze.** Make sure no run is active and drop a `STOP` file in the engagement
   folder so nothing else writes to it.
2. **Bundle and hash** to a location outside the repository and outside any synced
   folder:

   ```powershell
   $eng    = ".\engagement"
   $bundle = "D:\closeout\ACME-closeout-$(Get-Date -Format yyyyMMdd).zip"   # encrypted, non-synced drive
   Get-ChildItem $eng -Recurse -File | Get-FileHash -Algorithm SHA256 |
     Select-Object Hash, @{n='Path';e={$_.Path.Substring((Resolve-Path $eng).Path.Length + 1)}} |
     Export-Csv "$eng\closeout-manifest.csv" -NoTypeInformation
   Compress-Archive -Path "$eng\*" -DestinationPath $bundle
   Get-FileHash $bundle -Algorithm SHA256
   ```

   Encrypt the bundle (for example a 7-Zip AES-256 archive, or the client's
   preferred method) before it leaves the workstation, and send the password by a
   different channel.
3. **Hand over** the bundle to the client contact named in `scope.md`, and give them
   the bundle's SHA-256 by a separate channel so they can check it.
4. **Destroy** the working copy once the client confirms receipt, or when the
   retention period ends:
   - delete the engagement folder and the local bundle;
   - empty the Recycle Bin, and any cloud recycle bin / version history if the data
     was ever in a synced folder;
   - on an SSD, deleting files on a BitLocker volume and letting TRIM run is the
     practical standard; for a stronger guarantee, destroy the volume's key
     (crypto-erase). Overwrite tools are not reliable on SSDs;
   - remove the data from any backups you control, or note when those backups expire.
5. **Record** the destruction in a short close-out record kept by the assessor:
   engagement name, what was destroyed, method, date, who did it, and the bundle's
   SHA-256. Do not keep findings in this record. (With the tool, add who did it and
   the manual steps to `<bundle>.closeout.json`.)

## 5. New Zealand: Privacy Act 2020 and related law

This is guidance, not legal advice. Check the engagement contract and, for public
sector clients, their records manager.

- **Personal information.** Account names, email addresses, device owners and
  password data about identifiable staff are personal information under the Privacy
  Act 2020. The Information Privacy Principles apply to the assessor as well as the
  client, in particular:
  - IPP 1 and 4: collect only what the assessment needs, by lawful and fair means;
  - IPP 5: protect it with reasonable security safeguards (encryption, access
    control, no consumer cloud sync);
  - IPP 9: do not keep it longer than needed (section 2);
  - IPP 11: do not disclose it except for the purpose it was collected for;
  - IPP 12: a disclosure to someone overseas (including an offshore cloud or AI
    provider) needs a lawful basis, such as comparable safeguards or the
    individual's authorisation. Treat cloud AI processing as a cross-border
    disclosure.
  - IPP 3A (added by the Privacy Amendment Act 2025, in force since 1 May 2026 for information
    collected from that date; exceptions to verify): when personal information is collected
    from someone other than the person it is about, that person may have to be told. Signed-in
    inventory collects staff names this way; agree with the client who handles any notice.
- **Privacy breaches.** If engagement data is lost or exposed (for example pushed to
  a public repository) and the breach is likely to cause serious harm, the agency
  responsible must notify the Office of the Privacy Commissioner and the affected
  people as soon as practicable (Part 6 of the Act). Tell the client immediately;
  they are usually the agency that must notify.
- **Authorization.** Accessing a computer system without authorization is an
  offence under section 252 of the Crimes Act 1961. Keep the signed authorization
  and the activity log with the close-out record.
- **Public records.** For public offices and local authorities, records you create
  for the client may be public records under the Public Records Act 2005, and
  destroying them may need the client's disposal authority. Agree the hand-over and
  destruction steps with the client's records manager before destroying anything.

## 6. Signed-in (credentialed) checks

Signed-in checks read software, updates and settings from Windows computers (WinRM) and Linux
computers (SSH). The legal side, including who may authorise them, is in
[`LEGAL.md`](LEGAL.md) section 10. This section covers the data.

### 6.1 Passwords and keys: lifecycle

| Stage | What happens |
|---|---|
| Before the run | Create a **dedicated, read-only** account for the engagement. Never use a personal account or a Domain Admin. On Linux, the GUI can make a scan key for you (`~/.ssh/axoltek_scan_ed25519`, never overwritten). That key has **no passphrase**, so the GUI warns you and gives a restricted `authorized_keys` line (only from the scanner's address, no terminal, no forwarding) for the administrator to install. |
| During the run | The Windows password is held only in the operator's process environment (`AXOLTEK_CRED_PASS`) and is handed to the PowerShell helper through its standard input, then removed from the helper's environment. Linux sign-in uses a key file or one approved key in an SSH agent; there is no password option. |
| Never stored | Passwords, key paths and agent details are never written to `scope.json`, evidence, findings, assets, reports or logs. If one is found in collected output, the whole output is replaced with `[redacted: secret detected]` and marked `secret_redacted`. |
| After the run | Close the terminal or GUI session that held the password. When the engagement ends, ask the client to disable or delete the account and remove the scan key's `authorized_keys` line. Delete the scan key from the workstation if you will not use it again. |

### 6.2 Host-key store (Linux)

- Before the first check, Axoltek reads each computer's SSH host key (a "keyscan") and the
  operator approves the fingerprints in the GUI. Keyscan results expire after 15 minutes.
- Approved keys are saved in `credentialed/ssh-host-keys.json` in the engagement folder. Every save
  also writes an unchangeable numbered copy under `evidence/credentialed/pins/` and records its
  hash in the evidence manifest, so later changes are visible.
- After approval, sign-in is strict: if a computer's key changes, that computer gets no more
  commands in the run until the operator explicitly replaces the key.
- Host keys are not secret, but the list shows which computers were checked. Keep and destroy it
  with the engagement.
- **Distributed collectors.** When an engagement is split across collector machines, each
  collector gets only the approved keys for the computers in its own part of the scope. Its
  `scope.json` records the hash of that key file, and a collector that received keys this way
  cannot approve new keys itself: approve them on the main engagement and split again.

### 6.2a Testing a sign-in on one computer

The "test on one computer" check signs in once to one computer and runs a single small read-only
probe. It goes through the same authorisation checks as a full run and refuses in the same cases.
It writes the
command log, the probe output, a copy of the authorisation record and an activity-log line, but no
inventory, findings or check results. Treat that output like other signed-in evidence.

### 6.3 What is collected, and personal information

| Data | Where | Personal information? |
|---|---|---|
| Authorisation record (snapshot per run) | `evidence/credentialed/<run_id>/authorization-record.json` | Yes: the authoriser's name and contact |
| Command log (command id, exit code, size, hash; never secrets) | `evidence/credentialed/<run_id>/commands.jsonl` | Usually no |
| Raw command output | `evidence/credentialed/<run_id>/<host>/<command>.txt` | **Yes, can be**: see below |
| Installed software and updates | `assets/software-inventory.json` | Yes: computer names, and software installed for one user |
| Settings | `assets/host-config.json` | Yes: names of non-default local administrators (Windows) and extra root accounts (Linux) |
| Vulnerability status per computer | `assets/host-vuln-status.json` | Linked to computer names |

Computer names (such as `JSMITH-LT`), account names, administrator group members and per-user
software are personal information under the NZ Privacy Act 2020 and the GDPR.

**Minimisation.**
- Only a fixed list of read-only commands runs. Contents of password files (such as
  `/etc/shadow`) and users' home folders are never read.
- Linux: the account list (`getent passwd`) is used only to count accounts; the results keep only
  the names of extra accounts with root rights. Windows: only non-default local administrator
  names are kept, at most 100 per computer.
- **Known limit:** the raw output of each command is kept as evidence. For the Linux account-list
  command, that raw file holds **every account name on the computer and any full names in the
  account description field**. Treat `evidence/credentialed/` as personal information, keep it on
  an encrypted disk, and do not include raw evidence in a pack you send out unless you need to.
- Per-user software (Windows `HKCU`) can only make a computer look vulnerable; it is never used to
  rule a problem out.
- Linux administrator (`sudo`) commands are off by default. When both the scope file and the
  operator allow them for a run, only a fixed list of read-only commands runs with `sudo`, and no
  sudo password is ever typed or stored.
- There is not yet a setting to keep only account **counts** instead of names. Until there is,
  delete or mask names you do not need before sharing results (planned improvement).

### 6.4 Auditor evidence pack

The auditor evidence pack (`axoltek.auditor-pack/2`) is built from the engagement folder. By
default it is **masked**:
- the authorisation record is shown as a summary with the authoriser's role and organisation only,
  plus the record's hash; the signed authorisation document is included only if you ask for it
  and its hash matches;
- names in the mask map (people, computers, accounts) are replaced in every file, including inside
  file names; in masked mode the operator id is hidden in the chain-of-custody page;
- `report-model.json` is included (masked) so the English reference version is always there;
- raw evidence files are **not** included unless you choose to include evidence. Then only text
  files that still match their recorded hash are copied (masked), binaries are left out unless
  full credential disclosure is set, and every left-out file is listed in the pack manifest.

Masking replaces identities that are in the mask map. Account names that only appear in raw
command output (see the known limit above) may not be in the mask map, so check any evidence you
include before you send the pack.

The pack is **tamper-evident**: every file is listed with its SHA-256, and the pack can be signed.
That shows whether a file changed after the pack was made. It is not a forensic or legal
chain-of-custody guarantee.

## 7. Vulnerability feed caches

- Microsoft (MSRC monthly security update documents), OSV.dev (per-distribution databases) and
  endoflife.date (the full product list) are downloaded **at run time only**, into
  `data/intel-cache/msrc/`, `data/intel-cache/osv/` and `data/intel-cache/eol/`. These folders
  are not tracked by Git and are left out of release exports and installers. The repository ships
  only small synthetic test fixtures.
- Downloads are **bulk only**. Axoltek never sends a package name, computer name or software list
  to a feed. What a feed service can learn is your IP address, that you downloaded the Microsoft
  monthly documents, and which Linux distribution families you use (for example "Debian" or
  "Ubuntu"); release filtering is done on your machine. The endoflife.date list is always downloaded in full, never only the products
  found on the client's computers.
- The caches hold public data, not engagement data. After building the local index, the raw
  Microsoft documents and OSV zip files are deleted; only their hashes are kept. The index and
  the download date ("as of") are recorded so a report can say how fresh its data was.
- Each source keeps its own licence and terms; see `THIRD-PARTY-NOTICES.md`. Do not
  redistribute the caches.
- Downloads use HTTPS with certificate checks, only to the expected hosts, with size limits and
  checks against compressed "bomb" files. A failed download keeps the previous cache.

## 8. Checklist

- [ ] Repository / engagement folder is not inside OneDrive, Dropbox, iCloud or
      Google Drive, and is on an encrypted disk.
- [ ] `scope.md` records data owner, storage location, retention period, destroy-by
      date and AI-processing decision.
- [ ] `git status` shows no engagement data before every commit
      (`git status examples/` too).
- [ ] Credential material destroyed after resets.
- [ ] Signed-in checks: signed authorisation on file and its hash in `scope.json`; the
      engagement's sign-in account disabled and the scan key's `authorized_keys` line removed
      at the end.
- [ ] `evidence/credentialed/` treated as personal information; raw evidence left out of any
      auditor pack you send, or checked by hand first.
- [ ] Close-out bundle handed over with its SHA-256; working copy destroyed;
      close-out record written.
