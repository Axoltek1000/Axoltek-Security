---
name: privacy-dsar-pii-retention
description: >-
  Use for privacy work on the assessment's own data (the engagement folder):
  finding personal information in it (PII inventory by sensitivity tier),
  answering a data-subject access or erasure request (DSAR) about a person named
  in it, and enforcing the retention period with tools/Invoke-RetentionEnforcement.ps1
  (dry run first, destruction record after). Uses the axoltek.compliance package
  (pii, dsar, retention). Relevant to NZ Privacy Act 2020 IPP 6, 7 and 9 and GDPR
  Art. 5, 15, 17 and 30. Not legal advice and not a privacy-compliance verdict.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Privacy: PII Inventory, Data-Subject Requests and Retention

An assessment collects personal information: hostnames such as a person's laptop
name, user names, admin-group members, email addresses and IP addresses. Under the
NZ Privacy Act 2020 and the GDPR that is personal information, and the person running
the assessment must look after it. This skill helps with three jobs on the
**engagement folder only**:

1. **Inventory**: what personal information is in the folder, and how sensitive.
2. **Data-subject requests**: find, and if asked, erase one person's details.
3. **Retention**: delete raw data when the retention period ends, and keep a record.

It does not decide whether an organisation complies with a privacy law, and it is not
legal advice. For a real request from a person, the organisation's privacy officer
decides what to release or erase and by when (NZ: generally within 20 working days;
GDPR: generally one month).

## Before you start

- Confirm which engagement folder, and that the user is allowed to handle that data.
- Work on a **copy** first if the user is unsure. Erasure and retention change files
  and cannot be undone.
- The commands print counts and file names, not the personal data itself. Do not
  print raw PII values into the chat. If the user would rather you did not see a
  person's identifier at all, let them run the commands in their own terminal.

There is **no GUI panel** for these jobs yet. They run from the command line. Run the
Python commands from the `tools/` folder (the Python import root), or set
`PYTHONPATH=tools` from the repository root.

## 1. PII inventory (read-only)

```
python -c "import json,sys; from axoltek.compliance import PiiClassifier; r=PiiClassifier().scan_engagement(sys.argv[1]); print(json.dumps({k: r[k] for k in ('total_pii_records','tier_counts','category_counts')}, indent=2))" <engagement>
```

| Tier | What it finds |
|---|---|
| `TIER_1_CRITICAL` | API keys and tokens, `password=`-style values, payment card numbers |
| `TIER_2_HIGH` | Email addresses, NZ National Health Index (NHI) style numbers |
| `TIER_3_OPERATIONAL` | IP addresses, MAC addresses |

Be honest about its limits: it is pattern matching. It does **not** find people's
names, user names or hostnames, it can mistake other codes for NHI or card numbers,
and it skips `.log` and `.tsv` files. Use it as a starting point, not as proof that a
folder is clean. Any `TIER_1_CRITICAL` hit means a secret may be stored in clear
text: tell the user, and follow the `secrets-and-exposure-scanning` skill.

## 2. Data-subject request (DSAR)

**Search first (read-only).** It lists which files mention the person and how often:

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).search_subject(sys.argv[2]); print(json.dumps({'files_scanned': r.get('files_scanned'), 'total_matches': r.get('total_matches'), 'files': [[h['file'], h['match_count']] for h in r.get('hits', [])], 'error': r.get('error')}, indent=2))" <engagement> "<identifier>"
```

Use the most exact identifier you have (full email address, full user name). The
search is a case-insensitive text match of at least 3 characters, so a short or common
word also matches inside other words. It reads text files only (`.md`, `.json`,
`.jsonl`, `.txt`, `.html`, `.xml`, `.yml`, `.yaml`, `.csv`, `.tsv`, `.log`); packet
captures and other binary files are not searched and must be checked by hand.

**Erase only on a confirmed request.** This changes files in place. Get a clear "go"
from the user (Tier 2: it changes data), and show them the search result first.

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).erase_subject(sys.argv[2], operator=sys.argv[3]); print(json.dumps({k: r.get(k) for k in ('ok','status','receipt_id','modified_files_count','total_redactions','failed_files','log_file','message')}, indent=2))" <engagement> "<identifier>" "<operator id>"
```

What it does: replaces every match with `[REDACTED-DSAR]` and appends a receipt to
`assets/dsar-erasure-log.json` (receipt id, time, operator, reason, files changed,
`complete` or `partial`). The receipt stores a SHA-256 hash of the identifier, not the
identifier. The hash uses a fixed salt, so anyone who already knows the identifier can
confirm it was the one erased; treat the log as personal data too.

Warn the user before erasing:

- **It breaks the evidence fingerprints.** Changed evidence files show as TAMPERED in
  a later auditor pack. Build any auditor pack you still need first, and note the
  erasure (receipt id) in the engagement notes.
- **Control files.** If the search hits `scope.json`, `approvals.json` or
  `activity-log.md`, erasing changes the permission record and invalidates operator
  signatures (`scope.json.sig`). Stop and ask the user how they want to handle those
  files; often the right answer is to keep the permission record and document why.
  **The erase command cannot skip files. It rewrites every file the search found.**
  If the search hits `scope.json`, `scope.json.sig`, `approvals.json` or
  `activity-log.md` and the user wants to keep the permission record, do **not** run
  the erase command. Redact the other listed files by hand (or on a copy), and record
  the decision and what was changed in the engagement notes.
- **Partial results.** `status: partial` lists files that could not be rewritten
  (not UTF-8 / UTF-16 text). Those need manual erasure.
- **Copies elsewhere.** Sent reports, auditor packs, close-out bundles, backups and
  cloud-sync history are outside the folder. List them for the user to handle.

## 3. Retention enforcement

The retention period is recorded when an engagement is created
(`tools/new-engagement.ps1 -RetentionDays <n>`, default 90, writes `retention.json`).

```powershell
# Dry run (the default): shows each engagement, days left, and what would be deleted
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder with engagements>

# Enforce: only after the user confirms (Tier 2: it deletes files)
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder> -DryRun:$false -Operator "<operator id>"
```

`-EngagementsDir` can be one engagement folder or a folder of engagements. The script
needs `uv` on the PATH (it runs Python through the project's hash-locked runtime).
Keep `-Operator` and the folder path free of apostrophes.

What enforcement does, so you can explain it truthfully:

- It deletes only raw capture files in `evidence/` and `assets/`: `*.pcap`, `*.cap`,
  `*.dmp`, `*.raw` and names containing `unmasked`. Findings, reports, the activity
  log and the rest of the folder stay. To remove the whole engagement, use the
  close-out procedure (`tools/new-engagement.ps1 -Archive ... -DestroyAfterArchive`,
  see the data-handling guide).
- It writes `retention-destruction-record.json`: what was deleted, any files that
  could not be deleted, and SHA-256 hashes of the kept report, evidence manifest and
  scope. Its `tombstone_signature` field is a plain SHA-256 fingerprint, **not** a
  cryptographic signature; do not describe it as signed.
- Deleting a file is a logical delete. Recycle Bin, cloud version history, SSD
  remnants and backups still need the manual steps in the data-handling guide.

**Known limitation (tell the user).** The script reads the destroy-by date from
`scope.json` (`retention.destroyBy`, `retention.retentionDays` or `destroyBy`). It does
**not** yet read `retention.json`, which is where `new-engagement.ps1` writes it. If
`scope.json` has no date, the script uses `createdAt` / `startDate`, or else the
folder's last-modified time, plus 90 days. With that folder-time fallback, the date
moves forward every time a file in the engagement's top folder is added or removed, so
an engagement can stay ACTIVE indefinitely and a dry run can show a later date than
yesterday's. Until the script reads `retention.json`, either add
`"retention": {"destroyBy": "<date from retention.json>"}` to `scope.json` (this
changes `scope.json`, so its operator signature must be redone) or track the date by
hand. Always compare the dry-run dates with `retention.json` before enforcing. To check one engagement's date directly:

```
python -c "import json,sys; from axoltek.compliance import check_engagement_expiry; print(json.dumps(check_engagement_expiry(sys.argv[1]), indent=2))" <engagement>
```

## Run it with Axoltek

**GUI path.** None yet; command line only (see above). The GUI's auditor pack
(`auditor-evidence-pack` skill) leaves evidence files out by default, which keeps
personal data out of what you send.

**Command line.** `./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder>` runs the retention check. Unless you add `-DryRun:$false` it is only a dry run: it lists each engagement, the days left and how many files would be deleted, and deletes nothing. The script needs PowerShell 7 and `uv` (see section 3).

**Where things land.** Inventory and search print to the screen only. Erasure writes
`<engagement>/assets/dsar-erasure-log.json` (or a new dated log if the old one is
unreadable). Retention writes `<engagement>/retention-destruction-record.json`.

**Tier.** Inventory, search and the retention dry run are Tier 1 (read-only, local).
Erasure and retention enforcement change or delete local data, so treat them as
Tier 2: present exactly what will change and wait for an explicit "go". None of these
touch the network or a target.

**How to check the result.** After erasure, run the search again: it should find
nothing. After enforcement, open `retention-destruction-record.json` and confirm
`purge_failures` is empty.

## Rules

- Engagement data only. Never search, copy or erase data on the client's systems
  with these tools.
- Print counts and file names, never raw personal data, in chat.
- Erasure and enforcement need explicit confirmation, after a search or dry run.
- Never describe the output as a legal compliance decision.
- Templates for the paperwork: `docs/templates/dpia_template.md`,
  `docs/templates/gdpr_art30_record.md` and
  `docs/templates/nz_privacy_act_breach_procedure.md`.

More detail: [docs/DATA-HANDLING.md](../../../../docs/DATA-HANDLING.md) (sections 2, 4
and 5) and [docs/LEGAL.md](../../../../docs/LEGAL.md).

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
