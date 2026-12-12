---
name: auditor-evidence-pack
description: >-
  Use when an auditor, customer or insurer asks for evidence of a security
  assessment. Builds, checks and hands over the Axoltek auditor evidence pack v2
  (schema axoltek.auditor-pack/2): a tamper-evident zip with the scope and
  permission record, methodology, limitations, a control evidence matrix,
  readiness sheets per framework, findings, evidence re-verification, chain of
  custody and attributions, with optional Ed25519 signing. Also covers how the
  receiver verifies the pack. Evidence to help an auditor plan their own review:
  never an audit opinion, certification, attestation or Statement of Applicability.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Auditor Evidence Pack

The pack puts everything an auditor usually asks for into one zip file, with a
fingerprint (SHA-256) of every file so any later change can be detected. It is
**tamper-evident**, not "tamper-proof", "forensically sound" or "court-admissible".
Never use those words.

The pack helps an auditor plan their own work. It is **not** an audit opinion, a
certification, an attestation, a SOC 2 report, an ASV scan, a QSA assessment or a
Statement of Applicability. Say this plainly to the user before they send it.

## Before you build it

1. **Report first.** The pack uses `report/report-model.json`. If it is missing, the
   pack builds the model itself, but generating the report first (see the
   `compliance-framework-mapping` skill) lets the user review the findings before
   anything leaves their computer.
2. **Frameworks.** The matrix and readiness sheets cover the frameworks chosen for
   the report. If none were chosen, the pack falls back to the organisation profile,
   or to ISO 27001 + SOC 2 + PCI DSS + NIST CSF.
3. **Personal data.** Ask whether the auditor really needs the evidence files.
   Evidence can contain names, addresses and account names. By default they are left
   out; the pack still lists their fingerprints. Include them only when the auditor
   needs them and the user is allowed to share them.
4. **Signing (optional).** Signing proves which operator key produced the pack. It
   needs the operator's Ed25519 key. The passphrase is typed by the user in the GUI,
   or given to the command line through the `AXOLTEK_KEY_PASSPHRASE` environment
   variable or `--passphrase-stdin`. Never ask the user to type a passphrase or
   password into the chat, and never put one on a command line.

## What is inside

| Entry | What it is |
|---|---|
| `README.html` / `README.md` | What the pack is and is not; language notice ("English is the reference version") |
| `00-pack-manifest.json` | Every file with its SHA-256 and size, catalogue and map versions, feed dates, language, masking mode, `pack_sha256` |
| `00-pack-manifest.json.sig` | Only when signed: Ed25519 signature over the manifest |
| `01-scope-and-authorization/` | Permission record summary, scope summary, test window and tiers |
| `02-methodology.html` / `.md` | How the checks were done, feeds and their dates, AI use statement |
| `03-limitations.md` | What a scan cannot assess, coverage gaps, ASV / QSA / CPA disclaimers |
| `04-control-evidence-matrix.csv` / `.json` / `.html` | Control, status, basis (direct or inherited), checks, findings, evidence fingerprint and verification result |
| `05-readiness/<framework>.csv` / `.html` | Readiness sheet in Statement-of-Applicability style, with blank columns the organisation fills in itself |
| `06-findings.csv`, `06-unmapped-findings.csv` | Findings, and findings with no control mapping |
| `07-evidence-verification.json` | Re-hash of every evidence file (VERIFIED, MISSING, TAMPERED or REJECTED) and the hash-chain walk |
| `08-chain-of-custody.md` / `.json` | Who generated the pack and when, plus a blank transfer log |
| `09-attributions-and-notices.md` | Framework and data-source attributions, Apache-2.0 notice |
| `report-model.json` | The report data, masked |
| `evidence/` | Only when evidence files were included |

Identities are masked unless the engagement's `reporting.credentialDisclosure` is
`full`. In masked mode the raw evidence manifest is left out and a masked copy plus
the chain-check result are included instead; the README says so.

## Run it with Axoltek

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on
Linux/macOS), choose the engagement and go to the **Deliverables** card (label key
`gui.card_deliverables`, help id `deliverables`). Under **Auditor evidence pack**
(`wiz.pack_title`, help id `auditorpack`):

1. Pick the **Language of the pack** (`wiz.pack_lang`). Control IDs and attribution
   lines stay in English.
2. Tick **Include the evidence files** (`wiz.pack_evidence`) only if the auditor needs
   them. A warning about personal data appears when you tick it.
3. Optionally tick **Sign the pack with my operator key** (`wiz.pack_sign`) and type
   the key passphrase in the box if the key has one.
4. Press **Build auditor evidence pack** (`wiz.pack_build`), then **Download the
   pack** (`wiz.pack_download`).

**CLI.** Run from the `tools/` folder (the Python import root), or set
`PYTHONPATH=tools` from the repository root.

| Task | Command |
|---|---|
| Build the pack | `python -m axoltek.report.cli auditor-pack <engagement>` |
| Choose frameworks and language | add `--frameworks ISO-27001-2022,SOC2-TSC --lang fr` |
| Also write it unzipped | add `--dir <engagement>/report/auditor-pack-review` (new or empty folder) |
| Include evidence files | add `--include-evidence` (personal data warning above) |
| Include the signed permission document | add `--include-authorization-doc` |
| Sign it | add `--sign --signing-key <operator key PEM>`; passphrase from `AXOLTEK_KEY_PASSPHRASE` or `--passphrase-stdin` |

`python -m axoltek.report.auditor_pack <engagement>` takes the same options.

**Where things land.** By default `<engagement>/report/auditor-evidence-pack.zip`
(the GUI names it `auditor-pack-<UTC time>.zip`). Inside the engagement a zip may
only go under `report/`, and never under `evidence/`. The command prints the pack's
`pack_sha256`.

**Tier.** Tier 1. Building reads local engagement files and writes only the pack. It
never touches the network or a target.

## Verify a pack (before sending, and on the auditor's side)

There is no separate command yet; use the Python helper (from `tools/`):

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1]), indent=2))" <pack.zip or folder>
```

To check the signer as well, pass the operator's public key file as a second argument:

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1], public_key=sys.argv[2]), indent=2))" <pack.zip> <operator.pub>
```

Read the result in plain words:

- `ok: true` and `pack_sha256_ok: true`: every listed file matches, nothing was
  added or removed, and the manifest statements are unchanged.
- `mismatched`, `missing` or `unlisted` not empty: the pack was changed after it was
  built. Do not rely on it; rebuild it.
- `signature: valid` with `key_trusted: true`: signed by the key you supplied.
- `signature: valid-embedded-key-unverified`: the manifest matches the key inside
  the signature file. That proves integrity, **not** who signed. Compare the
  `key_fingerprint` with the operator over a separate channel (phone, in person).
- `signature: absent`: the pack was built without signing (the default). That is
  fine; integrity rests on the `pack_sha256` you send to the auditor over a separate
  channel.
- `signature: missing` or `invalid`: treat the pack as untrusted.

## Hand-over

1. Give the auditor the zip and, over a **different channel**, its `pack_sha256` (and
   the operator key fingerprint if it is signed).
2. Record the hand-over (released by, received by, date, method, pack SHA-256) using
   the blank transfer log in `08-chain-of-custody.md` as the template. Keep that
   record **outside** the pack: editing any file inside the pack changes its
   fingerprints, and the pack then fails verification.
3. The zip is **not encrypted**. If it leaves the organisation, encrypt it (for
   example a 7-Zip AES-256 archive or the auditor's secure portal) and send the
   archive password by a separate channel.
4. Remind the auditor that the readiness sheets' applicability, justification and
   implementation-status columns are for the organisation to complete.

## Rules

- Use "tamper-evident" only. Never claim certification, compliance or an opinion.
- Evidence files stay out unless the user confirms the auditor needs them.
- Never ask for or handle a passphrase or password in chat.
- Machine-translated packs say that English is the reference version; keep that
  notice when you summarise.
- For what the statuses in the matrix mean, use the `compliance-framework-mapping`
  skill.

More detail: [docs/COMPLIANCE.md](../../../../docs/COMPLIANCE.md) (section 5) and
[docs/DATA-HANDLING.md](../../../../docs/DATA-HANDLING.md) (section 6.4).

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
