<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# The auditor evidence pack

[Back to the guide contents](index.md)

*Screenshots are being added. Until then, the pictures on this page may not show.*

<!-- section: what-it-is -->
## What it is

The auditor evidence pack is one zip file that you can give to an auditor, a customer or an
insurer. It holds:

- the scope and the written permission record;
- how the checks were done, and their limits;
- the findings, mapped to the frameworks you chose;
- readiness sheets for you to complete;
- a fingerprint (SHA-256) of every evidence file, so that any later change can be detected.

The pack is tamper-evident: changes can be detected, but the pack cannot stop them. It is not an
audit opinion, a certification or a Statement of Applicability.

<!-- section: before-you-build -->
## Before you build it

1. Run an assessment, so there is a report to pack.
2. Choose the frameworks your auditor cares about in **Frameworks in the report**. See
   [Frameworks in the report](compliance-frameworks.md).
3. If you used credentialed checks, make sure the written permission record is complete.

<!-- section: build -->
## Build the pack

1. Open the **04 · Deliverables & Executive Hub** card and find **Auditor evidence pack**.
2. Choose the **Language of the pack**.
3. Decide whether to tick **Include the evidence files** (see the next section). It is off by
   default.
4. Optional: tick **Sign the pack with my operator key**. If your key has a passphrase, type it in
   **Signing key passphrase (only if your key has one)**.
5. Press **Build auditor evidence pack**. Building can take a minute.
6. When the pack is ready, the page shows its file name, the number of files and its SHA-256
   fingerprint. Press **Download the pack**.

The pack is also saved in the `report` folder of the engagement, as
`auditor-evidence-pack.zip`.

![The Auditor evidence pack options in the Deliverables card](../../../tools/axoltek/tutorial/img/en/auditor-pack.png)

<!-- section: evidence-files -->
## Evidence files and personal data

The raw evidence files can contain personal data: names, addresses and account names. Leave
**Include the evidence files** unticked unless your auditor needs them and you are allowed to share
them. If you tick it, the page asks you to confirm.

Without the evidence files, the pack still lists every file with its fingerprint and the result of
the integrity check, so the auditor can see that the evidence exists and was not changed.

<!-- section: inside -->
## What is inside

| Part | What it is for |
|---|---|
| `README` | What the pack is and is not, and which language is the reference. |
| `00-pack-manifest.json` | Every file in the pack with its SHA-256 fingerprint. |
| `01-scope-and-authorization` | The scope and the written permission record. |
| `02-methodology` | How the checks were done and which data sources were used. |
| `03-limitations.md` | What the assessment could not see. |
| `04-control-evidence-matrix` | Each control, its status, and the findings and evidence behind it. |
| `05-readiness` | Readiness sheets per framework, with blank columns for you to complete. |
| `06-findings.csv` | All findings, in a spreadsheet. |
| `07-evidence-verification.json` | The result of re-checking every evidence file. |
| `08-chain-of-custody` | Who built the pack and when, and a table to record each hand-over. |
| `09-attributions-and-notices.md` | Sources, licences and attributions. |

The readiness sheets look like a Statement of Applicability, but they are not one. Whether a
control applies, why, and how it is implemented are decisions for your organisation.

<!-- section: signing -->
## Signing

Signing adds a digital signature made with your operator key. Anyone with your public key can then
check that the pack came from you and was not changed. Without a signature, the SHA-256 fingerprint
shown after building still lets you and your auditor compare copies.

<!-- section: hand-over -->
## Handing it over

1. Send the fingerprint shown after building to your auditor by a different route than the pack,
   for example by phone or in a separate message.
2. Send the pack over a secure channel. It describes weaknesses in your network.
3. Fill in a row of the hand-over table in the chain-of-custody record each time the pack changes
   hands.

<!-- section: limits -->
## Limits

- The pack shows what Axoltek checked, on the dates it checked. It does not show anything that was
  not checked.
- Headings and column names follow the chosen language. Control numbers, attributions and the
  licence notice stay in English. The English version is the reference.
- Spreadsheet cells are protected against formulas, so the files open safely in Excel and similar
  programs.
