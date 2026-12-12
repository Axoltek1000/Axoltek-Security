<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Consultant-Client Data Processing Agreement (DPA) Template

> **Data Processing Agreement (GDPR Article 28 style; also usable under the NZ Privacy Act 2020)**  
> **Between:** Client (Data Controller / agency) and Consultant / Assessor (Data Processor / agent acting for the client)

> [!NOTE]
> **Legal Disclaimer:** This template outlines technical processing safeguards for security testing engagements.
> It is not legal advice, and whether it meets GDPR Article 28 for your engagement is for your lawyer to confirm.
> Review with qualified counsel before signing.

---

## 1. Scope & Purpose of Processing

The Processor is engaged to provide a technical security assessment using Axoltek. All processing is confined to
the targets, address ranges and domains in the signed `scope.json`. Signed-in (credentialed) checks are confined
to the computers listed in the separately signed credentialed-access authorisation (`scope.json` `authorization`
record; template `docs/templates/authorization-credentialed-access.md`).

**Categories of personal data** (delete what does not apply):

- network identifiers (IP and MAC addresses, host names);
- account and directory data (user names, group memberships, email addresses);
- from signed-in checks: computer names that may identify a person, names of non-default local administrators
  (Windows), names of extra accounts with root rights (Linux), the raw Linux account list kept as evidence
  (account names and any full names in the account description field), software installed for individual users,
  and installed software and update levels;
- the name, role, organisation and contact of the person who authorised signed-in checks;
- credential material, only for an agreed password audit.

**Data subjects:** the Controller's staff, contractors and other users of the assessed systems.

---

## 2. Processor Obligations

1. **Instructions of Controller:** The Processor processes personal data only on the Controller's documented
   instructions, within the boundaries of `scope.json` and the credentialed-access authorisation.
2. **Confidentiality:** Everyone who processes Controller data is bound by confidentiality.
3. **Security Measures:** The Processor keeps technical controls appropriate to the risk (GDPR Article 32; NZ
   IPP 5), including:
   - assessment data kept on a full-disk-encrypted drive, outside consumer cloud-synced folders;
   - sign-in accounts for credentialed checks are dedicated, read-only, and disabled at the end of the
     engagement; passwords and keys are never written to scope files, evidence, findings or reports;
   - identities of people and computers masked in reports and auditor packs by default;
   - raw evidence (including `evidence/credentialed/`) not shared outside the engagement team unless the
     Controller asks for it;
   - signed-in checks run only a fixed list of read-only commands, never read password files or users' home
     folders, and use Linux administrator (`sudo`) commands only if the Controller allows it in writing
     (sudo allowed: [ ] No [ ] Yes).
4. **Sub-processors and outbound data:** No third-party sub-processor or cloud AI service is used without the
   Controller's prior written consent. Vulnerability data is downloaded from public feeds (Microsoft MSRC,
   OSV.dev, endoflife.date) in **bulk only**: no package names, computer names or software lists are sent to
   them. The feed services see only the Processor's IP address, that the Microsoft monthly documents were
   downloaded, and which Linux distribution families are used (for example "Debian" or "Ubuntu"); release filtering is done on the Processor's machine. Any per-package or per-computer lookup needs the
   Controller's prior written consent. Because no Controller data is sent to these feed services, the parties
   do not treat them as sub-processors (confirm this with your lawyer).
   - Cloud AI allowed: [ ] No [ ] Yes, provider(s): ______________________
   - Feed downloads allowed from the assessment workstation: [ ] Yes [ ] No (pre-downloaded data only)
5. **Assistance with Data Subject Rights:** The Processor helps the Controller answer access and correction
   requests (GDPR Chapter III; NZ IPP 6 and 7), for example with `tools/axoltek/compliance/dsar.py`.
6. **Notice to individuals:** The parties agree who tells staff, where required, that their information was
   collected from systems rather than from them (GDPR Art. 14; NZ IPP 3A, in force since 1 May 2026, exceptions to verify): __________________

---

## 3. Data Breach Notification

In the event of a confirmed security incident affecting Controller data:
- The Processor notifies the Controller without undue delay, and in any event within **24 hours** of becoming
  aware of it.
- The notification states the categories of data affected, the approximate number of records and people, and
  the steps taken.

---

## 4. Deletion and Return of Personal Data

At the end of the engagement, or on the agreed `destroyBy` date:
- The Processor hands over the agreed deliverables and then deletes the working copy (`docs/DATA-HANDLING.md`
  section 4), for example with `tools/new-engagement.ps1 -Archive -DestroyAfterArchive` or
  `tools/Invoke-RetentionEnforcement.ps1`.
- Credentialed evidence, inventory files (`assets/software-inventory.json`, `assets/host-config.json`,
  `assets/host-vuln-status.json`) and the SSH host-key approvals are deleted with the rest of the engagement.
- The Controller disables or deletes the sign-in account(s) and removes any scan key from `authorized_keys`.
- The Processor gives the Controller the close-out or destruction record (hashes and dates, no findings).

Retention agreed: raw evidence ______ days after report delivery; final report and auditor pack: ______________.

---

## 5. Execution

- **For the Controller (Client):**  
  Signature: `__________________________` Name/Title: `__________________________` Date: `__________`

- **For the Processor (Consultant):**  
  Signature: `__________________________` Name/Title: `__________________________` Date: `__________`
