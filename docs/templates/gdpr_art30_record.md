# GDPR Article 30: Record of Processing Activities (Template)

> **Document Type:** Operational Compliance Record  
> **Regulatory Reference:** EU General Data Protection Regulation (GDPR) Article 30(1) & 30(2)

> [!NOTE]
> **Legal Disclaimer:** This template provides a technical starting point for documenting security assessment processing operations. It must be completed and customized by the relevant Data Controller and Data Processor organizations.

---

## 1. Controller / Processor Details

- **Organization / Data Controller:** `[Target Organization Name]`
- **Controller Contact Details:** `[Address, Phone, Email]`
- **Data Protection Officer (DPO):** `[DPO Name / Email]`
- **Security Assessment Vendor (Processor):** `[Consultancy / Assessor Organization]`
- **Lead Assessor:** `[Assessor Name / Email]`

---

## 2. Description of Processing Operations

- **Name of Processing Activity:** Automated Technical Security Posture Validation & Adversary Emulation
- **Purpose of Processing:**
  - Technical vulnerability identification and exposure mapping.
  - Evaluation of Active Directory, network perimeter, and endpoint hardening.
  - Threat detection validation against MITRE ATT&CK techniques.
  - Maintenance of corporate network integrity and protection against external adversary threats.

---

## 3. Categories of Data Subjects & Personal Data

- **Categories of Data Subjects:**
  - Corporate employees, system administrators, external contractors with domain accounts.
- **Categories of Personal Data Processed:**
  - Corporate usernames, email addresses, assigned workstation IP/MAC addresses.
  - Network flow metadata (source IP, destination IP, port, protocol, timestamp, process executable name).
  - Active Directory account metadata (logon timestamps, group memberships, password age).
  - *Special Category Data:* **None**. Axoltek does not inspect or extract personal contents, medical data, or political affiliations.

---

## 4. Recipients & International Data Transfers

- **Recipients of Personal Data:**
  - Strictly limited to authorized internal security personnel and designated client stakeholders.
- **Third-Country Transfers:**
  - **NONE.** All processing, AI reasoning, and data analysis occur strictly within the local assessor environment or on-premises infrastructure. No personal data is transmitted outside the EEA or host jurisdiction.

---

## 5. Retention Schedules & Time Limits for Erasure

- **Retention Policy:**
  - Raw packet dumps, socket traces, and ephemeral logs: Purged upon completion of testing or within **90 days** maximum.
  - Executive Reports and Hash-chained Evidence Manifests: Retained for **12 months** for compliance audit defense.
- **Automated Destruction:** Enforced via `Invoke-RetentionEnforcement.ps1` with verifiable cryptographic tombstones (`retention-destruction-record.json`).

---

## 6. Technical and Organizational Security Measures (TOMs - Article 32)

- **Pseudonymization & Masking:** Automatic credential and identity tokenization enabled by default (`reporting.credentialDisclosure: masked`).
- **Encryption:** Local storage encrypted at rest via AES-GCM-256.
- **Integrity & Auditing:** Append-only SHA-256 hash chaining of all technical tool interactions.
- **Access Control:** Loopback-only GUI server bound to `127.0.0.1` with single-use authentication tokens and HttpOnly, SameSite=Strict cookies.

