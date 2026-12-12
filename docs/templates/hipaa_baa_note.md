<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# HIPAA Security Rule: How Axoltek Evidence Can Support Your Own Risk Analysis

> **Guidance note:** Health Insurance Portability and Accountability Act (HIPAA) Security Rule
> **Audience:** Covered entities, business associates and the consultants who assess their systems

> [!NOTE]
> **Read this first.**
> - **HIPAA has no certification for software.** No product, including Axoltek, is "HIPAA certified"
>   or "HIPAA compliant" on its own. Compliance is the duty of the covered entity or business associate.
> - **Axoltek is not a Business Associate.** The Axoltek project never receives, stores or transmits
>   protected health information (PHI). The **consultant or covered entity that runs the tool** on
>   systems holding ePHI is responsible for its use, and a consultant who may see ePHI during an
>   assessment may need a Business Associate Agreement (BAA) **with the covered entity**.
> - This note explains how the tool's output can provide **evidence relevant to** Security Rule
>   requirements. It is not legal advice; see [`../LEGAL.md`](../LEGAL.md) and
>   [`../COMPLIANCE-AND-CERTIFICATIONS.md`](../COMPLIANCE-AND-CERTIFICATIONS.md).

---

## 1. Applicability to technical security assessments

When you assess electronic systems that create, receive, maintain or transmit electronic PHI (ePHI):
- Assessments touch infrastructure that houses ePHI (for example electronic health record systems,
  PACS servers, medical IoT endpoints).
- The Security Rule (45 CFR 164.308(a)(1)(ii)(A)) requires an accurate and thorough risk analysis of
  potential risks and vulnerabilities to ePHI. Technical findings from Axoltek can be one input to it.

---

## 2. Security Rule technical safeguards: what the tool really does

Axoltek **can provide evidence relevant to** the safeguards below. The right-hand column states what
happens today, including what remains the operator's job.

| HIPAA Security Rule specification | Required / Addressable | What Axoltek does (and does not do) |
|---|---|---|
| **164.312(a)(1) Access control** (of the assessment tool itself) | Required | Local GUI bound to loopback with a per-session token; tiered execution (Tier 1 read-only, Tier 2 operator approval, Tier 3 typed confirmation and two named approvers). It does not provide user accounts or role-based access for multiple operators. |
| **164.312(a)(2)(i) Unique user identification** | Required | Approvals and activity logs record the operator name **as typed**. This is not verified identity; use your own OS accounts for unique identification. |
| **164.312(a)(2)(iv) Encryption and decryption** | Addressable | The tool does **not** encrypt engagement data at rest. An AES-GCM library exists in the code but is not applied to engagement data, and the close-out bundle is unencrypted. **You must run it on a full-disk-encrypted machine** (BitLocker, FileVault, LUKS) and store bundles encrypted. |
| **164.312(b) Audit controls** | Required | An append-only, SHA-256 **hash-chained** evidence manifest records tool runs and results. It is **tamper-evident** (changes can be detected), not immutable. |
| **164.312(c)(1) Integrity** | Required | Hash-chained evidence records; a retention gate and a documented manual destruction procedure with a destruction record ([`../DATA-HANDLING.md`](../DATA-HANDLING.md)). |
| **164.312(e)(1) Transmission security** | Required | The GUI uses loopback only. **Optional egress paths exist** and must stay **off** in PHI environments: cloud AI synthesis (off by default, consent-gated) and alert channels (ntfy, which uses the public ntfy.sh server unless you set your own, Teams, Slack, SMTP, webhook). Feed updates download data and send no engagement data. |

Using the tool does not meet any of these requirements for **your** systems; it helps you test and
document them.

---

## 3. Good practice for healthcare engagements

1. **Offline operation:** cache threat-intelligence feeds first, then run with no internet egress;
   keep cloud AI and alert channels switched off.
2. **Fence medical devices:** exclude life-critical biomedical equipment and clinical monitors from
   active scanning with `scope.json` exclusions.
3. **Minimise PHI capture:** keep `reporting.credentialDisclosure: masked` and run the
   `axoltek.compliance.pii` scan so patient identifiers (for example MRNs or NHI numbers) are not kept
   in findings. The tool is not designed to collect PHI; if it sees some, mask and destroy it.
4. **Encrypt and destroy:** run on an encrypted disk, set a short `destroyBy` date (for example within
   30 days of delivery) and follow the destruction procedure.
5. **Agreements:** check whether the assessor needs a BAA with the covered entity before the work
   starts.
