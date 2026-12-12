<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Authorization for credentialed (signed-in) security checks

> **Have your lawyer review this before you use it.** This is a working template, not legal advice. Whether it is
> enough depends on your systems, your contracts and the law where the computers are. Signing in to a computer
> without the permission of a person entitled to give it can be a crime (for example NZ Crimes Act 1961 s252,
> the US Computer Fraud and Abuse Act, the UK Computer Misuse Act 1990 s1 and the Australian Criminal Code Part
> 10.7). See `docs/LEGAL.md` section 10.

**What this document is for.** Axoltek can sign in to Windows computers (over WinRM) and Linux computers (over
SSH) with an account you supply, to read installed software, installed updates and security settings. It only
reads; it never installs, changes or deletes anything. Before it does this, the person entitled to allow that
access signs this document. The operator then copies the details into the `authorization` record in
`scope.json`. Axoltek refuses to sign in to any computer the record does not cover.

**How to fill it in.** Fill in every field. Use dates and times **with a time-zone offset** (for example
`2026-12-01T09:00:00+13:00`). Do not leave the word `REPLACE` anywhere: Axoltek treats it as an unfinished
placeholder and refuses to run. Never write a password or key in this document.

---

## 1. Document reference

| Field | Value | Goes in `scope.json` |
|---|---|---|
| Document reference | | `authorization.signed_document.ref` |
| Date signed (YYYY-MM-DD) | | `authorization.signed_document.date` |
| Engagement id (if used) | | `engagementId` |
| Prepared by (operator) | | (not recorded) |

## 2. Who authorizes this

| Field | Value | Goes in `scope.json` |
|---|---|---|
| Authorizer name | | `authorization.authorizer.name` |
| Role / job title | | `authorization.authorizer.role` |
| Organisation | | `authorization.authorizer.organisation` |
| Contact (optional) | | `authorization.authorizer.contact` |

**Authority basis** (tick one; goes in `authorization.authority_basis`):

- [ ] **Owner** (`owner`): the authorizer's organisation owns or controls every system listed below, and the
  authorizer may make this decision for it.
- [ ] **Delegated** (`delegated`): the authorizer acts under written delegation from the owner.
  Delegation reference (required when delegated; goes in `authorization.delegation_ref`): ______________________

Before signing, check:

- [ ] The person signing has authority to allow access to these computers. An IT administrator who hands over
  an account is not automatically that person.
- [ ] Computers managed by a managed service provider (MSP): the MSP's consent is recorded in section 6 where
  its systems or contract are involved.
- [ ] Computers hosted by a cloud or hosting provider: the provider's testing policy is followed and any system
  the provider owns is listed in section 6.
- [ ] Personal devices (BYOD) are left out, or the device owner's own consent is recorded in section 6.

The authorizer's name and contact are personal information. Axoltek shows only the role and organisation in
reports and the auditor evidence pack by default.

## 3. How long this authorization is valid

| Field | Value | Goes in `scope.json` |
|---|---|---|
| Valid from (date, time and offset) | | `authorization.valid_from` |
| Valid to (date, time and offset) | | `authorization.valid_to` |

Checks run only inside this period AND inside the testing window in `scope.json`. Signed-in checks stop when
either ends, or when a `STOP` file is placed in the engagement folder.

## 4. Windows computers (signed-in checks over WinRM)

| Field | Value | Goes in `scope.json` |
|---|---|---|
| Individual computers (IPv4 addresses) | | `authorization.credentialed.windows.hosts` |
| Address ranges (CIDR, for example 10.0.20.0/24) | | `authorization.credentialed.windows.cidrs` |
| Account used (label only, never the password) | | `authorization.credentialed.windows.account_label` |
| Sign-in method (tick one) | [ ] WinRM over HTTPS (`winrm-https`) [ ] Kerberos (`winrm-kerberos`) [ ] Negotiate (`winrm-negotiate`) | `authorization.credentialed.windows.method` |
| Computers not on a domain (home / small office) | [ ] Yes: local accounts, WinRM over HTTPS only (tick `winrm-https` above) | `credentialedScope.domain.joinType` = `workgroup` (set in the wizard, step 2) |

What the checks do: read-only. They read the installed updates, the installed programs list and security
settings. Use a dedicated read-only account, never a Domain Admin. Axoltek never changes `TrustedHosts` or any
other WinRM, firewall or service setting.

## 5. Linux computers (signed-in checks over SSH)

| Field | Value | Goes in `scope.json` |
|---|---|---|
| Individual computers (IPv4 addresses) | | `authorization.credentialed.linux.hosts` |
| Address ranges (CIDR) | | `authorization.credentialed.linux.cidrs` |
| Account used (label only, never a key or password) | | `authorization.credentialed.linux.account_label` |
| Sign-in method (tick one) | [ ] SSH key file (`ssh-key`) [ ] SSH agent, one approved key (`ssh-agent`) | `authorization.credentialed.linux.method` |

Password sign-in is not supported. Each computer's identity (host) key is approved before the first check. If it
changes later, checks on that computer stop.

**Administrator (sudo) commands** (tick one):

- [ ] Not allowed (default). Only commands that need no administrator rights are run.
- [ ] Allowed for the fixed, read-only sudo command list. This also needs `credentialedScope.linux.sudoAllowed`
  set to `true` in `scope.json` AND the operator's run-time switch, so it is never turned on by one setting alone.
  No sudo password is ever typed or stored.

## 6. Systems run or hosted by someone else

List every system in the ranges above that a third party runs or hosts (for example a managed service provider,
a hosting company or a software vendor), and any personal device whose owner has consented. A system listed here
is only checked when its owner's consent is recorded. Goes in `authorization.third_party_systems`.

| System (`system`) | Owner / provider (`owner`) | Computers (`hosts`) | Ranges (`cidrs`) | Consent reference (`consent_ref`; blank = do not check) |
|---|---|---|---|---|
| | | | | |
| | | | | |

## 7. Acceptable-use terms accepted by the operator

| Field | Value | Goes in `scope.json` |
|---|---|---|
| Acceptable-use text version accepted | | `authorization.aup_text_version` |
| Recorded by (operator id) | | `authorization.recorded_by` |
| Recorded at (date, time and offset) | | `authorization.recorded_at` |

## 8. Data that will be collected

Signed-in checks collect information that can identify people, for example computer names such as `JSMITH-LT`,
names of non-default local administrators (Windows), names of extra accounts with root rights (Linux), the raw
Linux account list (kept in the evidence folder) and software installed for one user. It is handled under the
engagement's data-processing terms and destroyed with the engagement (`docs/DATA-HANDLING.md` section 6).

Agreed retention for this data: ______ days after report delivery (default 90).

Who tells staff, where required, that their information was collected from systems rather than from them
(for example NZ IPP 3A or GDPR Art. 14): ______________________

## 9. Exclusions and conditions

Anything that must not be checked, times to avoid, people to tell before or after, and any other condition:

______________________________________________________________________________________

______________________________________________________________________________________

## 10. Signature

By signing, the authorizer confirms they have the authority described in section 2 and allow the read-only,
signed-in checks described above on the listed systems during the period in section 3.

| | |
|---|---|
| Name | |
| Role | |
| Organisation | |
| Signature | |
| Date | |

---

## Operator steps after signing

1. Save the final signed file (for example as PDF) and do not change it afterwards.
2. Compute its SHA-256 and put the 64 lowercase hex characters in `authorization.signed_document.sha256`:
   - Windows PowerShell: `(Get-FileHash -Algorithm SHA256 .\signed-authorization.pdf).Hash.ToLower()`
   - Linux or macOS: `sha256sum signed-authorization.pdf` (or `shasum -a 256 signed-authorization.pdf`)
3. Copy the fields into the `authorization` record in `scope.json` exactly as signed, using the "Goes in
   `scope.json`" column. Add `"schema": "axoltek.authorization/1"`.
4. Every signed-in run records the record's hash in the evidence chain before contacting any computer. If the
   signed document changes, sign a new one and update the hash.
5. Keep the signed copy with the engagement records and destroy it with them.
