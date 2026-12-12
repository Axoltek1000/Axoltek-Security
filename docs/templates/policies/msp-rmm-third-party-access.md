# MSP, RMM and third-party remote access policy

| | |
|---|---|
| Organisation | [[ORG_NAME]] |
| Policy owner | [[POLICY_OWNER]] |
| Approved by | [[APPROVER_NAME]], [[APPROVAL_DATE]] |
| Next review | [[REVIEW_DATE]] |

> Alignment, not certification. Helps align with NIST CSF 2.0 GV.SC-07 and PR.AA-05,
> ISO/IEC 27001 A.5.19-A.5.22, CIS v8 control 15, NZ PSR GOV5, Essential Eight
> "restrict administrative privileges".

## 1. Why

A single compromised managed service provider (MSP) or remote monitoring and
management (RMM) tool can reach every customer at once. Attackers have abused
stolen MSP application credentials to reach thousands of tenants. This policy sets
the minimum controls for anyone who manages our systems remotely.

## 2. Inventory

[[OWNER_ROLE]] keeps a list of every third party with remote access, the tool they
use (RMM, remote desktop, VPN, delegated admin in cloud tenants), the accounts and
permissions they hold, and the contract reference. Unknown RMM agents found on
devices are treated as a security incident until explained.

## 3. Minimum requirements for providers

1. Named individual accounts with phishing-resistant MFA; no shared logins.
2. Least privilege and time-limited delegated admin (for example GDAP in Microsoft
   365 instead of permanent full admin).
3. Only approved RMM tools: [[APPROVED_RMM_TOOLS]]. Other remote tools are blocked.
4. Access is logged and the logs are available to us for [[LOG_RETENTION_DAYS]] days.
5. The provider tells us within [[NOTIFY_HOURS]] hours of any incident that could
   affect us.
6. Provider application secrets and certificates used to reach our tenant are
   rotated at least every [[ROTATION_DAYS]] days.
7. High-impact actions (new admins, MFA resets, mass changes, scripts pushed to all
   devices) need our approval or a change ticket.

## 4. Our controls

- Review provider permissions every [[REVIEW_INTERVAL]].
- Alert on new OAuth applications, new delegated-admin relationships and RMM
  installs.
- Keep a way to cut off provider access fast (disable accounts, revoke app consent,
  block RMM) and test it yearly.

## 5. Offboarding

On contract end, remove accounts, app consents, RMM agents and VPN profiles within
[[OFFBOARD_DAYS]] days and confirm in writing.
