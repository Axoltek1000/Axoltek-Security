# Privileged access policy (PAW and FIDO2)

| | |
|---|---|
| Organisation | [[ORG_NAME]] |
| Policy owner | [[POLICY_OWNER]] |
| Approved by | [[APPROVER_NAME]], [[APPROVAL_DATE]] |
| Next review | [[REVIEW_DATE]] |

> Alignment, not certification. Helps align with Essential Eight "restrict administrative
> privileges" and "multi-factor authentication", NIST CSF 2.0 PR.AA-01/03/05, CIS v8
> controls 5 and 6, ISO/IEC 27001 A.8.2, NZISM privileged-access requirements.

## 1. Purpose

Automated attack tools try stolen passwords and session tokens at machine speed.
Admin accounts protected only by a password or SMS code fall quickly. This policy
makes privileged access hard to steal and easy to audit.

## 2. Scope

Domain, cloud tenant (Entra ID, Google Workspace, AWS, Azure, GCP), server,
network device, hypervisor, backup console, firewall, SaaS admin and break-glass
accounts.

## 3. Rules

1. **Separate accounts.** Admins use a separate admin account, never their everyday
   account, and never read email or browse the web with it.
2. **Phishing-resistant MFA.** Every privileged account uses FIDO2 security keys or
   platform passkeys (or smart cards). SMS, voice and push-only MFA are not allowed
   for admins.
3. **Privileged access workstations (PAW).** Tier-0 administration (domain
   controllers, identity tenant, backup, hypervisors) is done only from a hardened
   PAW or a hardened jump host with no email or general web access.
4. **Just-in-time.** Standing admin rights are removed where the platform supports
   time-limited elevation ([[PIM_TOOL]]), maximum [[MAX_ELEVATION_HOURS]] hours.
5. **Least privilege.** Admin roles are scoped to what the job needs; Global/Domain
   Admin membership is limited to [[MAX_TIER0_ADMINS]] named people.
6. **Break-glass.** [[BREAK_GLASS_COUNT]] emergency accounts with FIDO2 keys stored
   in a safe, excluded from conditional access only where required, and alerting on
   every sign-in.
7. **Service accounts.** Use managed identities / gMSA; no interactive logon; no
   Domain Admin rights.
8. **Management interfaces** of firewalls, VPNs, hypervisors and backup consoles are
   not reachable from the internet.

## 4. Monitoring

Alert on: new privileged role assignments, MFA method changes on admin accounts,
sign-ins from new countries or hosting providers, and any break-glass use.

## 5. Recertification

Owners review all privileged accounts every [[RECERT_INTERVAL]] and remove anything
not needed.
