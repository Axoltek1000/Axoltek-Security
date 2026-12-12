# Network egress policy

| | |
|---|---|
| Organisation | [[ORG_NAME]] |
| Policy owner | [[POLICY_OWNER]] |
| Approved by | [[APPROVER_NAME]], [[APPROVAL_DATE]] |
| Next review | [[REVIEW_DATE]] |

> Alignment, not certification. Helps align with NIST CSF 2.0 PR.IR-01 and DE.CM-01,
> CIS v8 control 13, ISO/IEC 27001 A.8.20-A.8.22, NZISM gateway and network chapters,
> MITRE ATLAS AML.T0040 (AI API access by unapproved processes).

## 1. Purpose

Attackers, including AI-driven tooling and malware that queries LLM APIs, rely on
servers being able to reach anything on the internet: webhook and paste sites,
tunnelling services, out-of-band testing domains and AI APIs. Limiting outbound
traffic cuts off command and control and data theft.

## 2. Rules for servers and infrastructure

1. **Deny by default.** Servers may only connect out to destinations on the
   allow-list for their role ([[EGRESS_ALLOWLIST_LOCATION]]): update mirrors, time,
   DNS resolvers, named SaaS APIs.
2. **DNS through approved resolvers only**, with logging. Direct DNS to the internet is blocked.
3. **Blocked categories** for servers: webhook catchers, paste sites, tunnelling and
   reverse-proxy services, dynamic DNS, anonymisers, and public out-of-band
   interaction (OAST) domains.
4. **AI API destinations** (LLM providers, AI gateways) are allowed only from
   approved hosts and processes listed in the AI register. Anything else talking to
   an AI API is investigated.
5. **Database, backup, domain controller and hypervisor hosts** have no general
   internet access.

## 3. Rules for user devices

Web traffic goes through [[WEB_FILTER]] with category blocking for malware,
newly registered domains and the categories above.

## 4. Testing the policy

Egress is tested at least every [[TEST_INTERVAL]] with a harmless DNS lookup to an
organisation-owned canary domain (Axoltek task `T2-EGRESS-POSTURE`, Tier 2, with a
SOC deconfliction ticket). Tests never send real data.

## 5. Exceptions

Requests go to [[NETWORK_OWNER]] with business reason, destination, duration and
owner. Exceptions expire after [[EXCEPTION_MAX_DAYS]] days.
