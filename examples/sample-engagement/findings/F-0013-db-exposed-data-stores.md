id:              F-0013
title:           Database & in-memory data listeners exposed to untrusted network segments (2 listener(s))
severity:        High
cvss:            7.8  (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N)
workstream:      database
assets:          Microsoft SQL Server (MSSQL) (:1433 on 10.50.20.45), Redis In-Memory Store (:6379 on 10.50.20.48)
status:          confirmed
description:     Identified 2 relational or NoSQL/in-memory database listener(s) (Microsoft SQL Server (MSSQL) (:1433 on 10.50.20.45), Redis In-Memory Store (:6379 on 10.50.20.48)) bound to network interfaces without strict application-tier microsegmentation or enforced mTLS/authentication. Exposed Redis, MongoDB, Elasticsearch, or SQL Server listeners allow attackers to bypass web-application authentication and query or poison data stores directly.
evidence:        engagement/assets/database-posture.json
attack_path:     Attacker reaches flat internal subnet -> connects to exposed Redis (:6379) or SQL (:1433) listener -> harvests cached session tokens, dumps tables, or invokes xp_cmdshell / LUA sandbox escape.
mitre_attack:    T1213 (Data from Information Repositories), T1190 (Exploit Public-Facing Application), T1505.001 (SQL Stored Procedures)
business_impact: Direct unauthorized access to customer PII, financial records, or application session caches, bypassing application-layer access controls.
remediation:     Bind local database listeners strictly to 127.0.0.1 or isolate database servers inside a dedicated DB VLAN reachable only from authorized application tier IPs; enforce TLS 1.2/1.3 encryption in transit, Transparent Data Encryption (TDE) at rest, disable xp_cmdshell, and require strong authentication (Redis ACLs / Entra Managed Identity).
detection_engineering: Alert in SIEM/DAM on any TCP connection to ports 1433, 3306, 5432, 6379, 9200, or 27017 originating from end-user workstation subnets or non-whitelisted hosts; monitor SQL Event IDs 18456 (login failure) and 15457 (xp_cmdshell configuration change).
verification_steps: Re-run Invoke-ExpandedDiscovery.ps1 and confirm database listeners are restricted to authorized application subnets with zero unauthenticated handshakes.
owner:           Database & Data Engineering Team
effort:          Medium
framework_refs:  CIS Controls v8 3.3, 3.10, 3.11, 12.2; NIST CSF 2.0 PR.DS-01, PR.DS-02; ASD Essential Eight; NZISM 18.2

