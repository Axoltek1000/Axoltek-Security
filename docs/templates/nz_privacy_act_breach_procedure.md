# New Zealand Privacy Act 2020: Notifiable Privacy Breach Procedure

> **Operational Procedure:** Assessment & Reporting of Notifiable Privacy Breaches  
> **Regulatory Reference:** New Zealand Privacy Act 2020 (Part 6, ss 112–120) / OPC Guidelines

> [!NOTE]
> **Legal Disclaimer:** This procedure outlines technical assessment workflows in the event of an identified breach or accidental disclosure of personal information during security testing.

---

## 1. Statutory Threshold: Serious Harm Assessment

Under section 112 of the Privacy Act 2020, a breach is **notifiable** if it is reasonable to believe that the privacy breach has caused serious harm to an affected individual, or is likely to do so.

### Four-Factor Harm Assessment Matrix (s 113)

When sensitive personal information is discovered exposed during an assessment:
1. **Action taken to mitigate harm:** Has the asset been immediately isolated, the exposed port closed, or the credential revoked?
2. **Nature of the personal information:** Does the disclosure involve financial data, health information, unhashed passwords, or government identifiers?
3. **Likely recipients of the information:** Was the information accessible to the public internet, indexed by search engines, or restricted to an internal segmented subnet?
4. **Security measures protecting the information:** Was the data encrypted with modern ciphers, pseudonymized, or in cleartext?

---

## 2. Technical Response Workflow

```mermaid
flowchart TD
    DISCOVERY[Vulnerability Discovery with Exposed Personal Data] --> CONTAIN[1. Immediate Technical Containment]
    CONTAIN --> ASSESS[2. Execute Four-Factor Harm Assessment]
    ASSESS --> DECISION{Likely to cause Serious Harm?}
    DECISION -->|Yes| NOTIFY[3. Trigger Notifiable Breach Workflow]
    DECISION -->|No| LOG[Record in Internal Incident Log]
    NOTIFY --> OPC[Notify Office of the Privacy Commissioner OPC]
    NOTIFY --> SUBJECTS[Notify Affected Individuals unless exception applies]
    OPC --> REMEDIATE[4. Implement Review-Before-Run Hardening]
    SUBJECTS --> REMEDIATE
```

### Step 1: Immediate Containment
- Record the technical state in `evidence-manifest.jsonl`.
- Inform the client primary contact immediately via out-of-band communication (phone/encrypted chat).
- Do not download, scrape, or retain exposed personal records.

### Step 2: Harm Assessment
- Execute `axoltek.compliance.pii` scan on the exposed sample to determine the sensitivity tier (`TIER_1_CRITICAL`, `TIER_2_HIGH`).
- Determine exposure duration and whether unauthorized third parties accessed the endpoint prior to the assessment.

### Step 3: Notification Timelines
- **Notification to OPC:** Must be made as soon as practicable after becoming aware of a notifiable breach.
- **Notification to Individuals:** Must be made directly unless an exception applies (e.g., risk of worsening security, health and safety risk, or individual is untraceable).

### Step 4: Verification & Closeout
- Execute re-assessment scan via `Compare-Engagement.ps1` to confirm vulnerability resolution (`VERIFIED_FIXED`).
- Issue cryptographic tombstone upon completion of post-incident review.

