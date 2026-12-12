# GDPR personal data breach - notification template (Articles 33 and 34)

> **Verify with legal counsel.** This template is a planning aid for the EU GDPR (and the UK GDPR, which has the same structure; the UK supervisory authority is the ICO). It is not legal advice. Confirm the lead supervisory authority, whether the breach is notifiable, and the deadline with the controller's legal counsel or DPO.

Timer support: `python -m axoltek.response timers --facts facts.json --regimes gdpr` (roadmap IR-3) computes the 72-hour clock from `aware_at` and labels every output "verify with legal counsel".

---

## 1. Clocks

| Obligation | Article (summary) | Clock |
|---|---|---|
| Notify the supervisory authority | Art. 33(1): unless the breach is unlikely to result in a risk to rights and freedoms | **Without undue delay and, where feasible, not later than 72 hours after becoming aware.** If later, give the reasons for the delay. |
| Processor informs controller | Art. 33(2) | Without undue delay after becoming aware |
| Communicate to data subjects | Art. 34(1): when likely to result in a **high** risk | Without undue delay |
| Document every breach | Art. 33(5): facts, effects, remedial action | Always, even when not notified |

Record (UTC):

- Became aware at: `____-__-__T__:__Z` (the controller has a reasonable degree of certainty that a security incident compromised personal data)
- 72-hour mark: `____-__-__T__:__Z`
- Supervisory authority notified at: `____-__-__T__:__Z` (reference: ______)
- Data subjects informed at: `____-__-__T__:__Z`

## 2. Notification to the supervisory authority - minimum content (Art. 33(3))

| Field | Content |
|---|---|
| (a) Nature of the breach, categories and approximate number of data subjects, categories and approximate number of records | |
| (b) Name and contact details of the DPO or other contact point | |
| (c) Likely consequences of the breach | |
| (d) Measures taken or proposed, including mitigation | |

Information may be provided in phases (Art. 33(4)) when it is not all available within 72 hours.

## 3. Communication to data subjects (Art. 34(2)) - outline

1. Plain-language description of the nature of the breach.
2. Name and contact details of the DPO or contact point.
3. Likely consequences.
4. Measures taken or proposed, and what the person can do to protect themselves.

Exceptions (Art. 34(3)): the data was unintelligible (for example, encrypted and the key not compromised); subsequent measures mean the high risk is no longer likely; or individual communication would involve disproportionate effort (then a public communication instead).

## 4. Internal breach record (Art. 33(5))

| Field | Content |
|---|---|
| Breach reference | |
| Facts | |
| Effects | |
| Remedial action | |
| Decision on notification (and reasons if not notified or notified late) | |

## 5. Evidence and custody

- Record the technical state in `evidence/evidence-manifest.jsonl` and hand-overs with `python -m axoltek.response custody ...` (IR-2).
- Minimise: keep only what the investigation and the Art. 33(5) record need.

## 6. Related obligations to check with counsel

- NIS2 incident reporting for essential and important entities (early warning within 24 hours, notification within 72 hours, final report within one month) runs in parallel with GDPR.
- Sector rules (DORA for financial entities, eIDAS trust services, ePrivacy for telecom providers).
- Other jurisdictions where data subjects live: see `au_ndb_breach_notification.md` and `nz_privacy_act_breach_procedure.md`.
