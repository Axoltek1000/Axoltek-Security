# Australia: Notifiable Data Breaches (NDB) scheme - assessment and notification template

> **Verify with legal counsel.** This template is a planning aid for the Australian *Privacy Act 1988* (Cth), Part IIIC. It is not legal advice. Confirm whether the scheme applies to the entity, whether the breach is an "eligible data breach", and the exact obligations with the entity's legal counsel before relying on it.

Timer support: `python -m axoltek.response timers --facts facts.json --regimes au` (roadmap IR-3) computes the 30-day assessment clock from `suspected_at`. It labels every output "verify with legal counsel".

---

## 1. Clocks

| Event | Statutory basis (summary) | Clock |
|---|---|---|
| Reasonable grounds to **suspect** an eligible data breach | s 26WH: carry out a reasonable and expeditious assessment | **Within 30 days** of becoming aware of the grounds |
| Reasonable grounds to **believe** an eligible data breach occurred | s 26WK: prepare a statement and give it to the OAIC | **As soon as practicable** |
| Notify affected individuals | s 26WL: notify all, notify those at risk, or publish | **As soon as practicable** after the OAIC statement |

Record each date in the engagement's incident log (UTC):

- Suspected at: `____-__-__T__:__Z`
- Assessment completed at: `____-__-__T__:__Z`
- Believed (eligible data breach confirmed) at: `____-__-__T__:__Z`
- OAIC statement lodged at: `____-__-__T__:__Z`
- Individuals notified at: `____-__-__T__:__Z`

## 2. Eligible data breach test (s 26WE)

All three must be true:

1. Unauthorised access to, unauthorised disclosure of, or loss of personal information held by the entity.
2. A reasonable person would conclude this is **likely to result in serious harm** to any of the individuals.
3. The entity has **not** been able to prevent the likely risk of serious harm with remedial action (s 26WF exception).

Harm factors to consider (s 26WG): kind and sensitivity of the information; protections (encryption, and whether the key was also compromised); who obtained or could obtain it; the nature of the harm.

## 3. Statement to the OAIC (s 26WK(3)) - fields

| Field | Content |
|---|---|
| Entity identity and contact details | |
| Description of the eligible data breach | |
| Kind(s) of information concerned | |
| Recommended steps individuals should take | |
| (If applicable) other entities involved | |

Lodge through the OAIC's online Notifiable Data Breach form.

## 4. Message to individuals - outline

1. What happened, and when (plain language).
2. What information was involved.
3. What we have done (containment, remediation).
4. What you should do (password reset, card monitoring, scam awareness).
5. Who to contact, and that a complaint can be made to the OAIC.

## 5. Evidence and custody

- Record the technical state in `evidence/evidence-manifest.jsonl` and hand-overs with `python -m axoltek.response custody ...` (IR-2).
- Do not download, scrape or retain exposed personal records beyond what the investigation needs.

## 6. Related obligations to check with counsel

- Sector or state regimes (for example, the *My Health Records Act 2012* breach rules, APRA CPS 234 notification to APRA within 72 hours of becoming aware of a material information security incident, and the Security of Critical Infrastructure Act cyber-incident reporting).
- Cross-border obligations if individuals in other jurisdictions (for example the EU) are affected: see `gdpr_breach_notification.md` and `nz_privacy_act_breach_procedure.md`.
