<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Axoltek legal review (pre-release)

> **This is not legal advice.** It was prepared from the repository as it stood on 2026-12-11 by the
> project's engineering side, not by a lawyer. It collects facts about the software, flags risks and
> sets out questions, so that the owner and their counsel can make decisions quickly. Nothing here
> says what is lawful for a particular person, organisation or country. Statements about statutes,
> licences and export rules are a good-faith reading of the public texts and must be checked by
> qualified counsel in each relevant jurisdiction before anyone relies on them. Points marked
> **(to verify)** have not been checked against the primary source.

**Audience.** The owner of the Axoltek project and the owner's counsel.

**Companion files.**

| File | What it is |
|---|---|
| [`data/legal/third-party-inventory.json`](../../data/legal/third-party-inventory.json) | Machine-readable inventory of every third-party package, tool, model, PowerShell module, CI action, vendored asset and runtime feed, with licence, redistribution status, obligations and conflict status. |
| `tools/axoltek/tests/test_third_party_inventory.py` | Fails when a new dependency, tool, model, PowerShell module, CI action or vendored licence folder appears without an inventory entry, or an entry goes stale or a licence label changes. |
| [`docs/LEGAL.md`](../LEGAL.md) | The public legal notes and Acceptable Use Policy (AUP). This review does not replace it. |
| [`THIRD-PARTY-NOTICES.md`](../../THIRD-PARTY-NOTICES.md), [`NOTICE`](../../NOTICE), [`CLA.md`](../../CLA.md), [`TRADEMARKS.md`](../../TRADEMARKS.md), [`DISCLAIMER.md`](../../DISCLAIMER.md) | The licensing, attribution and disclaimer files reviewed below. (`COMMERCIAL-LICENSE.md` was deleted on 2026-12-11; see section 0.) |

> **Read section 0 first.** On 2026-12-11 the owner relicensed the project to the Apache License 2.0.
> Sections 1 to 7 below were written for the earlier PolyForm Noncommercial 1.0.0 and dual-licensing
> model and are kept as the record of that review. Section 0 says which findings, questions and owner
> decisions that change makes obsolete, resolves or changes, and lists the new questions it raises.

**Summary of the most important findings** (details in the sections that follow; written before the
2026-12-11 relicence, so items 1, 2 and 4 are superseded by section 0):

1. The PolyForm Noncommercial 1.0.0 choice works for individuals, charities, schools, universities,
   public research, public safety or health bodies and government. **Most organisations the mission
   wants to help are businesses, and every for-profit business needs the paid licence**, even for
   assessing its own network. There is no paid licence agreement drafted yet, and the licensor is
   not yet a named legal entity (section 1.6).
2. Several repository statements said more than the licence text does (non-profits other than
   charities; notice files and GUI attribution described as licence conditions). The README and
   NOTICE were corrected in this review, and `docs/LEGAL.md` section 7 in the 2026-12 release close-out;
   `COMMERCIAL-LICENSE.md` section 1 still needs the same correction (owner decision D4; section 1.7).
   **[Obsolete 2026-12-11: file deleted.]**
3. No copyleft code is bundled, and the Python dependencies are all permissive. The open items are:
   the **Nmap Public Source License** position on the scan runners that execute Nmap and parse its
   output; the **climate protocol numbers** that equal an LGPL-2.1 library's enum values; and
   **model licences** in the hardware recommender's catalogue, two of which are non-commercial or
   research-only and several of which are mislabelled (section 2).
4. Export controls: the source is probably outside the controls as published software, but the
   PolyForm restriction on commercial use is a dissemination restriction that counsel should
   weigh against the US "published" test. Compiled installers, the handheld device and paid
   support are separate questions (section 3).
5. Active defence is containment on the organisation's own or authorised assets, with two people on
   two enrolled devices, dry run by default and no hack-back. That design matches the computer-misuse
   laws reviewed. The legal exposure sits in **employment and privacy law** when staff accounts are
   disabled or mailbox rules are read or deleted, and in **negligence or product liability** if a
   containment step harms a third party (sections 4 and 5).
6. The name of a known offensive agentic framework, **ARTEX**, appears in 10-language GUI headings
   and report templates next to Axoltek features. Recommend renaming those headings to generic words
   and keeping the name only in cited threat-intelligence data (section 5.5).

---

## Contents

0. [Licence decision of 2026-12-11: Apache-2.0](#0-licence-decision-of-2026-12-11-apache-20)
1. [PolyForm Noncommercial 1.0.0 (historical)](#1-polyform-noncommercial-100-historical)
2. [Third-party inventory and compatibility](#2-third-party-inventory-and-compatibility)
3. [Dual-use and export controls](#3-dual-use-and-export-controls)
4. [Lawful use](#4-lawful-use)
5. [Liability, warranty, safety of automated containment, insurance, trademarks](#5-liability-warranty-safety-of-automated-containment-insurance-trademarks)
6. [Questions for counsel and open owner decisions](#6-questions-for-counsel-and-open-owner-decisions)
7. [Changes made during this review](#7-changes-made-during-this-review)

---

## 0. Licence decision of 2026-12-11: Apache-2.0

**Decision (owner, 2026-12-11).**

- Axoltek's own code, documentation and data are relicensed from PolyForm Noncommercial 1.0.0 to the
  **Apache License 2.0** (SPDX `Apache-2.0`). `LICENSE` and `LICENSES/Apache-2.0.txt` hold the unmodified
  text published by the Apache Software Foundation. `NOTICE` is now an Apache-style notice file.
- The relicence rests on the owner being the **sole copyright holder**: no outside contribution has been
  accepted (question C31 asks counsel to confirm the basis).
- The **commercial licence is retired** and `COMMERCIAL-LICENSE.md` is deleted. Apache-2.0 allows commercial
  use, so none is needed. Enterprise, support and partnership enquiries go to `licensing@axoltek.net`
  (`SUPPORT.md`).
- Contributions use a **light CLA**, `CLA.md` version 2.0. The contributor keeps the copyright and grants
  Axoltek a broad copyright and patent licence, including the right to sublicense and to distribute the
  contribution under other terms in **future** releases. Code already released under Apache-2.0 stays
  Apache-2.0. DCO sign-off remains the record of origin.
- **Unchanged:** the Axoltek name, logo and mascot stay unregistered trademarks (Apache-2.0 section 6 grants
  no trademark rights; `TRADEMARKS.md` now requires anyone who distributes or publishes a modified version,
  commercial or not, to use another name and remove or replace the brand media, while unmodified copies,
  mirrors and forks and the logo as shown by unmodified Axoltek software and its reports are allowed). Brand media stay `LicenseRef-Axoltek-Brand-Assets` (all rights reserved);
  `CODE_OF_CONDUCT.md` stays CC-BY-4.0; third-party material keeps its own licence. The **device firmware
  stays proprietary and unpublished** and is not covered by Apache-2.0.
- The **AI model licence gate** (section 2.6, D8) is unchanged: it is about each model maker's licence,
  not about Axoltek's own licence.
- New **`DISCLAIMER.md`** ("Project status and disclaimer"): pre-release community edition, not used in
  production or commercially, no independent security audit, "as is" under Apache-2.0 sections 7 and 8,
  and a list of known limitations.

**What this does to the findings above.** Section 1 (PolyForm scope, grey zones, the "commercial" question,
the cure period, the free-versus-paid split) no longer describes the project and is kept only as a record.
Section 1.4's point about contributor patents is now covered by Apache-2.0 section 3 and CLA section 3.
Section 2's "no conflict" findings were made against PolyForm and a proprietary licence; they are
re-checked against Apache-2.0 in C32. Section 3's concern that the PolyForm commercial-use restriction might
stop the source being "published" for export purposes falls away (C14). Sections 4 and 5 (lawful use,
containment, liability) are unchanged except where a "commercial edition" is assumed (C25 to C27).

If any copy of Axoltek was ever passed to anyone under PolyForm Noncommercial 1.0.0 before 2026-12-11, that
recipient keeps the PolyForm licence for that copy and may also use the Apache-2.0 version (C31).

### 0.1 Owner decisions re-examined

| Decision | Status after 2026-12-11 | Reason |
|---|---|---|
| D1 legal entity | **Still open, blocks the first outside contribution** | A named legal person is still needed as CLA licensee, trademark owner and party to any support contract. CLA v2.0 section 1 now defines "Axoltek" as the person or legal entity that holds the project's copyright and publishes it under the Axoltek name, but the owner should publish that legal name (the individual trading as Axoltek, or the company once formed) in `CLA.md` section 1, and, if counsel agrees, in `NOTICE` and the copyright line, **before the first outside contribution is merged** (C1). |
| D2 small-business / non-profit offer | **Obsolete** | Apache-2.0 lets every business and non-profit use Axoltek free of charge. |
| D3 commercial licence agreement and grey-zone guidance | **Obsolete** | The commercial licence is retired; there is no "commercial" boundary to explain. A paid support or services agreement, if ever offered, is a new item (C3 changed). |
| D4 `COMMERCIAL-LICENSE.md` wording | **Obsolete** | The file is deleted. |
| D5 climate-profile tag | **Unchanged, open** | Not tied to Axoltek's own licence. |
| D6 native-speaker review | **Unchanged, open** | Now also covers `DISCLAIMER.md` wording shown in the app, if any. |
| D7 Nmap path | **Changed, open** | The NPSL question now concerns runners released under Apache-2.0, which lets anyone build proprietary products on them (C10 changed). |
| D8 model catalogue | **Unchanged, done** | Third-party model licences; independent of Axoltek's licence. |
| D9 ARTEX headings | **Unchanged, done** | - |
| D10 decoy auto-response | **Unchanged, open** | - |
| D11 containment section in the authorisation template | **Unchanged, open** | - |
| D12 licence notice for business profiles | **Changed, partly obsolete** | No Axoltek licence notice is needed for `smb`, `msp` or `enterprise` profiles. The PingCastle / CIS-CAT Lite third-party-use notice for MSP users stays open. |
| D13 trademark clearance and filing | **Changed, open, higher priority** | With a permissive licence the trademark is the main protection against confusing forks. The domain and GitHub organisation to confirm are those named in `NOTICE`. |
| D14 export assessment | **Unchanged, open** | Installers, device and paid technical help still need a view (C15). |
| D15 insurance | **Changed, open** | There is no commercial launch; insurance is for public release and any future paid support (C28). |
| D16 firmware LGPL check | **Unchanged, open** | Firmware stays proprietary. |
| D17 enforcement procedure and CLA bot | **Changed** | The PolyForm 32-day cure procedure is obsolete. Still useful: a CLA bot that records CLA v2.0 acceptance, and a short procedure for `NOTICE`, attribution and trademark misuse. Until a bot is enabled, `CLA.md` section 6 requires a maintainer to record each acceptance (a pull-request comment naming the contributor, the CLA version and the date) before merging, and text offered in an issue is used only after CLA acceptance. |
| **D18 (new)** remove `LICENSES/PolyForm-Noncommercial-1.0.0.txt` | **Done 2026-12-12** | No file in the repository uses that SPDX identifier any more (the header sweep switched them all to `Apache-2.0`). The licence text and its line in the inventory's `licence_texts` were removed. |
| **D19 (new)** support and services offer | **Open** | Decide whether Axoltek offers paid support at all; if yes, it needs its own terms (C3 changed) and changes C25 to C27. |

### 0.2 Counsel questions re-examined

| Question | Status after 2026-12-11 | Reason |
|---|---|---|
| C1 licensor entity and assignments | **Unchanged** | Still needed for the CLA, the trademark and C31. |
| C2 meaning of "commercial" under PolyForm | **Obsolete** | No field-of-use restriction under Apache-2.0. |
| C3 commercial licence agreement | **Changed** | No licence agreement is needed. If paid support or services are offered, counsel should draft those terms instead (warranty, liability cap, export and sanctions clauses, acceptable use). |
| C4 PolyForm distribution grant | **Obsolete** | Apache-2.0 expressly allows redistribution, including for sale. |
| C5 PolyForm patent grant | **Obsolete** | Replaced by Apache-2.0 section 3 (explicit grant with termination on patent litigation). |
| C6 copyright in AI-assisted code | **Unchanged** | Affects what Axoltek can license and enforce under any licence. The AI-assistance statement moved from `NOTICE` to `docs/LEGAL.md` section 7 on 2026-12-12, so that redistributors need not carry it under Apache-2.0 section 4(d); counsel may move it back. |
| C7 which organisations are "noncommercial" | **Obsolete** | No longer relevant. |
| C8 review of the CLA | **Changed** | Now review CLA v2.0: acceptance by pull-request checkbox, the right to sublicense and to use other terms for future releases, moral rights, governing law, the organisation form. |
| C9 JA4 / JA4H and FoxIO licence | **Changed** | The question is now whether anyone using Axoltek commercially (allowed by Apache-2.0) needs a FoxIO licence for the JA4+ methods Axoltek reads. |
| C10 Nmap NPSL | **Changed, still highest priority** | Does releasing the scan runners under Apache-2.0, which allows proprietary reuse, conflict with the NPSL if the runners are derivative works? Nmap stays a separate program that is never bundled. |
| C11 climate protocol numbers and LGPL | **Unchanged** | - |
| C12 firmware LGPL compliance | **Unchanged** | - |
| C13 Llama "Built with Llama" and EU limits | **Unchanged** | Third-party model terms. |
| C14 EAR "published" despite the commercial-use restriction | **Obsolete** | Apache-2.0 places no restriction on further dissemination; the general "published" analysis in section 3.3 still needs confirming. |
| C15 to C17 export and feed terms | **Unchanged** | - |
| C18 sanctions screening | **Changed** | Now for any paid support and device shipments, not licence sales. |
| C19 to C24 lawful use, privacy, employment, translations | **Unchanged** | - |
| C25 EU Product Liability Directive | **Changed** | The free and open-source exclusion may now apply, since the project sells no licence; paid support (D19) could change that. |
| C26 Cyber Resilience Act | **Changed** | There is no commercial edition. Is the project an open-source software steward, and when would paid support make it a manufacturer? Downstream commercial suppliers carry their own duties. |
| C27 NZ Consumer Guarantees Act | **Changed** | The question is now whether free Apache-2.0 software is "supplied in trade", and how any paid support would contract out for business customers. |
| C28 insurance | **Unchanged** | - |
| C29 trademark clearance and filing | **Unchanged, higher priority** | See D13. |
| C30 the name ARTEX | **Unchanged** | - |

### 0.3 New questions for counsel raised by Apache-2.0

- **C31.** Confirm the relicence: that the owner was the sole copyright holder on 2026-12-11 (no outside
  contributions; check any contractor, employer or AI-tool terms), and what applies to any copy that may
  have been passed on under PolyForm Noncommercial before that date.
- **C32.** Confirm that every third-party item **bundled** in the repository or installers can be
  distributed with Apache-2.0 code when its notices travel with it: MIT, MIT-0, BSD-2/3-Clause, ISC,
  PSF-2.0, Apache-2.0, CC0-1.0 and public-domain items (THIRD-PARTY-NOTICES.md sections 1 and 2); LGPL
  libraries only as separately replaceable libraries, and none is bundled today; GPL-only material must not
  be bundled, and none is (the IR library excludes GPL-3.0-only sets; the climate numbers are C11).
  Engineering found no GPL-only and no non-commercial (NC) component bundled. Items that are **invoked,
  not bundled**: Nmap under the NPSL as a separate program (C10), and the GPL / AGPL tools in section 2.4.
  **Data with its own terms** keeps them whatever Axoltek's code licence is: FIRST EPSS (free use with
  citation), the vendor-published IP ranges, and the CIS Controls (CC BY-NC-ND 4.0) and CIS Benchmarks
  (CC BY-NC-SA 4.0, to verify) whose IDs Axoltek cites with its own paraphrases.
- **C33.** Now that anyone may use Axoltek commercially, is citing CIS control and benchmark IDs with
  Axoltek's own short paraphrases still outside the CIS non-commercial terms when a business uses or sells
  a product built on Axoltek? Same question for ISO, AICPA and PCI identifiers (THIRD-PARTY-NOTICES.md
  section 5).
- **C34.** Can `TRADEMARKS.md` require every fork, commercial or not, to rename and remove brand media,
  given Apache-2.0 section 6 and unregistered marks? Is keeping all-rights-reserved brand media
  (`LicenseRef-Axoltek-Brand-Assets`) inside an Apache-2.0 repository clear enough for recipients
  (`REUSE.toml`, `NOTICE`)? **[Changed 2026-12-12: the duty now applies only to modified versions that are
  distributed or published; unmodified copies, mirrors and forks may keep the brand media, and the logo may be
  shown and shared as unmodified Axoltek software renders it (app, reports, evidence packs). The logo copy in
  `tools/assets/` and the logo shown in tutorial screenshots and sample reports are now marked in `REUSE.toml`.]**
- **C35.** Does `DISCLAIMER.md` (including its known-limitations list) sit well with Apache-2.0 sections 7
  and 8, and could any statement in it be read as a warranty or a representation under NZ, Australian, UK
  or EU consumer and product law?
- **C36.** Is the CLA v2.0 right to "distribute under other terms in future releases", including
  proprietary terms, enforceable when accepted by a pull-request checkbox, and does it need different
  wording for contributors in the EU, the UK or Japan?

---

## 1. PolyForm Noncommercial 1.0.0 (historical)

> **Superseded on 2026-12-11.** The project is now licensed under Apache-2.0 (section 0). This section is
> kept as the record of the earlier review.

The repository's `LICENSE` file is the unmodified canonical text of the PolyForm Noncommercial
License 1.0.0 (checked line by line against the published text's structure: Acceptance, Copyright
License, Distribution License, Notices, Changes and New Works License, Patent License, Noncommercial
Purposes, Personal Uses, Noncommercial Organizations, Fair Use, No Other Rights, Patent Defense,
Violations, No Liability, Definitions). It is a **source-available** licence, not an open-source
licence: the Open Source Definition does not allow restrictions on fields of use, including
commercial use. The repository does not call Axoltek "open source" anywhere (search done).

### 1.1 What the licence allows

| Who / what | Licence text | Comment |
|---|---|---|
| Any noncommercial purpose | "Any noncommercial purpose is a permitted purpose." | "Noncommercial" is not defined. Its ordinary meaning, and the PolyForm project's stated intent, exclude use for or in a business. |
| Personal uses | "Personal use for research, experiment, and testing for the benefit of public knowledge, personal study, private entertainment, hobby projects, amateur pursuits, or religious observance, without any anticipated commercial application" | A home user assessing their own home network, a student, a hobbyist, an independent researcher publishing results. Not: a consultant preparing for paid work ("anticipated commercial application"). |
| Noncommercial organisations | "Use by any charitable organization, educational institution, public research organization, public safety or health organization, environmental protection organization, or government institution is use for a permitted purpose regardless of the source of funding or obligations resulting from the funding." | These organisations may use it for their own operations, including internal security assessment and live containment, even when they charge fees or receive commercial funding. |
| Changes and new works | Allowed "for any permitted purpose". | Forks are allowed for noncommercial purposes. |
| Distribution | A separate distribution licence, with the Notices duty. | See question C4: the distribution grant is not worded as limited to a permitted purpose, while the copyright licence is. |
| Fair use | Not limited. | Includes the NZ fair dealing exceptions and the US fair use doctrine. |
| Patents | Licence to the licensor's patent claims that a user would infringe by using the software. | Section 1.4. |

### 1.2 What the licence does not allow

- **For-profit companies using the software in their business** need a commercial licence. This
  includes a company assessing its own network, an IT department of a for-profit group, a managed
  service provider (MSP) or consultant using it for clients, and embedding or hosting it in a
  product or service.
- **Sublicensing and transfer** are not allowed ("No Other Rights"). A reseller cannot pass on
  PolyForm rights; every user gets the licence directly from the licensor.
- **Trademark use** is not licensed (TRADEMARKS.md).

**Grey zones the owner should decide or publish guidance on** (each is also a counsel question):

1. **Non-profits that are not charities** (incorporated societies, industry associations, clubs,
   trade unions, co-operatives). They are not in the list. Their use may still be a "noncommercial
   purpose", but that is uncertain. The README used to say "charitable and non-profit organisations";
   that was more than the licence says and has been corrected.
2. **A for-profit MSP or consultant working for a charity or school.** The charity's own use is
   permitted; the MSP's use is in trade. The safest reading is that the MSP needs a commercial
   licence. The owner may want a free or discounted MSP licence for work done only for eligible
   organisations.
3. **State-owned enterprises, Crown entity companies, council-controlled trading organisations,
   public hospitals' commercial arms, university spin-outs and commercial subsidiaries.** Whether
   each is a "government institution" or "educational institution" is unclear.
4. **Employees using it at work** in a for-profit employer, even "just to learn": this is use for
   the employer's business and is commercial.
5. **Volunteers** helping a charity: permitted through the charity's own permission.

### 1.3 Consequences for the mission "help organisations"

- The free edition helps charities, schools, universities, public research, public safety and health
  bodies, government agencies and individuals. It does **not** help small businesses, family firms,
  sole traders, MSPs or corporates without a paid licence. The GUI offers organisation profiles
  named `smb`, `msp` and `enterprise` (`data/org-profiles.json`); a user choosing one of them is very
  likely a commercial user. Recommend the GUI shows a plain licence notice when such a profile is
  chosen (GUI lane; nothing in this review changes the GUI).
- **Options for the owner** (not recommendations of one over another):
  - keep PolyForm Noncommercial and offer a free or low-cost commercial licence tier for small
    organisations through `COMMERCIAL-LICENSE.md`;
  - offer the community edition under a choice of licences, for example
    `PolyForm-Noncommercial-1.0.0 OR PolyForm-Small-Business-1.0.0`, so small businesses below that
    licence's thresholds (to verify: fewer than 100 people and under a revenue threshold) can use it
    free without a separate agreement;
  - offer a time-limited evaluation licence (the PolyForm project publishes a Free Trial licence) so
    businesses can test before buying.
  Any change of community licence needs the CLA (section 1.5) to cover past contributions, which it
  does as written.
- **Dual licensing only works if the licensor owns or controls all copyright** in what it licenses
  commercially (section 1.5) and only covers Axoltek's own material: third-party tools, data, models
  and standards keep their own terms (`COMMERCIAL-LICENSE.md` section 4 says this correctly).

### 1.4 Patent clause

- **Grant.** The licensor licenses the patent claims it "can license, or becomes able to license"
  that a user would infringe by using the software. Future patents the licensor acquires are
  included. The text does not repeat "for any permitted purpose" in the patent grant; whether the
  patent licence is therefore broader than the copyright licence, or is read down by "Acceptance"
  and the definition of "use", is question C5.
- **Patent defence.** A user who makes a written claim that the software infringes a patent loses
  their patent licence immediately; if the user's company makes the claim, the licence ends for work
  on behalf of that company.
- **Contributors' patents.** `CLA.md` section 3 gives an Apache-style patent licence from each
  contributor to the licensor and to recipients. This covers the gap that PolyForm's grant comes only
  from the licensor. The CLA has no patent-retaliation clause; that is a choice, not a defect.
- **Third-party patents.** FoxIO states that some JA4+ methods are patent-pending
  (`THIRD-PARTY-NOTICES.md` section 5). Axoltek only reads JA4 / JA4H values from logs. Neither the
  PolyForm licence nor the commercial licence can license third-party patents (question C9).

### 1.5 Contributor terms: CLA plus DCO

The repository already uses both: `CLA.md` (version 1.1, copyright and patent licence to the
licensor, with an express right to relicense commercially) and a DCO `Signed-off-by` line on every
commit (`CONTRIBUTING.md`).

- **Keep both.** A DCO alone only certifies origin; it gives the licensor no right to relicense a
  contribution commercially. The CLA is what makes dual licensing possible.
- **Before accepting outside contributions:**
  - name the legal entity that is the licensee of the CLA (today "Axoltek (axoltek.net)", with a
    promise to name an entity later);
  - add a governing-law and jurisdiction clause;
  - deal with **moral rights** (NZ Copyright Act 1994 Part 4; equivalent rights elsewhere): a
    consent or waiver to the extent the law allows (to verify how NZ treats moral rights in
    computer programs);
  - add an **entity CLA** form, signed by an authorised officer, for employer-owned contributions;
  - use a CLA bot that records who signed which version and when;
  - keep translations of the CLA unofficial (as `docs/LEGAL.md` already says).
- **The maintainer's own code.** If the owner contributes through a company later, assign the
  existing copyright to that company in writing.
- **AI-assisted code.** `NOTICE` (since 2026-12-12: `docs/LEGAL.md` section 7) says parts were written with AI coding assistants under human
  direction. The US Copyright Office and US courts require human authorship; New Zealand's Copyright
  Act has a rule for "computer-generated" works (section 5(2)(a): the author is the person who made
  the arrangements necessary for the work's creation). How much of the code is protected, in which
  countries, affects how far the licence can be enforced (question C6). Keeping a record of the
  human design, review and selection work helps.

### 1.6 Termination and cure

- The first time a user is notified **in writing** of a violation, their licences continue if they
  come into full compliance **and** take practical steps to correct past violations within
  **32 days**. Otherwise all their licences end immediately.
- The cure applies only to the **first** notice. A second violation after a cured first one ends
  the licences without a cure period.
- After termination, further use is copyright infringement; the licensor may still grant a new
  licence.
- **Recommendation:** adopt a written enforcement procedure: friendly first contact; a notice
  template that cites the "Violations" section; a register of notice dates per licensee (because
  only the first notice gives a cure period); an offer of a commercial licence as the normal way to
  cure commercial use.

### 1.7 Are the repository's own licence claims accurate?

| Claim | Where | Finding | Status |
|---|---|---|---|
| "Free for ... charitable and non-profit organisations" | README | The licence names charitable organisations, not non-profits in general. | **Fixed** in README (section 7). |
| Redistributions "must keep" TRADEMARKS.md and THIRD-PARTY-NOTICES.md, and the GUI and report attribution, under the licence's Notices section | NOTICE, README | The Notices section requires only the licence terms (or URL) and the `Required Notice:` lines. Third-party licences require their own notices. The rest is a request, which the licensor cannot add as a condition without changing the licence. | **Fixed** in NOTICE and README, and in `docs/LEGAL.md` section 7 (2026-12 close-out). `COMMERCIAL-LICENSE.md` section 1 now uses the same three-way split (2026-12-11, D4 resolved by engineering, counsel may revisit). |
| Forks "must be marked as changed under a different name" | NOTICE, README | Not a PolyForm condition. Passing off, consumer law and trademark law can still require it in practice. | **Softened** to "should" with the trademark reason. |
| Commercial use "including internal business or corporate security assessments" needs a commercial licence | NOTICE, README, COMMERCIAL-LICENSE.md | Consistent with the licence's purpose; "commercial" is undefined, so this is the licensor's interpretation. Recommend saying so ("in the licensor's view") and publishing the grey-zone guidance of section 1.2. | **Reworded** 2026-12-11: NOTICE, README, `docs/LEGAL.md` section 7 and `COMMERCIAL-LICENSE.md` sections 1 and 2 now say "in the licensor's view". The grey-zone guidance stays open (D3, C2, C7). |
| "This repository bundles zero GPL, LGPL or AGPL third-party code or datasets" | docs/LEGAL.md section 7 | True for files. The climate catalogue's protocol numbers equal an LGPL-2.1 library's enum values (no LGPL text, comments or vectors remain; the module docstrings state it is not a clean-room claim). See section 2.5. | **Reworded** 2026-12-11 to "no GPL, LGPL or AGPL third-party files", with the climate-catalogue caveat and a pointer to C11. The underlying question stays open (D5, counsel C11). |
| "Licensed ... as far as the law allows ... without any warranty" | NOTICE, LICENSE | Accurate quotation; see section 5.1 for limits. | OK. |
| Model router "catalog-verified models whose origin and licence have been reviewed" | `tools/axoltek/router/policy.py` | Was not true: several catalogue licence labels were wrong or incomplete (section 2.6). | **Fixed** 2026-12-11: the labels were corrected against each maker's published licence, and the refusal text now reads "not in Axoltek's model catalogue ... (origin and licence label taken from each maker's published terms; self-assessed, not legal advice)". `swarm/ai_config.py` no longer says "vetted catalogue". D8 resolved by engineering, counsel may revisit. |
| `cffi` licence "MIT" | THIRD-PARTY-NOTICES.md | Package metadata declares MIT-0. | **Fixed**. |
| A commercial licence "is a separate written agreement" | COMMERCIAL-LICENSE.md | No agreement template exists in the repository or was found. | **Reworded** 2026-12-11 to "would be a separate written agreement ... no standard agreement is published yet". Commissioning the agreement stays open (D3, counsel C3). |
| The licensor "Axoltek (axoltek.net)" | NOTICE, CLA.md | Not stated to be a legal entity. Contracts and enforcement need a legal person. | Open (owner, counsel C1). |

---

## 2. Third-party inventory and compatibility

The full inventory is `data/legal/third-party-inventory.json`; this section summarises it and
calls out what needs action. Rule of thumb used throughout: **bundling** (shipping a copy) brings the
third party's licence duties onto the distributor; **invoking** a separately installed program and
reading its output normally does not, with the Nmap licence as a deliberate exception.

### 2.1 Python packages

Sources: `tools/axoltek/requirements.txt` (runtime and test, hash-locked),
`tools/packaging/runtime-requirements.txt` (what installers bundle, hash-locked),
`tools/ci/ci-audit-requirements.txt` (CI only). `uv.lock` at the root is git-ignored and never
distributed. Licences were read from each installed package's metadata on 2026-12-11.

| Scope | Packages (licence) | Redistributed? | Obligations |
|---|---|---|---|
| Runtime (in installers) | attrs (MIT), cffi (MIT-0), cryptography (Apache-2.0 OR BSD-3-Clause; wheels include OpenSSL Apache-2.0 and Rust crates), jinja2 (BSD-3-Clause), jsonschema (MIT), jsonschema-specifications (MIT), markupsafe (BSD-3-Clause), pycparser (BSD-3-Clause), referencing (MIT), rpds-py (MIT), typing-extensions (PSF-2.0) | Yes, in installers built from the repository | Ship each package's licence files; `tools/packaging/collect_licenses.py` copies them into `LICENSES/third-party/`. |
| Optional | dnspython (ISC), pyserial (BSD-3-Clause) | No | None unless bundled. |
| Test | pytest, pluggy, iniconfig (MIT); packaging (Apache-2.0 OR BSD-2-Clause); pygments (BSD-2-Clause); colorama (BSD-3-Clause); exceptiongroup, tomli (MIT); pip (MIT) | No | None. |
| CI | pip-audit, cachecontrol, cyclonedx-python-lib, license-expression, msgpack, pip-api, py-serializable, requests, sortedcontainers (Apache-2.0); boolean.py (BSD-2-Clause); certifi (**MPL-2.0**); charset-normalizer, filelock, markdown-it-py, mdurl, packageurl-python, pip-requirements-parser, platformdirs, pyparsing, rich, tomli-w, urllib3 (MIT); defusedxml (PSF-2.0); idna (BSD-3-Clause) | No | None. certifi is the only weak-copyleft item and is CI-only. |

**Conflicts:** none. Permissive licences are compatible with both PolyForm Noncommercial and a
proprietary commercial licence, provided their notices travel with any bundle. The CPython
embeddable runtime (PSF-2.0 plus its bundled components) and the Inno Setup stub are also
redistributed by the Windows installer, with notices staged by the build.

### 2.2 Node, PowerShell, CI and platform

- **npm:** none. There is no `package.json`; the browser test harness (`tools/tests/*.mjs`) imports
  only `node:` built-in modules and drives a locally installed Chromium-based browser over the
  DevTools protocol. Node.js and the browser are test-time tools, never bundled.
- **PowerShell modules:** `ActiveDirectory` (Microsoft, from the operator's Windows install, used by
  the AD containment connector); `Maester` (MIT), `ScubaGear` (CC0, CISA) and `Invoke-AtomicRedTeam`
  (MIT) are installed from the PowerShell Gallery on the operator's machine; `AxoltekSchema.psm1` is
  Axoltek's own. None is bundled.
- **GitHub Actions:** `actions/checkout`, `actions/setup-python` (MIT), pinned by commit. CI only.
- **Other invoked programs:** PowerShell 7 (MIT), Git (GPL-2.0, invoked only), `dig` / `nslookup`,
  `nvidia-smi` / `rocm-smi`, the optional Claude CLI and Google Cloud CLI for cloud AI sign-in.

### 2.3 Vendored assets, fonts and data

| Item | Licence | Duty | Note |
|---|---|---|---|
| Feather icons (inline SVG in the GUI) | MIT | Copyright and permission notice | Met in THIRD-PARTY-NOTICES.md section 9.1. |
| Natural Earth coastlines | Public domain | None | Courtesy credit given. |
| Universal IR library `all.bin` (494 sets) | MIT, CC0-1.0, Axoltek's own | NOTICE.txt, PROVENANCE.csv and licence texts travel with the data | GPL-3.0-only sets excluded by default; allowlist enforced in code. |
| CISA KEV, FIRST EPSS seeds | Public domain; citation terms | Credit and citation | Met. |
| Cloud IP-range seed | Vendor-published data | Identification only | Each vendor's republishing terms not individually checked (review). |
| Synthetic GeoIP, Tor, abuse.ch seeds | Axoltek's own synthetic data | None | Live feeds keep their own terms. |
| Fonts | None bundled | None | System fonts only. |
| Axoltek logo | Axoltek's mark | TRADEMARKS.md | Not licensed for others' branding. |

Runtime feeds (NVD, CISA KEV, EPSS, abuse.ch, DB-IP Lite, government advisories, MSRC, OSV.dev and
its contributing databases, Red Hat, endoflife.date, nuclei templates) are downloaded by the
operator and not redistributed. The open items are already recorded in THIRD-PARTY-NOTICES.md
section 3: CC BY-SA 4.0 (Ubuntu, Alpine) and unstated terms (Debian, SUSE) must stay out of any
redistributed bundle until confirmed, and the MSRC terms need checking (counsel C17).

### 2.4 External tools the suite installs or invokes

`tools/tools.json` lists 52 tools plus a `commercial_reference_only` list; all are installed on the
operator's own machine from the publisher's channel (winget, apt, brew, Chocolatey, Scoop, pipx, Go,
pinned git commits, pinned release downloads with SHA-256, the PowerShell Gallery) and **none is
bundled**. That keeps GPL and AGPL terms (masscan, TruffleHog, Velociraptor, MISP, Steampipe:
AGPL-3.0; testssl.sh, John the Ripper, ScoutSuite, Wazuh, Aircrack-ng, Kismet: GPL-2.0; Nikto,
Lynis, DeTT&CT, CloudSploit: GPL-3.0; sigma-cli, OpenSCAP, Semgrep CLI: LGPL-2.1) attached to those
tools only. Rules to keep:

- never vendor, statically link, embed or ship a copyleft tool in the repository or installers;
- run them as separate programs and exchange data through files, pipes or documented output formats;
- a hosted commercial edition that runs AGPL tools unmodified does not trigger AGPL section 13 for
  Axoltek's code; modifying those tools would.

**Tools that need attention:**

| Tool | Issue | Recommendation |
|---|---|---|
| **Nmap** (NPSL) | The NPSL treats software "designed specifically to execute Nmap and parse the results" as a derivative work. Axoltek's scan runners do exactly that. If that reading applies, distributing the runners under PolyForm Noncommercial or a proprietary licence may conflict with the NPSL even in the free edition, and the commercial edition may need an **Nmap OEM licence**. | Highest-priority licence question (C10). Options: OEM licence; make Nmap optional and offer a non-Nmap scanner path; restructure the runner so it is a general-purpose scan-result importer. |
| **Npcap** | Free edition: no redistribution and a limited number of installations; business deployments beyond that need Npcap OEM or Enterprise. | Already disclosed; keep the GUI notice. |
| **PingCastle**, **CIS-CAT Lite** | Free editions limited to auditing your own organisation; MSSP or consulting use needs a paid vendor licence. | Show this to commercial and MSP users at install time (THIRD-PARTY-NOTICES.md marks it as an open platform item). |
| **Semgrep** | Registry rules licence restricts some commercial and SaaS use. | Do not use registry rules in a hosted commercial edition without checking. |
| **Nikto** | Scan databases have separate, more restrictive terms. | Never redistribute the databases. |
| **Steampipe** | CLI relicensed to AGPL-3.0 in 2023. | Invoke only; verify per version. |
| **Gophish** (MIT), **CALDERA**, **Atomic Red Team** | Licences are fine; the legal risk is how they are used (phishing simulations, emulation). | Covered by section 4 and the AUP. |
| Commercial scanners (Nessus, Qualys, Rapid7, Burp Suite Pro, Purple Knight, Defender) | Referenced only; user needs own licence. | No change. |
| **Ollama** | MIT; installed from the official download. | No conflict. |

### 2.5 Climate profiles and the LGPL library name

- `tools/axoltek/home/climate_catalog.py` writes protocol numbers that equal the `decode_type_t`
  values of IRremoteESP8266 (LGPL-2.1) so the device engine can switch on them. Milestone 1 removed
  comments, identifiers and test vectors derived from that library; the module honestly says this is
  not a clean-room implementation. Numeric interface values are usually treated as functional facts
  rather than protected expression, but that is a judgment for counsel (C11).
- **Owner decision still open:** device-generated heat-pump profiles carry the engine tag
  `irremoteesp8266`, which the PC schema no longer recognises as a climate engine profile. Options:
  accept the tag as a plain compatibility label (names are not copyrightable, and nominative use of
  a library name is normally fine), rename it on import, or reject such profiles.
- **Firmware (private, outside this repository):** if the proprietary device firmware statically
  links an LGPL-2.1 library, LGPL section 6 requires that users can relink the firmware with a
  modified library (for example by providing object files) and that the library's licence and
  source offer accompany the device. This review did not inspect the firmware (C12).

### 2.6 Open-weight models and cloud AI services (hardware recommender)

The router's catalogue (`data/model-catalog.json`) listed 27 entries in five capability tiers at the start
of this review; 26 remain after the 2026-12-11 engineering pass below. Weights
are never bundled: the operator pulls them through Ollama, or calls a cloud service with their own
account. Licence duties fall on whoever deploys the model, so they matter most for **commercial and
hosted** customers.

| Model(s) | Licence (reviewed) | Key duties and limits | Conflict |
|---|---|---|---|
| Llama 3.2 3B, Llama 3.3 70B, Llama 4 Scout and Maverick; Hermes 3 8B and 70B (Llama 3.1 fine-tunes) | Llama Community Licence (version-specific) and Acceptable Use Policy | 700 million monthly-active-user threshold; "Built with Llama" display and licence copy when a product containing the model is distributed or made available; AUP. Llama 4 is natively multimodal: check whether its licence or AUP limits EU-domiciled users before the catalogue keeps the `eu-aligned` tag. | Review |
| Gemma 3 27B | Gemma Terms of Use and Prohibited Use Policy | Use restrictions must be passed on to anyone you distribute to; Google may update the policy. Commercial use allowed. | Review |
| Qwen 2.5 72B | Qwen licence | Commercial use below a 100 million MAU threshold; attribution terms to verify. | Review |
| Nemotron 70B | NVIDIA Open Model Licence and/or Llama 3.1 licence | Verify which licence the published weights carry; Llama terms flow down from the base. | Review |
| DeepSeek R1 distills 8B, 32B, 70B | MIT for DeepSeek-R1, **plus the base model's licence** (Qwen or Llama) | Catalogue says MIT only. The 70B distill is built on Llama 3.3 (Llama terms apply); the 8B tag's base depends on the Ollama tag revision. | Review |
| DeepSeek V3 671B | DeepSeek Model Licence (original weights, with use restrictions) or MIT (later revisions) | Catalogue says MIT but its own `licenseUrl` points to the model licence. Verify the pulled revision. | Review |
| **Cohere Command A 111B** | **CC BY-NC 4.0** plus Cohere's acceptable-use policy | Non-commercial only. Must not be recommended to commercial-licence customers. Operational use even by eligible PolyForm organisations needs a careful reading of "non-commercial". | **Restricted** |
| **Mistral Large 2 123B** | **Mistral Research Licence** | Research and non-commercial only; operational use by a government agency is probably not "research". Catalogue `licenseUrl` is a news page, not the licence. | **Restricted** |
| **Pentester Specialist 64K** | **Unverified** (catalogue says MIT, origin USA) | A 3B community fine-tune of unknown provenance, most likely built on a Llama or Qwen base whose licence would flow down. The name also reads as offensive tooling (section 4.6). | Review; recommend removing |
| Qwen 2.5 Coder 7B, 14B, 32B; Qwen 3 235B; Mistral Small 3.1 24B; Nomic Embed v1.5 | Apache-2.0 | Keep licence and NOTICE if redistributed. | None |
| Phi-4 14B; DeepSeek R1 671B | MIT | Keep copyright notice if redistributed. | None |
| Claude 3.7 Sonnet, Gemini 2.0 Flash, GPT-4o | Provider terms and usage policies (cloud services) | Operator's own account; usage policies limit some security uses; data leaves the machine (cross-border disclosure under NZ IPP 12 and GDPR Chapter V). Already gated behind scope consent and an explicit acknowledgement. | Review |

**Recommendations for the router lane** (no code changed here): add a `commercialUse` field
(`allowed`, `threshold`, `noncommercial`, `research_only`, `unverified`) to the catalogue; make the
recommender exclude `noncommercial`, `research_only` and `unverified` models unless the operator
confirms an eligible noncommercial use, and always for commercial-edition installs; correct the
DeepSeek, Nemotron and Mistral Large labels and URLs; remove or quarantine `pentester-64k`; reword the
`low-refusal-defensive` tag; and soften the "catalog-verified ... licence have been reviewed" text in
`router/policy.py` until the labels are verified. The policy profile named "Unrestricted / Default
Commercial" (`data/model-policy-profiles.json`) permits every model, including the non-commercial
ones; the "Five-Eyes government & defence aligned" profile requires the `five-eyes-aligned` tag,
which Command A, Mistral Large 2 and `pentester-64k` carry, so it also admits a research-only model
for government operational use. Licence class and national-origin policy are separate questions and
both need checking.

**Engineering decisions, 2026-12-11** (owner delegated D8 to engineering judgement; resolved by engineering, counsel may revisit).
Every label below was checked against the maker's own published licence or model card on 2026-12-11; this
is a self-assessment, not legal advice.

| Model(s) | Catalogue licence label now | `commercial_use` | Decision |
|---|---|---|---|
| Llama 3.2 3B, Llama 3.3 70B | Llama 3.2 / 3.3 Community Licence + AUP | `restricted` | Kept. Note shown: 700M MAU threshold, "Built with Llama", AUP. |
| Llama 4 Scout, Maverick | Llama 4 Community Licence + AUP | `restricted` | The Llama 4 AUP withholds the multimodal-model licence from individuals and companies domiciled in the EU (end users of a product are exempt). The `eu-aligned` tag was removed and `license_restrictions: ["eu-domiciled-multimodal"]` added; the EU-regulated profile refuses it. |
| Hermes 3 8B, 70B | Llama 3.1 Community Licence + AUP (Nous fine-tune) | `restricted` | Not offensive-tuned, but marketed for user steerability, so it is **no longer recommended by default** (`recommend_by_default: false`) and the `low-refusal-defensive` tag is gone; it stays in the catalogue for licence lookup and explicit selection. |
| Gemma 3 27B | Gemma Terms of Use + Prohibited Use Policy | `restricted` | Kept. |
| Qwen 2.5 72B | Qwen Licence Agreement | `restricted` | Kept; the 100M MAU threshold and the licence's notice clause are shown in the note. |
| Nemotron 70B | NVIDIA Open Model Licence AND Llama 3.1 Community Licence | `restricted` | Relabelled (both apply: NVIDIA terms plus the Llama base). |
| DeepSeek R1 8B (Ollama tag) | MIT AND Apache-2.0 | `allowed` | Relabelled to the current tag (DeepSeek-R1-0528 distilled into Qwen3-8B); the note warns that older pulls of the same tag were Llama-based. |
| DeepSeek R1 32B / 70B | MIT AND Apache-2.0 (Qwen 2.5 base) / MIT AND Llama 3.3 | `allowed` / `restricted` | Base-model licence added. |
| DeepSeek V3 671B | DeepSeek Model Licence | `restricted` | Relabelled from MIT: the weights carry the DeepSeek Model Licence with use restrictions (the code is MIT). |
| **Cohere Command A 111B** | CC BY-NC 4.0 + Cohere acceptable-use policy | `non-commercial-only` | **Refused under every built-in profile**; kept in the catalogue only so a refusal can name its licence. |
| **Mistral Large 2 123B** | Mistral Research Licence (MRL-0.1, URL corrected) | `non-commercial-only` (class `research_only`) | **Refused under every built-in profile**; the MRL excludes use for business operations. |
| **Pentester Specialist 64K** | (unverified) | - | **Removed** from the catalogue, the defaults, the grounding script and the inventory. |
| Qwen 2.5 Coder, Qwen 3 235B, Mistral Small 3.1, Nomic Embed | Apache-2.0 | `allowed` | Kept. |
| Phi-4 14B, DeepSeek R1 671B | MIT | `allowed` | Kept. |
| Claude 3.7 Sonnet, Gemini 2.0 Flash, GPT-4o | Each provider's commercial / API terms | `restricted` | Labelled with the provider's terms instead of a generic "commercial" label. The Gemini note says the free tier may use content to improve Google's products and that EU, Swiss and UK use needs the paid tier. |

How the gate works (`tools/axoltek/router/policy.py`, `recommender.py`, `data/model-policy-profiles.json`):

- Every catalogue entry carries `commercial_use` (`allowed`, `restricted`, `non-commercial-only`),
  `license_class`, a one-line `license_note`, `acceptable_use` and `acceptable_use_url`. A missing
  `commercial_use` counts as `unverified` (fail closed).
- Every built-in profile accepts only `allowed` and `restricted` catalogue models and excludes the
  `noncommercial` and `research_only` classes, so no built-in profile, commercial or government, can pull,
  select or be recommended Command A or Mistral Large 2 (including by HuggingFace alias).
- **Other spellings of the same weights** (engineering decision, 2026-12-11 follow-up; resolved by
  engineering, counsel may revisit). The select and pull gates match a name to its catalogue entry even when
  it is spelt differently: `:latest` or no tag (`command-a`, `mistral-large:latest`, the same digest on
  ollama.com as the catalogued tag), an Ollama tag that extends the catalogued size
  (`mistral-large:123b-instruct-2411-q4_K_M`), registry or hub prefixes (`registry.ollama.ai/library/`,
  `hf.co/`), a HuggingFace quantisation tag, and the renamed HuggingFace organisation
  (`CohereLabs/c4ai-command-a-03-2025` is now an alias next to the old `CohereForAI/...`). When a name does
  not say which size, the most restrictive catalogued size of that family is used (fail closed). The
  catalogue also lists well-known **non-commercial families that are not catalogued** (`restrictedFamilies`:
  Cohere Command R / R+ / R7B / A variants and Aya, CC BY-NC 4.0; Mistral Large 2, MRL; Codestral 22B,
  MNPL); every built-in profile, **including Default**, refuses those names. Availability matching (which
  cluster models count as installed) still uses exact names only.
- Models that are not in the catalogue (licence not recorded) and not in a restricted family: refused by
  every government and regulated profile. The Default profile still lets a person **name** one themselves,
  with a reason saying its licence is not recorded and must be checked; the recommender never offers one. A
  profile file without the gate fields gets the safe default (catalogue `allowed`/`restricted` only).
- The recommender never offers a model the selected profile refuses, skips models with
  `recommend_by_default: false`, and no longer gives a scoring bonus for "pentest" or "low-refusal" tags.
- The setup wizard **and the Workbench model slots** show, next to each recommended model, its licence label
  (never a made-up label: an unrecorded licence says "not recorded") and a one-line plain-language note
  (10 languages), with the maker's licence link in the wizard's details.
- Licence **conditions** are shown in the person's own language, visibly, not only in the English
  `license_note`: each machine-readable restriction (`license_restrictions`, for example Llama 4's
  "not licensed to people living in the EU or to companies whose main office is there") and the condition
  implied by the licence class (user threshold, use restrictions, online-service terms) has its own
  localised line in all 10 languages. The model-specific English `license_note` remains available as the
  hover text and under Technical details.
- Known gap: with Llama 4 barred, the EU-regulated profile has no open model in tiers 3 and 4.
- Tests: `tools/axoltek/tests/test_model_licence_gate.py`.

---

## 3. Dual-use and export controls

Axoltek is a defensive assessment, detection and containment suite. It does not ship exploits,
implants or command-and-control. It can **install and run** third-party scanners and adversary
emulation tools (nuclei, CALDERA, Atomic Red Team, hashcat), and its live containment acts on the
operator's own systems. The public repository is **source-available**, not open source; that
difference matters for some export tests (below).

### 3.1 Wassenaar Arrangement ("intrusion software")

- **Controls:** 4.A.5 (systems for the generation, command and control or delivery of "intrusion
  software"), 4.D.4 (software specially designed or modified for the same) and 4.E.1.c (technology
  for the development of intrusion software). "Intrusion software" means software designed to avoid
  detection or defeat protective countermeasures **and** to extract or modify data or change a
  program's execution path to run external instructions. The definition's notes exclude
  hypervisors, debuggers, software reverse-engineering tools, DRM, and software installed by
  manufacturers, administrators or users for asset tracking or recovery.
- **2017 carve-outs:** the controls on software and technology do not apply to "vulnerability
  disclosure" or "cyber incident response".
- **Category 5 Part 1, 5.A.1.j / 5.D.1:** IP network communications surveillance systems (carrier
  class, application-layer analysis, building relational networks of individuals). Axoltek's live
  detectors read the organisation's own logs and are not carrier-class; this control seems unlikely
  to apply, but the war-room "who uses it" and identity correlation features should be described
  carefully.
- **Category 5 Part 2 (information security):** Axoltek uses standard cryptography through the
  Python `cryptography` library (signing, AES-GCM vault). Encryption has its own Cryptography Note
  and public-availability rules (to verify how they apply to compiled installers).
- **General Software Note / "in the public domain":** software available without restrictions on
  further dissemination is decontrolled, and the Wassenaar definition says copyright restrictions do
  not remove software from the public domain (to verify per implementing jurisdiction). The PolyForm
  commercial-use restriction is a copyright licence term, which supports the public-domain reading.

**Working view for counsel to confirm:** the published source is outside 4.D.4 because it is in the
public domain under the General Software Note, and on the merits it is not designed to generate,
command or deliver intrusion software; its containment features are cyber incident response.

### 3.2 New Zealand

- The **NZ Strategic Goods List** (Wassenaar dual-use list plus munitions) is administered by the
  MFAT Export Controls Office; exporting controlled goods needs a permit under the Customs and
  Excise Act 2018 (to verify section numbers, and whether NZ controls intangible transfers of
  software and technology by download or email).
- MFAT offers a free **assessment** of whether an item is controlled. Recommend requesting one for:
  the compiled installers; the handheld device (radio hardware with capture and transmit functions
  and proprietary firmware); and any paid technical assistance to overseas customers.
- Sanctions: the Russia Sanctions Act 2022 and UN sanctions regulations restrict dealings with
  designated persons. Commercial licence sales need sanctions screening.

### 3.3 United States (EAR)

- **Published software** is not subject to the EAR (15 CFR 734.3(b)(3), 734.7: made available to the
  public without restrictions on further dissemination). Question C14: whether a licence that
  forbids commercial use is a "restriction upon further dissemination". Most open-source licences
  impose conditions and are treated as published; a field-of-use restriction is less common.
- **Encryption:** publicly available encryption source code is not subject to the EAR (742.15(b)) and
  standard cryptography no longer needs the old email notification (to verify after the 2021 rule).
  Compiled installers are object code and may need separate analysis (5D002 / mass-market rules).
- **Cybersecurity items:** ECCNs 4A005, 4D004, 4E001.c and 5A001.j / 5D001 (BIS rule of October 2021,
  effective March 2022) with **License Exception ACE** (Authorized Cybersecurity Exports, 15 CFR
  740.22) and its definitions of "vulnerability disclosure" and "cyber incident response". ACE has
  end-user and destination limits (Country Groups and government end users) that matter for paid
  support and customised versions.
- US persons contributing to the project are subject to US export and sanctions law (OFAC) for
  their own exports.

### 3.4 European Union (Regulation (EU) 2021/821)

- Annex I mirrors Wassenaar (4A005, 4D004, 4E001.c, 5A001.j, 5D001; encryption in Category 5 Part 2).
- "Export" includes electronic transmission of software and technology. The General Software Note
  and General Technology Note decontrol public-domain items.
- **Article 5 catch-all** for non-listed cyber-surveillance items where the exporter is informed or
  aware of use for internal repression or serious human-rights violations: relevant to commercial
  sales of identity-correlation and monitoring features to some end users.
- Technical assistance and brokering rules apply to EU-based people helping non-EU customers.

### 3.5 What applies, in short

| Item | Likely position (to confirm) |
|---|---|
| Public source repository | Outside controls as published / public-domain software; Wassenaar and EU decontrol; US 734.7 subject to C14. |
| Compiled installers (Python runtime, `cryptography` wheels) | Encryption object code; likely publicly available or mass-market; confirm classification. |
| Handheld device and firmware | Separate hardware classification (radio, capture, transmit); not assessed. |
| Paid support, custom detectors, playbooks for specific customers | Possible "technology" or "technical assistance"; check end users and destinations; ACE in the US. |
| Third-party tools the suite installs | Downloaded by the operator from the publisher; the publisher's classification applies. |

---

## 4. Lawful use

### 4.1 Computer-misuse laws

| Jurisdiction | Provisions | What it means for Axoltek |
|---|---|---|
| **New Zealand**, Crimes Act 1961 | s248 (definitions, including "authorisation"); s249 (accessing a computer system for a dishonest purpose); s250 (damaging or interfering with a computer system); s251 (making, selling, distributing or possessing software for committing a crime); s252 (accessing a computer system without authorisation, knowing or reckless as to lack of authority). | Every scan, sign-in check and containment step needs authority from the person entitled to give it. s251 looks at purpose and design, which is why the product must stay authorisation-gated and be described as defensive. |
| **United Kingdom**, Computer Misuse Act 1990 | s1 (unauthorised access), s2 (with intent to commit further offences), s3 (unauthorised acts impairing operation), s3ZA (serious damage), s3A (making, supplying or obtaining articles for use in offences). | Same principles; s3A turns on likely use, so marketing and features matter. Proposals for a security-research defence are under discussion (to verify status). |
| **United States**, Computer Fraud and Abuse Act, 18 U.S.C. 1030 | (a)(2) obtaining information, (a)(5) causing damage; civil action under (g); *Van Buren v. United States* (2021) narrowed "exceeds authorised access" to a gates-up-or-down test. | Written authorisation that names systems, time and test types is the core defence. The DOJ's 2022 good-faith security research policy is a charging policy, not a defence. State laws add more. |
| **Australia**, Criminal Code Act 1995 (Cth) Part 10.7 | s477.1 (unauthorised access, modification or impairment with intent to commit a serious offence), s477.2, s477.3, s478.1 (restricted data), s478.3, s478.4 (producing or supplying data with intent). | Same; State and Territory laws also apply. |

### 4.2 The signed scope and written authorisation

- Nothing runs without a `scope.json` that names the approver; Tier 2 needs operator approval; Tier 3
  needs a typed `AUTHORIZED` confirmation and two named approvers; signed-in checks need a separate
  written authorisation recorded with the document's SHA-256 hash (`docs/LEGAL.md` sections 1 and 10).
- These gates **record what the operator declares**. They cannot prove the authorisation is genuine
  or that the signer had authority. Legally, the authorisation document is what matters; the record
  is evidence of it.
- **Live containment needs its own authority.** An authorisation to *assess* does not obviously
  authorise *changing* the client's systems (disabling accounts, isolating machines, deleting
  inbox rules, blocking addresses). Recommend the authorisation template gains an explicit
  containment section: which verbs, on which systems and accounts, who may approve, notification
  duties and the undo commitment (counsel C19). The scope already carries containment permissions per
  verb; the signed document should match them.
- Third-party hosted systems (cloud tenants, MSP-managed devices, SaaS) may need the provider's
  consent under its terms of service even when the customer agrees.

### 4.3 Containment only, never hack-back

- Every containment verb in the product acts on systems the organisation controls: its own
  directory and cloud identity (disable account, revoke sessions, remove MFA methods, revoke OAuth
  grants), its own endpoints (isolate machine), its own firewalls and VPN (block an address, end
  sessions), its own cloud keys, and its own mailboxes (delete an attacker's inbox rules). Each has
  an undo verb.
- Accessing, probing, disrupting or "taking down" the attacker's systems would be unauthorised access
  or interference in every jurisdiction above. There is **no general self-defence exception** for
  computer intrusion. US law allows "defensive measures" only on one's own information systems
  (Cybersecurity Information Sharing Act 2015, to verify its current status), and proposed US
  hack-back bills have not been enacted. Attacker infrastructure is often a compromised third party
  (a hospital, a small business, a home router), so hack-back can harm innocent people.
- Blocking an external address on the organisation's own firewall is containment, not hack-back. It
  can still affect innocent users who share that address (carrier-grade NAT, cloud egress); the
  1-hour expiry and the never-block list limit this.
- **Recommendation:** keep "never hack-back" as an explicit, tested product invariant and state it in
  the AUP, the commercial licence and the marketing (the public docs already do).

### 4.4 Employment and privacy when containment touches staff

Disabling a staff account, signing a person out everywhere, removing their MFA methods, or reading
and deleting rules in their mailbox affects an employee, not only a machine.

- **NZ Privacy Act 2020.** Mailbox rules, sign-in logs and account details are personal information.
  Relevant principles: IPP 1 (purpose), IPP 3 and the new IPP 3A (notice, including for indirect
  collection, in force from 1 May 2026 per `docs/LEGAL.md`), IPP 4 (lawful, fair and not
  unreasonably intrusive collection), IPP 5 (security), IPP 8 (accuracy before use), IPP 9 (retention),
  IPP 10 and IPP 11 (use and disclosure limits) and IPP 12 (cross-border, for cloud AI or alert
  channels). A compromise that exposes personal information may be a notifiable privacy breach (Part 6).
  Employers should have an IT and monitoring policy that tells staff that security monitoring and
  incident response can include these steps.
- **NZ Employment Relations Act 2000, good faith (s4).** Disabling an account during an incident is
  a security measure, not a disciplinary step, but a staff member can experience it as a suspension.
  If it is linked to a decision that may affect their employment, s4(1A)(c) requires access to
  relevant information and a chance to comment. Badly handled action can found a personal grievance
  for unjustified disadvantage. Keep incident response and any HR process separate; tell the person
  promptly that their **account** is suspected to be compromised, not that **they** are suspected;
  restore access quickly with the undo verb once the account is safe.
- **Elsewhere:** GDPR Article 6(1)(f) legitimate interests with a documented balancing test,
  Article 88 and national employment-data rules, works-council co-determination for monitoring tools
  in some EU states (for example Germany), and a DPIA (Article 35) for systematic monitoring.
- **EU AI Act.** AI systems used to monitor and evaluate the behaviour of people in work
  relationships are listed as high-risk (Annex III, point 4). Axoltek's detectors are rule-based and
  its AI helper is read-only and never approves anything, which keeps it outside that use; any
  future feature that lets AI score or select employees for action would change that (counsel C23).

**How the product design helps:**

- **Plain-language decision cards** say what will happen, the impact, how to undo it and who uses the
  affected system, so the two approvers (often not security specialists) give informed approval. The
  cards should keep neutral wording about people ("this account shows signs of being taken over"),
  never blame, and avoid humour or analogies that could embarrass a named employee if the card is
  forwarded.
- **The hash-chained audit trail** (who proposed, who approved on which enrolled device, what ran,
  read-back verification, undo) is the evidence an employer needs to show the action was
  proportionate, timely and reversed when appropriate (Privacy Act accountability; good faith;
  defence of a personal grievance).
- **Retention:** audit and war-room records contain personal information; they should follow the
  engagement's retention and destruction rules (`docs/DATA-HANDLING.md`).

### 4.5 Harmful Digital Communications Act 2015 (NZ)

Mostly not relevant, because Axoltek does not publish content about people. It becomes relevant
where digital communications about identifiable people are sent: phishing-awareness campaigns
(Gophish), war-room messages and phone alerts that name a staff member, and any report that singles
out individuals. Keep such communications factual and limited to those who need them; the
communication principles in s6 and the offence in s22 (posting a digital communication with intent
to cause harm) are the reference points.

### 4.6 Purpose and design (s251, CMA s3A)

The project is built and described as an authorisation-gated defensive tool. Items that cut against
that framing and should be changed: the model named `pentester-64k`, the model tag
`low-refusal-defensive`, and any wording that describes features as attack capabilities. The ARTEX
headings are discussed in section 5.5.

2026-12-11 (resolved by engineering, counsel may revisit): `pentester-64k` is removed; the `low-refusal-defensive` tag is removed and the
Hermes 3 models it marked are no longer recommended by default; the recommender's "pentest" and
"low-refusal" scoring bonuses are removed. No offensive-tuned model is in the catalogue.

---

## 5. Liability, warranty, safety of automated containment, insurance, trademarks

### 5.1 Warranty disclaimer and limitation of liability

- **Free edition.** PolyForm's "No Liability" clause excludes warranties and liability "as far as the
  law allows". Limits:
  - **NZ Consumer Guarantees Act 1993** applies to goods (which include computer software) and
    services supplied to consumers **in trade**. A free noncommercial copy is probably not supplied in
    trade, but counsel should confirm, especially for the Windows installer and any paid device.
  - **Australian Consumer Law** guarantees cannot be excluded for consumers; the UK Consumer Rights
    Act 2015 has digital-content rights.
  - **EU Product Liability Directive (EU) 2024/2853** treats software as a product; member states
    must apply it from 9 December 2026. It excludes free and open-source software supplied outside a
    commercial activity, but Axoltek is not open source and has a paid edition, so the exclusion may
    not help (counsel C25). Liability under the Directive cannot be excluded by contract.
  - A licence binds only the user. **Third parties** (a client's staff or customers harmed by a
    containment step) are not bound by it and could sue in negligence.
- **Commercial edition.** Needs its own agreement with: a warranty disclaimer and liability cap that
  are enforceable in the customer's jurisdiction (NZ CGA contracting-out for business customers
  under s43, in writing, fair and reasonable; Fair Trading Act s5D), exclusions for third-party
  tools, models and feeds, customer responsibilities for authorisation and approvals, and an
  indemnity position. **EU Cyber Resilience Act** (Regulation (EU) 2024/2847): a paid product with
  digital elements made available in the EU is in scope; vulnerability and incident reporting duties
  apply from 11 September 2026 and most other duties from 11 December 2027 (to verify), and products
  with security functions such as intrusion detection or SIEM may be in a stricter class (C26).

### 5.2 Safety of automated containment

| Safeguard (as built) | Why it matters legally |
|---|---|
| Dry run by default; live mode per engagement only after a typed `LIVE` and readiness checks; a seal opened for a dry run stays a dry run. | Shows reasonable care; prevents accidental live changes. |
| Two distinct named people on two enrolled devices; first approval on the desktop, second on a phone; approvers in a plan's blast radius are excluded. | Separation of duties; harder for one compromised account or one mistaken person to cause harm. |
| Fixed playbooks only; per-step re-checks; snapshot, action, read-back verification; own-step undo; block expiry; never-block list; protected internal addresses. | Proportionality and reversibility, which matter for negligence and employment fairness. |
| Hash-chained audit log anchored in the evidence manifest. | Evidence of who decided what, when and why. |
| Read-only AI helper that never approves or runs anything. | Keeps humans accountable; avoids AI Act high-risk "decision" uses. |
| **Exception:** opt-in decoy auto-response can, without approval, disable a registered decoy account and block an external address for 1 hour (renewable once, never past 2 hours, at most 20 blocks). | Limited to decoys and the organisation's own firewall, so low legal risk; but it is the one unattended action. Owner decision D10: keep it, or require one approval. |

Recommendations: publish a short **"safety case"** for customers and insurers that lists these
controls; recommend a tabletop test before enabling live mode; keep the defaults conservative in the
commercial edition too.

### 5.3 Insurance

- **For the project or company:** technology errors and omissions (professional indemnity), product
  liability, cyber liability, and directors' and officers' cover once a company exists. Insurers will
  ask about the containment safeguards above.
- **For customers:** many cyber policies require the insurer's consent before engaging incident
  response vendors or taking certain actions, and some exclude losses caused by the insured's own
  voluntary changes. Recommend the GUI and docs tell customers to check their policy (and notify
  their insurer or breach coach) before enabling live containment.

### 5.4 Trademark: "Axoltek"

- "Axoltek" is used as an unregistered mark (TM). The licence grants no trademark rights and
  `TRADEMARKS.md` sets usage rules.
- Recommend: a clearance search (IPONZ, WIPO Global Brand Database, USPTO, EUIPO, UKIPO, IP
  Australia) in Nice classes 9 and 42 (and 45 if security services are offered); a New Zealand filing,
  then Madrid Protocol filings within the six-month priority period for key markets; confirm control
  of the `axoltek.net` domain and the `github.com/axoltek` organisation named in `NOTICE`
  before publication.

### 5.5 "ARTEX" in the repository

**ARTEX** is the name of a known agentic offensive framework family in public threat-intelligence
reporting (cited in `data/ttp/agentic-frameworks.json`). A repository search found it in 36 files:

- **Appropriate (cited threat-intelligence data):** `data/ttp/agentic-frameworks.json` (behaviour and
  hunting indicators `ARTEX-B01`..`B06`, `ARTEX-H01`..`H04` with source citations),
  `data/aiconfig/offensive-agent-watchlist.json`, `data/detections/agentic/hunting/artexprobe_account_names.yml`,
  `data/intel-cache/egress-categories.json`, `data/ai-readiness/counter-matrix.json` and their tests.
  Naming an adversary to detect it is ordinary nominative use.
- **Recommend renaming (Axoltek feature headings that carry the adversary's name):**
  - GUI and report strings in all 10 locales: `adapt.coverage_title` ("ARTEX phase coverage"),
    `air.title` ("Would an ARTEX-style AI agent succeed here?"), `help.rte_coverage.title`, and the
    English source in `tools/axoltek/i18n.py`;
  - report templates `_adaptive.html.j2`, `_adaptive.md.j2`, `_ai_exec.html.j2`,
    `_ai_sections.md.j2`, `variant_board.html.j2`, and `tools/axoltek/report/renderer.py`,
    `tools/axoltek/report/ai_readiness.py`;
  - finding text in `tools/ConvertTo-Findings.ps1` ("the ARTEX chain"), and wording in
    `tools/axoltek/cloud/controlplane.py`, `tools/axoltek/dbpriv/`;
  - design and contract documents (`docs/DESIGN-ADAPTIVE-DEFENSIVE-SWARM.md`,
    `docs/dev/SWARM-WAVE4-CONTRACT.md`, `docs/CHANGELOG.md`).
  Suggested generic wording: "AI-agent attack stage coverage" and "Would an automated AI attack agent
  succeed here?", with the framework named once in help text as a cited example ("for example the
  ARTEX framework described in public threat reporting").
- **Why:** a heading such as "ARTEX phase coverage" next to Axoltek's name can read as a feature,
  partnership or lineage, which invites confusion with an offensive tool (bad for s251 / CMA s3A
  framing, for customer trust and for insurers); threat-intelligence names change as reporting
  evolves; and the word is also used as a brand by unrelated companies (to verify by search).
- No use of ARTEX as a name for Axoltek itself or a defensive mode was found; keep it that way in
  code, firmware, marketing and filings.
- This review did not edit those files (locales and `gui_server.py` belong to other lanes).

---

## 6. Questions for counsel and open owner decisions

> The status of every question and decision below after the 2026-12-11 relicence is in sections 0.1 and
> 0.2; the items are tagged where the status changed. New questions C31 to C36 are in section 0.3.

### 6.1 Questions for counsel

**Licensing and ownership**

- **C1.** Which legal entity should be the licensor, CLA licensee and trademark owner, and what
  assignments are needed from the founder (and any past contractors) before public release?
- **C2.** Is "commercial" use under PolyForm Noncommercial read to include a for-profit company
  assessing only its own network? Can the licensor publish binding guidance (for example the grey
  zones in section 1.2), and would statements in NOTICE or README bind the licensor by estoppel? **[Obsolete 2026-12-11: see section 0.2.]**
- **C3.** Please draft or review the commercial licence agreement (order form, permitted users or
  sites, MSP client counts, warranty, liability cap, indemnities, export and sanctions clauses,
  acceptable use, audit rights, governing law). **[Changed 2026-12-11: see section 0.2.]**
- **C4.** Does PolyForm's distribution licence, which is not worded "for a permitted purpose", allow a
  third party to sell or commercially distribute copies? If so, what protects the commercial model? **[Obsolete 2026-12-11: see section 0.2.]**
- **C5.** Is the PolyForm patent grant limited to permitted purposes? **[Obsolete 2026-12-11: see section 0.2.]**
- **C6.** How far are AI-assisted parts of the code protected by copyright in NZ (s5(2)(a)), the US,
  the EU and the UK, and what records should be kept?
- **C7.** Are non-charity non-profits, state-owned enterprises, Crown entity companies,
  council-controlled organisations and private training providers within "noncommercial
  organizations"? **[Obsolete 2026-12-11: see section 0.2.]**
- **C8.** Review `CLA.md` v1.1: governing law, moral rights consent or waiver, entity CLA, and whether
  a copyright assignment option is preferable. **[Changed 2026-12-11: see section 0.2.]**
- **C9.** Does reading and matching JA4 / JA4H values (FoxIO, some methods patent-pending, FoxIO
  License 1.1 for JA4+) need a licence for the commercial edition? **[Changed 2026-12-11: see section 0.2.]**

**Third-party components**

- **C10.** Does the Nmap Public Source License treat Axoltek's scan runners (which execute Nmap and
  parse its XML) as derivative works? If so, what is needed for the free edition and for the
  commercial edition (Nmap OEM)? **[Changed 2026-12-11: see section 0.2.]**
- **C11.** Are the climate protocol numbers that equal IRremoteESP8266 `decode_type_t` values free of
  LGPL obligations?
- **C12.** Does the proprietary device firmware comply with LGPL-2.1 (relinking, licence and source
  offer) for any LGPL library it links?
- **C13.** For model licences: does Axoltek "make available" a product containing Llama when it
  recommends a model and the operator pulls it, triggering "Built with Llama"; and does the Llama 4
  licence limit EU-domiciled users?

**Export and sanctions**

- **C14.** Is a source repository licensed under PolyForm Noncommercial "published" under EAR 734.7
  given the restriction on commercial use? **[Obsolete 2026-12-11: see section 0.2.]**
- **C15.** Classification of the compiled installers (encryption object code), the handheld device
  and paid technical support under the NZ Strategic Goods List, EAR (including License Exception
  ACE) and EU 2021/821; should an MFAT assessment be requested?
- **C16.** Do NZ export controls apply to intangible transfers (download, email) of controlled
  software or technology?
- **C17.** Terms of the Microsoft MSRC CVRF API and the unstated OSV.dev sources (Debian, SUSE) for
  local caching and for any redistribution in signed bundles.
- **C18.** What sanctions screening is needed for commercial licence sales and device shipments? **[Changed 2026-12-11: see section 0.2.]**

**Lawful use, privacy and employment**

- **C19.** What must a written authorisation contain to cover **live containment** (not only
  assessment), and who in a client organisation can give it? Please review the authorisation
  templates.
- **C20.** For NZ employers: is disabling a staff account or deleting inbox rules during an incident
  consistent with s4 good faith, and what notice and process should the employer follow?
- **C21.** Does IPP 3A require notice to staff whose data is collected indirectly by detections and
  containment, and which exception could apply?
- **C22.** Is the opt-in decoy auto-response (no human approval) acceptable, given it acts only on
  decoys and the organisation's own firewall?
- **C23.** Does any current feature fall within EU AI Act Annex III (employment monitoring) or
  Article 50 transparency duties beyond those already labelled?
- **C24.** Does the "English version prevails" sentence on machine-translated reports and legal text
  have effect in each target market (including Quebec, the EU and Japan)?

**Liability and product law**

- **C25.** Does the EU Product Liability Directive 2024/2853 apply to the free edition, given the paid
  edition exists? **[Changed 2026-12-11: see section 0.2.]**
- **C26.** Is the commercial edition an "important" or "critical" product under the Cyber Resilience
  Act, and what must be in place for reporting from 11 September 2026? **[Changed 2026-12-11: see section 0.2.]**
- **C27.** Is the free edition "supplied in trade" for the NZ Consumer Guarantees Act; and how should
  the commercial agreement contract out for business customers? **[Changed 2026-12-11: see section 0.2.]**
- **C28.** What insurance (technology E&O, product liability, cyber) is recommended before release,
  and what should customers be told about their own cyber policies?

**Trademarks**

- **C29.** Clearance and filing strategy for "Axoltek" (classes, countries, Madrid timing).
- **C30.** Any risk in using the third-party name "ARTEX" in product headings, and in naming
  threat-intelligence indicators after it?

**Added with the Apache-2.0 relicence (2026-12-11)**

- **C31** to **C36**: relicence basis, Apache-2.0 compatibility of every bundled component, CIS and
  standards identifiers under commercial downstream use, the trademark rules for forks, `DISCLAIMER.md`,
  and the CLA v2.0 "other terms for future releases" right. Full text in section 0.3.

### 6.2 Open owner decisions (checklist)

- [ ] **D1.** Form the legal entity; assign copyright, the CLA and the mark to it; update NOTICE and
      CLA.md (C1). **[Changed 2026-12-12: before the first outside contribution is merged, name the legal
      person (the individual trading as Axoltek, or the company once formed) in CLA.md section 1; see
      section 0.1.]**
- [ ] **D2.** Choose how to serve small businesses and non-charity non-profits: free commercial tier,
      PolyForm Small Business as an alternative licence, or evaluation licence (section 1.3). **[Obsolete 2026-12-11: see section 0.1.]**
- [ ] **D3.** Commission the commercial licence agreement (C3) and publish grey-zone guidance (C2, C7). **[Obsolete 2026-12-11: see section 0.1.]**
- [x] **D4.** Apply the section 1.7 wording fix to `COMMERCIAL-LICENSE.md` section 1 (notices as licence
      condition versus request). `docs/LEGAL.md` section 7 was corrected in the 2026-12 release close-out.
      **Resolved by engineering, counsel may revisit** (2026-12-11): section 1 now splits what the licence
      requires, what third-party licences require and what Axoltek asks; permitted purposes quote the licence;
      commercial use is described "in the licensor's view"; commercial distribution is flagged as C4; the
      commercial agreement is described as not yet published (C3). **[Obsolete 2026-12-11: see section 0.1.]**
- [ ] **D5.** **Accept device-generated climate profiles tagged `irremoteesp8266`** (an LGPL
      library's name) as a compatibility label, rename the tag on import, or reject them (section 2.5).
- [ ] **D6.** **Native-speaker review of machine-translated user and legal-adjacent text** in the nine
      non-English locales: the AUP acknowledgement, licence and legal panels in the GUI, the plain-language
      containment cards, help text and user docs. Until reviewed, keep them labelled as machine
      translations with English prevailing (C24).
- [ ] **D7.** Decide the Nmap path: OEM licence, optional Nmap, or importer restructure (C10). **[Changed 2026-12-11: see section 0.1.]**
- [x] **D8.** Model catalogue: add a commercial-use field and gate the recommender; fix the DeepSeek,
      Nemotron and Mistral Large labels; remove `pentester-64k`; reword `low-refusal-defensive`
      (section 2.6). **Resolved by engineering, counsel may revisit** (2026-12-11): see the engineering
      decisions at the end of section 2.6 (labels verified against each maker's terms, `commercial_use`
      gate in every built-in profile, non-commercial and research-only models refused, Llama 4 barred from the
      EU profile, `pentester-64k` removed, Hermes 3 not recommended by default, licence and note shown in the
      wizard). Follow-up the same day, also resolved by engineering, counsel may revisit: other spellings of the
      non-commercial weights and well-known uncatalogued non-commercial families are refused under every
      built-in profile including Default; the Workbench shows the same licence information; licence conditions
      are localised in all 10 languages.
- [x] **D9.** Rename the ARTEX feature headings in GUI, locales, reports and finding text (section 5.5).
      Done in the 2026-12 release close-out ("Attack-stage coverage", "Would an automated AI attacker succeed
      here?"); ARTEX is named only where the threat-intelligence source is cited.
- [ ] **D10.** Keep or change the decoy auto-response exception to the two-person rule (C22).
- [ ] **D11.** Add a containment section to the written authorisation template (C19).
- [ ] **D12.** Show a licence notice when the `smb`, `msp` or `enterprise` organisation profile is
      chosen; show PingCastle / CIS-CAT Lite third-party-use limits to MSP users. **[Changed 2026-12-11: see section 0.1.]**
- [ ] **D13.** Trademark clearance and filing; confirm control of the domain and GitHub organisation
      named in `NOTICE` (C29). **[Changed 2026-12-11: see section 0.1.]**
- [ ] **D14.** Export: request an MFAT assessment; record a self-classification for installers and
      device (C15).
- [ ] **D15.** Insurance before commercial launch (C28). **[Changed 2026-12-11: see section 0.1.]**
- [ ] **D16.** Firmware LGPL compliance check for the device (C12).
- [ ] **D17.** Adopt the licence enforcement procedure (section 1.6) and a CLA bot (section 1.5). **[Changed 2026-12-11: see section 0.1.]**
- [x] **D18.** (New, 2026-12-11.) Remove `LICENSES/PolyForm-Noncommercial-1.0.0.txt` and its inventory line once
      no file uses that identifier (section 0.1). **Done 2026-12-12.**
- [ ] **D19.** (New, 2026-12-11.) Decide whether to offer paid support or services, and on what terms (C3, C25 to
      C27; section 0.1).
- [x] **Licence (2026-12-11, owner).** Relicence to Apache-2.0, light CLA v2.0, commercial licence retired,
      firmware kept private, `DISCLAIMER.md` added (section 0).

---

## 7. Changes made during this review

| File | Change |
|---|---|
| `docs/legal/LEGAL-REVIEW.md` | New: this review. |
| `data/legal/third-party-inventory.json` | New: machine-readable third-party inventory. |
| `tools/axoltek/tests/test_third_party_inventory.py` | New: fails on any dependency, tool, model, PowerShell module, CI action or vendored licence folder without an entry, on stale entries, and on relabelled licences. |
| `README.md` (Licence section) | Licence scope restated to match the licence text (charitable organisations, not all non-profits; "regardless of funding"); notice duties split into what the licence requires, what third-party licences require and what Axoltek asks. |
| `NOTICE` | Same split for the notice duties; "must" softened to "should" where the licence imposes no condition. The Required Notice lines and the quoted attribution line are unchanged. |
| `THIRD-PARTY-NOTICES.md` | cffi licence corrected to MIT-0; pointer to the inventory; disclosure that two catalogue models are non-commercial or research-only. |

Nothing in `LICENSE`, `gui_server.py`, the locales, `firmware/` or `docs-operator/` was changed in that first pass.

**2026-12-11 engineering pass (D4 and D8 resolved by engineering, counsel may revisit):**

| File | Change |
|---|---|
| `data/model-catalog.json` | Licence labels corrected to each maker's licence; `commercial_use`, `license_class`, `license_note`, `acceptable_use`, `acceptable_use_url`, `license_restrictions`, `recommend_by_default` added; `pentester-64k` removed; `low-refusal-defensive` and Llama 4's `eu-aligned` tags removed. |
| `data/model-policy-profiles.json` | Licence gate (`allowedCommercialUse`, `excludedLicenseClasses`, `excludedLicenseRestrictions`) in every profile; Default renamed "Default (business use; no origin limits)". |
| `tools/axoltek/router/policy.py`, `recommender.py`, `tools/axoltek/swarm/ai_config.py` | Gate enforced on pull, select and recommend; licence fields travel with each recommendation; overstated "catalog-verified ... reviewed" / "vetted catalogue" wording removed. |
| `tools/gui_server.py`, `tools/axoltek/i18n.py`, `tools/axoltek/locales/*.json` | Setup wizard shows each recommended model's licence and a one-line plain-language note (10 languages). |
| `tools/Invoke-EnvironmentGrounding.ps1` | Recommends `llama3.2:3b`; no mention of `pentester-64k`, `hermes3` or `unisast`. |
| `data/legal/third-party-inventory.json` | Model entries synced with the catalogue. |
| `COMMERCIAL-LICENSE.md`, `NOTICE`, `README.md`, `docs/LEGAL.md`, `THIRD-PARTY-NOTICES.md` | Notice duties split as in section 1.7; "in the licensor's view"; commercial agreement "would be"; zero-GPL claim limited to files with the climate caveat; model rows updated. |
| `tools/axoltek/tests/test_model_licence_gate.py` | New: licence fields, maker labels, profile gating, recommender never offers a conflicting model, wizard shows licence. |

**2026-12-11 follow-up (review findings on the D8 pass; resolved by engineering, counsel may revisit):**

| File | Change |
|---|---|
| `tools/axoltek/router/policy.py`, `recommender.py` | Select/pull gates match other spellings of catalogued weights (`:latest`, longer tags, registry/hub prefixes, HF quantisation tags; most restrictive size when ambiguous); uncatalogued names from a `restrictedFamilies` entry are refused by every profile whose licence gate excludes non-commercial models (all built-in profiles, Default included). Recommendations carry `license_restrictions`. |
| `data/model-catalog.json` | `CohereLabs/c4ai-command-a-03-2025` alias; `restrictedFamilies` (Cohere Command and Aya, Mistral Large 2, Codestral 22B); `name_matching` documented in `licenseFields`. |
| `tools/gui_server.py`, `tools/axoltek/i18n.py`, `tools/axoltek/locales/*.json` | Workbench slots show the licence note and conditions like the wizard; the made-up "Standard" fallback label (`js.wz_license_standard`) is gone; 5 new localised condition lines (`wz.lic_restr.*`, `wz.lic_cond.*`) shown visibly in all 10 languages. |
| `tools/axoltek/swarm/ai_config.py` | `model_allowed` docstring now states that the built-in Default profile admits uncatalogued models (with a licence warning). |
| `data/legal/third-party-inventory.json` | `licence_texts` lists `CC-BY-4.0.txt` and `LicenseRef-Axoltek-Brand-Assets.txt` (added with the brand assets). |
| `tools/Export-PublicRelease.ps1` | Videos (MP4/M4V/MOV) are handled like images: the compressed frames are not read as text (which produced chance deny-list matches), every metadata box is scanned, a location box blocks, and a file that does not parse as ISO base media is refused. |
| `tools/axoltek/tests/test_model_licence_gate.py`, `test_personal_leak_guard.py` | Tests for every spelling of the non-commercial weights under every profile, restricted families, Workbench and localised conditions, and the video metadata scan. |

**2026-12-11 relicence to Apache-2.0 (owner decision; section 0):**

| File | Change |
|---|---|
| `LICENSE`, `LICENSES/Apache-2.0.txt` | Unmodified Apache License 2.0 text from apache.org. |
| `NOTICE` | Apache-style notice: product, copyright holder, licence, website, trademarks and brand media, firmware not included, pointer to THIRD-PARTY-NOTICES.md. The PolyForm Required Notice lines are gone. |
| `CLA.md` | Light CLA version 2.0 (contributor keeps copyright; licence with right to sublicense and to use other terms for future releases; Apache-style patent licence). |
| `COMMERCIAL-LICENSE.md` | Deleted. |
| `DISCLAIMER.md` | New: project status, no warranty, safe-use advice, known limitations. |
| `TRADEMARKS.md`, `GOVERNANCE.md`, `SUPPORT.md`, `CONTRIBUTING.md`, `SECURITY.md`, `.github/` | Apache-2.0 wording; forks must rename and drop brand media; enterprise and support enquiries; CLA v2.0 checkbox; links to DISCLAIMER.md. |
| `THIRD-PARTY-NOTICES.md`, `data/legal/third-party-inventory.json` | Axoltek's own items relabelled Apache-2.0; `project_licence` field; compatibility note (C32). |
| `docs/LEGAL.md`, this file, compliance, architecture, design, QA and changelog docs | Licence sections rewritten; PolyForm items marked historical, obsolete or changed. |
