<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Reading your reports

[Back to the guide contents](index.md)

*Screenshots are being added. Until then, the pictures on this page may not show.*

<!-- section: where -->
## Where to find them

After a run, open the **04 · Deliverables & Executive Hub** card. The date of the latest report is
shown at the top of the card. Each button opens one report in a new browser tab. The files are also
in the `report` folder of the engagement.

![The Deliverables card with its report buttons](../../../tools/axoltek/tutorial/img/en/deliverables-card.png)

<!-- section: dashboard -->
## Interactive HTML Dashboard

Start here. The dashboard has an **Executive** view for managers and a **Technical** view for IT
staff. It shows:

- how mature your security is, area by area, compared with common frameworks;
- the most important findings first, each as a card with its severity, what it means and how to
  fix it;
- an attack graph: how an attacker could move from one weakness to the next.

<!-- section: technical -->
## Technical Markdown Report

The full written report: every finding, the list of devices and services found, possible attack
paths, and detection rules for your security monitoring. It is long. Give it to the person who
will make the fixes.

<!-- section: remediation -->
## Remediation Plan

The **Remediation Plan (Tier 1 & 2)** lists the fixes in priority order. Each fix has
plain-language steps. Some fixes also offer an assisted command that you review before it runs;
nothing runs without your approval.

![The Remediation Plan with fixes in priority order](../../../tools/axoltek/tutorial/img/en/report-remediation.png)

<!-- section: badges -->
## Confirmed, likely and potential findings

If you used [credentialed checks](credentialed-collection.md), vulnerability findings carry a badge:

- **Confirmed (credentialed)**: Axoltek read the installed software and a fix is missing. Fix
  these first.
- **Likely (credentialed version)**: Axoltek read the installed version, but could not be certain.
- **Potential (version banner)**: a guess from the outside. Check it, or run a credentialed check
  to confirm it.

The summary **Checked from the inside** tells you how many computers were checked, how many are
missing security updates, and how many earlier warnings were ruled out.

![Finding cards with the Confirmed and Potential badges](../../../tools/axoltek/tutorial/img/en/report-badges.png)

<!-- section: ruled-out -->
## Ruled out by credentialed check

This part of the report lists warnings from the outside scan that a signed-in check proved wrong:
the vendor has already fixed them on that computer. For each one it shows the computer, the
vulnerability number (CVE), what the outside scan suggested, the installed version, the version
that contains the fix, and the data source with its date. Nothing is hidden; it is only moved
here.

![The Ruled out by credentialed check table](../../../tools/axoltek/tutorial/img/en/report-ruled-out.png)

<!-- section: frameworks -->
## Framework sections

If you chose frameworks, the report has one section for each of them. See
[Frameworks in the report](compliance-frameworks.md). Remember: it shows how the findings relate to
each framework. It is not a certification.

![A framework section of the report](../../../tools/axoltek/tutorial/img/en/report-framework.png)

<!-- section: audience -->
## Versions for other readers

The **AI-Adversary Defence** card has **Audience versions of the report**. Tick the versions you
need and press **Build selected versions**:

- **Board**: a one-page summary;
- **Regulator / auditor**: the facts an auditor asks for;
- **Insurer**: answers for a cyber-insurance questionnaire;
- **IT admin**: a to-do list for Monday morning.

They are built from the existing report, so run an assessment first. For a full package for an
auditor, see [The auditor evidence pack](auditor-evidence-pack.md).

![The Audience versions of the report options](../../../tools/axoltek/tutorial/img/en/audience-versions.png)

<!-- section: language -->
## Report language

The report uses the language selected at the top of the window when you started the run. Headings,
labels and explanations are translated. The finding details (titles, descriptions and fix steps) are
shown in English, except for some standard checks that have a prepared translation, and the report
says so near the top. Translated text is machine-translated: when in doubt, the English wording is
the reference. To get the report in another language, choose that language and run the assessment
again.

<!-- section: compare -->
## Comparing two runs

After you have made fixes, run the assessment again and open **Baseline Diff & Validation**. It
shows how to compare the two runs: what was fixed, what is new, and which open ports changed.

<!-- section: sharing -->
## Sharing reports safely

- Reports describe weaknesses in your network. Share them only with people who need them, over a
  secure channel.
- If you used a cloud AI service, the findings were sent to that company.
- Results are a snapshot of the day of the run. They are not legal advice and not a
  certification.
