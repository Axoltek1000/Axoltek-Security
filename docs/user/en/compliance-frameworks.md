<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Frameworks in the report

[Back to the guide contents](index.md)

*Screenshots are being added. Until then, the pictures on this page may not show.*

<!-- section: what-it-is -->
## What it does

Many organisations follow a security or privacy framework, such as ISO 27001, SOC 2, PCI DSS or a
privacy law. A framework is a list of "controls": things an organisation should do, such as keeping
software up to date.

Axoltek can show how its findings relate to the controls of the frameworks you choose. For
example, a missing Windows update relates to the controls about managing technical
vulnerabilities. This helps you explain the results to an auditor, a customer or your board.

<!-- section: not-certification -->
## What it does not mean

This mapping is **not** a certification, an audit, an attestation or a compliance verdict. A scan
can only see technical facts. Many controls are about policies, training, contracts or physical
security, which a scan cannot see. Only an accredited auditor can certify an organisation.

Control names in Axoltek are short descriptions in our own words, next to the official control
number. They are not the official text of the standard. To read the official text, use your own
copy of the standard.

<!-- section: choose -->
## Choose the frameworks

1. Open the **04 · Deliverables & Executive Hub** card.
2. Find **Frameworks in the report**. Under **Frameworks to include**, tick the frameworks you
   need. If you chose an organisation profile, some frameworks are already suggested.
3. Press **Save framework choice**. The choice is saved in the engagement's scope file.
4. Run the assessment, or create the reports again. The report now has a section for each chosen
   framework.

If the list is empty, press **Reload list**.

![The framework list in the Deliverables card](../../../tools/axoltek/tutorial/img/en/frameworks-selector.png)

<!-- section: which -->
## Which frameworks are available

The list in the window shows every framework this version knows. It includes:

- **ISO/IEC 27001:2022**: all 93 Annex A controls, plus pointers to the management clauses 4 to 10;
- **SOC 2 Trust Services Criteria**: all 61 criteria;
- **PCI DSS v4.0.1**: the 12 requirements and their sub-requirements, for organisations that take
  card payments;
- **privacy laws**: for example the New Zealand Privacy Act 2020, the EU GDPR and the Mexican
  data protection law (LFPDPPP);
- other frameworks such as the NIST Cybersecurity Framework 2.0, the CIS Controls and the
  Essential Eight.

<!-- section: read-section -->
## Reading a framework section

Each framework section starts with **Read this first**, which explains the limits of the mapping.
Then, for each control, it shows:

- the control number and our short description;
- whether the scan found problems related to it, and the highest severity;
- the findings and checks behind that result.

Only direct evidence from a check sets a control's status. When nothing was checked, the report
says so instead of guessing.

<!-- section: outside-scan -->
## Controls outside the technical scan

The part **Controls outside the technical scan** lists the controls that a scan cannot show, such
as staff training or supplier contracts. Your organisation shows these with documents, records or
interviews. They are not failures; they simply need other evidence.

The part **Points in this reference list still to be checked** marks references that we still need
to confirm against the latest official version, for example recent changes to a law.

<!-- section: translations -->
## Languages

Section headings and explanations follow the report language. Control numbers stay as they are.
In this version our short control descriptions are in English in every language; translated
descriptions are planned. When a translation and the English text disagree, the English text is
the reference.
