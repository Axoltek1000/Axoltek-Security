<!-- translation: lang=de source=plugins/ai-adversary-defense/skills/ai-governance-admin-pack/SKILL.md source-sha256=d53018a57df9 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Verwaltungspaket für KI-Governance (AI governance admin pack)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Ausfüllbare Vorlagen liegen in `docs/templates/` (Übersicht: `docs/templates/ADMIN-PACK.md`). Dieser Skill hilft der Person, sie auszuwählen, anzupassen und nachzuverfolgen. Er schreibt nur Dokumente; er verändert nie Systeme.

## Regeln

- **Übereinstimmung, keine Zertifizierung.** Jedes Dokument und jede Zuordnungstabelle, die Sie erstellen, muss das sagen. Sagen Sie der Person niemals, sie sei „konform“ oder „zertifiziert“.
- Vorlagen sind Ausgangspunkte in einfacher Sprache. Empfehlen Sie vor der Einführung eine Prüfung durch Recht, Datenschutz und Personalabteilung, und sagen Sie das ausdrücklich bei Meldungen an Aufsichtsbehörden und Kunden.
- Füllen Sie Platzhalter (`[[...]]`) nur mit Fakten, die Ihnen die Person nennt. Lassen Sie Unbekanntes als Platzhalter stehen und listen Sie es am Ende auf; erfinden Sie niemals Namen, Zahlen oder Fristen.
- Meldefristen sind rechtliche Pflichten: Verweisen Sie auf die Vorlagen für Meldefristen bei Datenschutzverletzungen und sagen Sie der Person, dass sie diese mit einer Rechtsberatung bestätigen soll.

## Vorlagen nach Organisationsprofil auswählen

Verwenden Sie `tools/axoltek/profiles.py` (`get_profile(id)["adminPack"]`):

| Profil | Beginnen mit |
|---|---|
| home | KI-Nutzungsrichtlinie, Geheimnisse, Rückruf gegen Deepfakes |
| small-office | + Zugriff durch MSP/RMM, ClickFix-Checkliste |
| smb, msp, enterprise, regulated | Das ganze Paket: `policies/`, `tabletops/`, `comms/` |

## Lücken den Dokumenten zuordnen

| Befund / Lücke | Vorlage |
|---|---|
| MCP-Werkzeuge mit Platzhaltern (Wildcard), nicht fixierte MCP-Server, Agenten-Hooks in Repositorys (C14) | `policies/ai-agent-mcp-governance.md`, Planspiel 3 |
| Offengelegte KI- oder Cloud-Schlüssel, keine Ausgabenobergrenzen (C13) | `policies/secrets-and-api-key-management.md`, Planspiel 2 |
| Langsames Patchen von KEV bzw. Edge-Geräten (C02, C03) | `policies/vulnerability-sla-policy.md`, `policies/poc-handling-policy.md`, Planspiel 4 |
| Administratoren ohne Phishing-resistente MFA (C06, C08) | `policies/privileged-access.md`, Planspiel 1 |
| Zurücksetzungen durch den Helpdesk auf bloßen Zuruf, Deepfake-Risiko (C15) | `comms/helpdesk-identity-verification.md`, `comms/deepfake-callback-protocol.md`, Planspiel 5 |
| ClickFix-Köder bzw. Aufforderungen zum Einfügen von Befehlen (C15) | `comms/clickfix-endpoint-controls-checklist.md` |
| Uneingeschränkter Egress von Servern, KI-API-Nutzung durch unbekannte Prozesse (C10, C12) | `policies/egress-policy.md` |
| Zugriff durch Dritte bzw. RMM (C06) | `policies/msp-rmm-third-party-access.md` |
| Backups erreichbar und nicht getestet (C19) | Planspiel 6 |
| Kein Meldekanal für Schwachstellen | `policies/vulnerability-disclosure-policy.md`, `policies/security.txt.sample` |
| Langsame Eindämmung (C16) | Planspiel 1 und Bewertung nach `tabletops/README.md` |

## Zuordnung von Kontrollen (Crosswalk)

Verwenden Sie `tools/axoltek/governance/crosswalk.py`: `controls_for_counter("C14")`, `controls_for_check("F-INJECTION-PROBE")`, `build_ai_compliance_rows(report_model)`. Die Kataloge liegen in `data/controls/`; jede Kontrolle hat eine `confidence` (`high`, `medium`, `unverified`). Zeigen Sie Zuordnungen mit `medium` und `unverified` mit dieser Kennzeichnung an.

## Planspiele durchführen

Folgen Sie `docs/templates/tabletops/README.md`: RACI, zeitliche Abfolge der Einspielungen, Bewertung 0–2, Zeit bis zur Erkennung, Entscheidung und Eindämmung. Planspiele sind reine Diskussion; sie berühren nie Live-Systeme.

## Rahmenwerke und das Nachweispaket für Prüfer

Die Kataloge zur KI-Governance (NIST AI RMF, ISO/IEC 42001, OWASP LLM Top 10, OWASP Agentic Threats, MITRE ATLAS, Google SAIF, NZ PSR) speisen über `build_ai_compliance_rows` die KI-Compliance-Zeilen des Berichts. Abgesehen von NZ PSR sind sie **keine** Schlüssel für die Lückenansichten der Rahmenwerke im Bericht. Dort können nur die allgemeinen Rahmenwerke gewählt werden (zum Beispiel ISO-27001-2022, SOC2-TSC, PCI-DSS-4.0.1, NIST-CSF-2.0, NZ-PSR, GDPR). Fragt die Person nach einer „Lückenansicht für ISO 42001“, erklären Sie das und bieten Sie stattdessen die KI-Compliance-Zeilen und die passenden Richtlinienvorlagen an.

Wenn ein Prüfer Belege verlangt, verweisen Sie die Person auf das Nachweispaket für Prüfer. Es enthält den Datensatz zu Scope und Erlaubnis, wie die Prüfungen durchgeführt wurden, den gewählten Rahmenwerken zugeordnete Befunde und Fingerabdrücke der Nachweisdateien, damit spätere Änderungen erkannt werden können. Es ist eine manipulationserkennende Übergabe, **kein Prüfurteil und keine Zertifizierung**. Nachweisdateien (die personenbezogene Daten enthalten können) werden standardmäßig weggelassen; fügen Sie sie mit `--include-evidence` (und das Erlaubnisdokument mit `--include-authorization-doc`) nur hinzu, wenn der Prüfer sie braucht und die Person sie weitergeben darf.

## Ausführen mit Axoltek

**Stufe:** Stufe 1 (Tier 1). Vorlagen auswählen und ausfüllen sowie Planspiele durchführen berührt nie Live-Systeme. Keine Karte in der GUI füllt Vorlagen für Sie aus: Dieser Teil ist **reine Methodik, ohne eingebaute Automatisierung** (die Vorlagen liegen in `docs/templates/`).

**Weg über die GUI** (starten Sie die GUI mit `tools/easy-run.ps1`):

| Was | Karte > Beschriftung | Hilfe-ID (`data-help`) |
|---|---|---|
| Organisationsprofil (entscheidet, mit welchen Vorlagen Sie beginnen) | Abwehr KI-gestützter Angreifer > Organisationsprofil | `aad.profile` |
| Welchen Rahmenwerken der Bericht Befunde zuordnet | 04 · Ergebnisse & Executive-Hub > Rahmenwerke im Bericht | `frameworks` |
| Das Nachweispaket für Prüfer erstellen | 04 · Ergebnisse & Executive-Hub > Rahmenwerke im Bericht > Nachweispaket für Prüfer | `auditorpack` |
| Versionen des Berichts für Geschäftsleitung und Aufsicht | Abwehr KI-gestützter Angreifer > Berichtsversionen für Zielgruppen | `aad.variants` |

**CLI** (aus dem Stammverzeichnis des Repositorys, nach `$env:PYTHONPATH='tools'` in PowerShell oder `PYTHONPATH=tools` in bash):

```
python -m axoltek.profiles show small-office
python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NZ-PSR
python -m axoltek.report.cli auditor-pack ./engagement --frameworks ISO-27001-2022 --lang en
python -m axoltek.governance.suggest_mappings --framework ISO-27001-2022 --only-new
```

`suggest_mappings` schlägt nur mögliche Zuordnungen vor, die eine Person prüft; es ändert die Zuordnungstabelle der Prüfungen nie von selbst.

**Wo die Ergebnisse landen:** Ausgefüllte Dokumente kommen dorthin, wo die Person ihre Richtlinien aufbewahrt (schlagen Sie einen Ordner außerhalb des Engagements vor, weil Richtlinien es überdauern). Die KI-Compliance-Zeilen stehen in `report/posture-report.html`; das Paket ist `report/auditor-evidence-pack.zip`; die Profilwahl ist `org-profile.json` im Auftragsordner (nie in `scope.json`).

**So prüfen Sie das Ergebnis:** Durchsuchen Sie jedes ausgefüllte Dokument nach verbliebenen Platzhaltern `[[...]]` und listen Sie sie für die Person auf. Prüfen Sie im Bericht, dass jede Zuordnung mit `medium` oder `unverified` diese Kennzeichnung trägt. Die Tests für Vorlagen und Crosswalk laufen mit `python -m pytest tools/axoltek/tests/test_govern_admin_pack.py tools/axoltek/tests/test_govern_crosswalk.py -q`.

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
<!-- labels:end -->
