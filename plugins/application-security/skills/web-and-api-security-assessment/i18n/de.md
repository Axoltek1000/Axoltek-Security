<!-- translation: lang=de source=plugins/application-security/skills/web-and-api-security-assessment/SKILL.md source-sha256=6f8d8ba8c3ca status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Sicherheitsbewertung von Web-Anwendungen und APIs

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

Web-Anwendungen und APIs sind die am stärksten exponierte Angriffsfläche der Organisation, und für eine Daten- und Geodaten-Organisation *sind* die APIs das Produkt: Endpunkte für Massendaten, Karten-/Kachel-Dienste und Integrations-Feeds bergen mehr Risiko als jede einzelne Benutzeroberfläche. Dieser Skill testet eigene Anwendungen und Dienste auf die Schwachstellenklassen, die Angreifer tatsächlich nutzen, und übergibt jede Lücke an die Behebung. Es handelt sich um autorisierte interne Tests, nicht um opportunistisches Hacken.

**Voraussetzungen:** Geltungsbereich bestanden, Anwendungen/APIs im Geltungsbereich und ihre Umgebungen (bevorzugt Test/Staging, die die Produktion abbilden) sind in `engagement/scope.md` aufgeführt, und Sie arbeiten nach dem `safety-ruleset`. Passive Prüfung, Spidering, TLS-Prüfung und DAST im sicheren Modus sind Tier 1. Aktives Fuzzing/aktive Injektion gegen Live-Anwendungen ist Tier 2 (menschliche Genehmigung): Bevorzugen Sie nicht zerstörerische, rein lesende Nachweise; senden Sie niemals zerstörerische Payloads und ziehen Sie niemals Daten ab. DoS und zerstörerische Aktionen sind auf jedem Tier verboten.

## Die Bewertung planen

1. **Zuerst kartieren.** Folgen Sie dem OWASP WSTG: Zählen Sie Endpunkte, Methoden, Parameter, Authentifizierungsabläufe und Rollen auf. Holen Sie bei APIs die OpenAPI-/Swagger-Spezifikation und das GraphQL-Schema ein; ungetestete Endpunkte sind die, über die eingebrochen wird.
2. **Mit und ohne Authentifizierung testen.** Testen Sie zuerst ohne Anmeldung, um zu sehen, was ein anonymer Angreifer erreicht, dann angemeldet mit Testkonten mit minimalen Rechten über alle Rollen hinweg, um Fehler in der Zugriffskontrolle aufzudecken (ein Benutzer mit geringen Rechten erreicht Daten mit hohen Rechten).
3. **Die Top-10-Listen abdecken.** OWASP Top 10: Injektion, fehlerhafte Zugriffskontrolle, Sicherheitsfehlkonfiguration, SSRF, kryptografische Fehler. OWASP API Security Top 10: besonders BOLA / fehlerhafte Autorisierung auf Objektebene (eine Objekt-ID austauschen und bestätigen, dass der Datensatz eines anderen Mandanten zurückkommt), fehlerhafte Authentifizierung und fehlerhafte Autorisierung auf Ebene von Objekteigenschaften.
4. **TLS und Geschäftslogik prüfen.** Prüfen Sie TLS-Versionen, Cipher, Zertifikatskette und HSTS. Testen Sie dann Logikfehler, die Werkzeuge übersehen: Umgehung von Arbeitsabläufen, Mass Assignment, Missbrauch von Ratenlimits und Kontingenten an Datenexport-Endpunkten.

## Werkzeuge (vom Team ausgeführt, beispielhaft)

OWASP ZAP (Spider + aktiver Scan im sicheren Modus), Nikto (Fehlkonfigurationen von Servern), nuclei (vorlagenbasierte Prüfungen) und testssl.sh (TLS-Sicherheitslage). Burp Suite ist kommerziell: Klären Sie die Lizenzierung, bevor Sie sich darauf verlassen. Halten Sie Werkzeug, Version und Datum des Regelsatzes bzw. der Vorlagen für den Bericht fest. Filtern Sie Rauschen heraus; Scanner-Ausgaben sind eine Liste von Hinweisen, keine Befunde.

## Befunde festhalten

Schreiben Sie jeden Befund im Schema von `risk-scoring` nach `engagement/findings/`: was, wo (maskierter Endpunkt/Host), Nachweis (Auszug aus Anfrage/Antwort mit maskierten sensiblen Daten sowie Ihre Validierungsnotiz), geschäftliche Auswirkung, Behebung (konkrete Kontrolle: parametrisierte Abfragen, Autorisierungsprüfung auf Objektebene, Änderung an Header/Konfiguration) und Referenzen zu Rahmenwerken: IDs aus OWASP Top 10 und API Security Top 10, Test-IDs aus OWASP WSTG, CIS Controls v8 (16 Sicherheit von Anwendungssoftware), NZISM, NIST CSF 2.0. Fassen Sie nach Grundursache zusammen; markieren Sie nicht verifizierte Treffer als `candidate` (plausibel), bis sie bestätigt sind.

## Leitplanken

- Aktive Injektion/aktives Fuzzing ist Tier 2: Halten Sie für die Genehmigung an, bevorzugen Sie Test/Staging und weisen Sie rein lesend nach (einen Datensatz abrufen, die Tabelle nicht verändern oder auslesen).
- Senden Sie niemals zerstörerische Payloads (DROP, massenhaftes DELETE, gespeichertes XSS gegen echte Benutzer) und ziehen Sie niemals Daten ab, um einen Befund zu belegen (verboten).
- Achten Sie auf Leistungseinbußen; fahren Sie zurück, wenn eine Anwendung Probleme bekommt. Protokollieren Sie jede Testsitzung in `activity-log.md`.
- Leiten Sie den Geltungsbereich aus `asset-discovery` ab, stimmen Sie Infrastrukturprobleme mit `vulnerability-scanning` ab, bewerten Sie über `risk-scoring`, berichten Sie an `engagement-orchestrator` und installieren Sie Werkzeuge über `tool-installer`.

## Mit Axoltek ausführen

**Tier:** Die eingebaute Webprüfung ist ein nuclei-Expositionsscan jedes Hosts im Geltungsbereich, der auf einem Web- oder TLS-Port antwortet. Standardmäßig ist er Tier 1 und läuft automatisch, wobei der Schutzmechanismus die Vorlagen-Tags `dos`, `intrusive`, `fuzz` und `brute` immer entfernt und Vorlagen ablehnt, die Exploit-Payloads senden. Der Runner kann ihn stattdessen als Tier 2 einreihen (`-NucleiTier 2` bei `tools/runner/run-engagement.ps1`), mit einer Aufgabe `T2-NUCLEI-<host>` pro Host, die erst läuft, nachdem eine Person sie genehmigt hat. `T2-APPSEC-SCAN-01` ist eine zusammenfassende Tier-2-Aufgabe: Sie zählt, was nuclei gefunden hat. Sie führt weder ZAP, Nikto noch authentifizierte Tests aus. Authentifiziertes DAST, Tests der Geschäftslogik und BOLA-/IDOR-Prüfungen sind **nur Methodik**; Axoltek hat dafür keine eingebaute Automatisierung.

**GUI-Weg:** Füllen Sie die Karte „01 · Geltungsbereich & Auftrag“ (`gui.card_scope`, Hilfe-ID `scope`) aus und drücken Sie dann „Sicherheitsbewertung starten“ (`gui.btn_run`, Hilfe-ID `run.controls`). Der Tier-1-Webscan läuft als Teil der normalen Bewertung. Für die zusammenfassende Tier-2-Aufgabe: Wählen Sie in der Karte „02 · Ausführungsstufe & Governance“ (Label-Schlüssel `gui.card_tier`, Hilfe-ID `tier`) „Kontrollierte aktive Validierung“ (`gui.tier2_desc`) und haken Sie dann unter „Stufe-2-Aufgaben, die Sie genehmigen (standardmäßig ist keine genehmigt)“ (`gui.legend_t2`, Hilfe-ID `tier.tasks`) `T2-APPSEC-SCAN-01` an. Drücken Sie „Sicherheitsbewertung starten“ (`gui.btn_run`, Hilfe-ID `run.controls`).

**CLI:** `tools/easy-run.ps1` führt dieselbe Bewertung aus. Für Tier 2 ergänzen Sie `-Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-APPSEC-SCAN-01"`. Die TLS-Sicherheitslage lässt sich über den Schutzmechanismus prüfen (Tier 1): `tools/runner/Invoke-SafeScan.ps1 -Tool testssl.sh -Target <in-scope host> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`. Das Hinzufügen von `--phone-out` hebt dies auf Tier 2 an (es kontaktiert CRL-/OCSP-Server Dritter). `-ToolArgs --phone-out` braucht `-Tier 2 -TaskId <task id>` und eine Genehmigung für diese Aufgabe in `<engagement>/approvals.json`. Ohne diese lehnt der Schutzmechanismus den Lauf ab. Öffentliche (aus dem Internet erreichbare) Ziele brauchen zuerst einen Eigentumsnachweis (`tools/Test-Ownership.ps1`).

**Wo die Ergebnisse landen:** nuclei-Ausgabe in `evidence/nuclei_<host>.jsonl`; testssl.sh-JSON in `evidence/defensive/testssl.sh/`; Tier-2-Ergebnisse in `assets/tier23-validation-results.json`; Befunde in `findings/`; der Bericht in `report/posture-report.html`. Erstellen Sie Befunde und Bericht nach dem Hinzufügen von Nachweisen neu: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>`, dann `tools/build-report.ps1 -EngagementDir <engagement>`.

**Zu Werkzeugergebnissen aus dem Schutzmechanismus (bekannte Lücke).** Der Schutzmechanismus speichert das JSON jedes Werkzeugs unter `evidence/defensive/<tool>/`, aber `tools/ConvertTo-Findings.ps1` liest Werkzeug-JSON derzeit nur aus der obersten Ebene von `evidence/` und nur, wenn der Dateiname den Werkzeugnamen enthält (zum Beispiel `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Bis das behoben ist, kopieren Sie die Datei eine Ebene nach oben, behalten den Werkzeugnamen im Dateinamen und erstellen dann Befunde und Bericht neu. Sagen Sie dem Benutzer, dass Sie das getan haben; verbergen Sie es nicht. Kopieren, nicht verschieben. Das Original unter `evidence/defensive/<tool>/` bleibt der im Manifest erfasste Nachweis. Notieren Sie die Kopie mit ihrem SHA-256 (`Get-FileHash`) in `activity-log.md`.

**So prüfen Sie das Ergebnis:** Jeder Web-Befund im Bericht nennt seine nuclei-Vorlage oder testssl-Prüfung. Scanner-Treffer beginnen als `candidate`; bestätigen Sie jeden von Hand (eine rein lesende Anfrage), bevor Sie ihn als bestätigt bezeichnen. Hat kein Host einen Web-Port angeboten, sagt der Bericht, dass der Webscan nicht lief. Das bedeutet „nicht bewertet“, nicht „sicher“. Sagen Sie das dem Benutzer. Ein Ergebnis `CONTROL_VERIFIED` für `T2-APPSEC-SCAN-01` bedeutet nur, dass in keiner `evidence/nuclei_*.jsonl` nuclei-Zeilen gefunden wurden. Es zeigt dasselbe Ergebnis, wenn nuclei nie lief, und es zählt die Dateien aller Hosts, nicht nur die des Ziels. Bevor Sie einen Host als geprüft bezeichnen, stellen Sie sicher, dass `evidence/nuclei_<host>.jsonl` für ihn existiert. Ist das nicht der Fall, melden Sie den Host als nicht bewertet.

Um Befunde ISO 27001, SOC 2, PCI DSS oder einem Datenschutzgesetz zuzuordnen, verwenden Sie „Rahmenwerke im Bericht“ (`wiz.fw_title`, Hilfe-ID `frameworks`) in der Karte „04 · Ergebnisse & Executive-Hub“ (`gui.card_deliverables`, Hilfe-ID `deliverables`). Für Prüfer erstellen Sie das „Nachweispaket für Prüfer“ (`wiz.pack_title`, Hilfe-ID `auditorpack`) oder führen Sie aus dem Ordner `tools` den Befehl `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` aus. Die Zuordnung ist eine Orientierungshilfe; beschreiben Sie sie niemals als Zertifizierung oder Konformität.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Geltungsbereich & Auftrag |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Geltungsbereich & Auftrag |
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Starten, Notaus und Neu beginnen |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Ausführungsstufe & Governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Ausführungsstufe |
| `gui.tier2_desc` | Controlled Active Validation | Kontrollierte aktive Validierung |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Stufe-2-Aufgaben, die Sie genehmigen (standardmäßig ist keine genehmigt) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aufgabenfreigabe für Stufe 2 / Stufe 3 |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
| `help.frameworks.title` | Frameworks in the report | Rahmenwerke im Bericht |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
| `wiz.pack_title` | Findings pack for an auditor | Befundpaket für Prüfer |
| `help.auditorpack.title` | Auditor evidence pack | Nachweispaket für Prüfer |
<!-- labels:end -->
