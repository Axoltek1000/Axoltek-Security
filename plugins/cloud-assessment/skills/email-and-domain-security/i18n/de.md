<!-- translation: lang=de source=plugins/cloud-assessment/skills/email-and-domain-security/SKILL.md source-sha256=37324d2552a8 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# E-Mail- und Domain-Sicherheit

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Wo eine GUI-Beschriftung hier nur über ihren Schlüssel genannt wird, steht der genaue Text in der Tabelle „GUI-Beschriftungen“ am Ende.

Angreifer geben sich als Behörden aus, um die Öffentlichkeit und andere Stellen zu phishen. Eine Domain, die jeder fälschen kann, ist daher ein direktes Risiko für Bürgerinnen, Bürger und Partner. Dieser Skill bewertet die eigene E-Mail-Authentifizierung und Domain-Hygiene der Organisation anhand von DNS- und Eintragsabfragen, die von außen überprüfbar sind — es wird keine E-Mail gesendet und nichts gefälscht.

**Voraussetzungen:** Die Umfangsprüfung ist bestanden, die Domains und E-Mail-Versanddienste im Umfang stehen in `engagement/scope.md`, und Sie arbeiten nach dem `safety-ruleset`. Das Lesen öffentlicher DNS-Einträge und die Analyse veröffentlichter Richtlinien (SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC, BIMI) greift nicht ein und ist Tier 1 (rein lesend, autonom). Das Senden von Test-E-Mails, Spoofing oder jede Phishing-ähnliche Prüfung gegen Dritte oder Beschäftigte ist bestenfalls Tier 2 und gehört nicht in diesen Skill — stimmen Sie das gesondert ab. Fälschen oder testen Sie niemals Domains, die Ihnen nicht gehören (in jedem Tier verboten).

## E-Mail-Authentifizierung bewerten (SPF, DKIM, DMARC)

- **SPF.** Vorhanden, syntaktisch gültig und mit hartem oder weichem Fehlschlag am Ende — niemals `+all`. Prüfen Sie, dass der Eintrag die Grenze von 10 DNS-Abfragen nicht überschreitet und alle legitimen Absender erfasst sind.
- **DKIM.** Signierung für jeden Versanddienst eingerichtet, mit ausreichender Schlüssellänge (2048-Bit-RSA ist 1024 vorzuziehen) und gewechselten statt veralteten Schlüsseln.
- **DMARC.** Das Herzstück gegen Spoofing. Bewerten Sie die Richtlinie ehrlich und drängen Sie auf Weiterentwicklung: `p=none` ist nur Überwachung; das Ziel ist Durchsetzung mit `p=quarantine` und dann `p=reject`. Bestätigen Sie, dass die Sammel- und forensischen Berichte (`rua`/`ruf`) eingerichtet sind und ausgewertet werden und dass die SPF/DKIM-Ausrichtung (Alignment) stimmt.

## Transport und Domain-Hygiene bewerten

- **MTA-STS + TLS-RPT.** Eine MTA-STS-Richtlinie ist vorhanden und wird durchgesetzt, sodass eingehende E-Mails TLS verwenden müssen, und TLS-RPT meldet Zustellfehler.
- **DNSSEC.** Signierte Zonen, damit die Namensauflösung nicht einfach manipuliert werden kann; prüfen Sie, ob die Vertrauenskette validiert.
- **BIMI (optional).** Wo Markenlogos verwendet werden, bestätigen Sie, dass sie auf einer Domain mit durchgesetztem DMARC aufsetzen — BIMI ohne Durchsetzung ist bedeutungslos.
- **Bewusstsein für ähnliche Domains / Tippfehler-Domains.** Notieren Sie, ob die Organisation registrierte ähnlich aussehende und Homoglyph-Domains überwacht, mit denen sie nachgeahmt werden könnte. Nur passive Kenntnisnahme — fragen Sie keine Domains Dritter ab und interagieren Sie nicht mit ihnen.

## Werkzeuge

Vom Team ausgeführt, beispielhaft und nicht eingreifend: `dig` / `nslookup` für Eintragsabfragen, DNS- und E-Mail-Vorlagen von `nuclei` für wiederholbare Lageprüfungen sowie öffentliche DMARC/SPF/MX-Analysewerkzeuge. Notieren Sie Werkzeug und Version. Diese lesen veröffentlichte Einträge; sie senden keine E-Mails, fälschen nichts und testen nicht gegen Dritte.

## Befunde erfassen

Schreiben Sie jeden Befund nach `engagement/findings/` im Schema von `risk-scoring`: was, wo (maskierte Domain), Nachweis (der veröffentlichte DNS-Eintrag oder die Ausgabe des Analysewerkzeugs, niemals Ausgaben gesendeter E-Mails), geschäftliche Auswirkung (die Organisation kann nachgeahmt werden, um Bürger oder Beschäftigte zu phishen), Behebung (z. B. SPF verschärfen, DKIM ergänzen, DMARC bis `reject` weiterentwickeln) und Bezüge zu Rahmenwerken — NZISM E-Mail; NZ PSR; CIS Control 9 (Email and Web Browser Protections); NIST CSF 2.0 Protect. Entfernen Sie Duplikate nach Grundursache und markieren Sie ungeprüfte Punkte als `candidate` (plausibel).

## Schutzregeln

- Standardmäßig nicht eingreifend: nur öffentliche DNS-Einträge lesen. In diesem Skill keine Test-E-Mails, kein Spoofing und keine Phishing-ähnlichen Tests gegen Beschäftigte oder Dritte.
- Fragen Sie niemals ähnlich aussehende Domains oder Domains Dritter ab, registrieren Sie sie nicht und interagieren Sie nicht mit ihnen — nur zur Kenntnis nehmen. Übermitteln Sie keine Daten an entdeckte Endpunkte.
- Protokollieren Sie durchgeführte Abfragen in `activity-log.md` und behandeln Sie Sensibles nach dem `safety-ruleset` (maskieren, niemals einfügen).
- Erweitert `external-exposure-and-ddos-resilience` (das die E-Mail-Lage am Perimeter ebenfalls berührt); bewerten Sie über `risk-scoring`, vergleichen Sie über `maturity-benchmark` und berichten Sie an `engagement-orchestrator`.

## Mit Axoltek ausführen

Axoltek führt den DNS-Teil dieses Skills bei jedem Bewertungslauf automatisch aus, in **Tier 1** (rein lesende öffentliche DNS-Abfragen; es wird keine E-Mail gesendet und nichts gefälscht).

**Was geprüft wird.** Für jede Domain in `inScopeDomains` in `scope.json`: MX, SPF (in Bestandteile zerlegt, folgt `redirect=`, markiert `+all`, `?all`, neutrale und mehrfache Einträge), DMARC (Richtlinie, `pct` unter 100 als teilweise Durchsetzung, Subdomain-Richtlinie `sp=`), DKIM für eine feste Liste gängiger Selektoren (`selector1`, `selector2`, `s1`, `s2`, `google`, `default`, `k1`, `mail`, `mandrill`, `smtp`, `dkim`), den MTA-STS-TXT-Eintrag und DNSSEC (DNSKEY in der Zone **und** ein DS-Eintrag in der übergeordneten Zone).

**Nicht automatisiert (wie oben von Hand prüfen).** TLS-RPT, die MTA-STS-Richtliniendatei über HTTPS, BIMI, DKIM-Schlüssellänge, DKIM auf eigenen Selektoren, SMTP-STARTTLS und Open-Relay-Verhalten sowie das Bewusstsein für ähnliche Domains. „DKIM nicht erkannt“ kann einfach bedeuten, dass die Domain einen Selektor außerhalb der Liste verwendet: Klären Sie das mit der E-Mail-Administration, bevor Sie es als fehlend melden.

**GUI-Weg.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS).

1. Wählen Sie in **01 · Geltungsbereich & Auftrag** (`gui.card_scope`, Hilfe-ID `scope`) das Engagement. Seine Domains stammen aus `inScopeDomains` in `scope.json` (gesetzt durch eine Umfangsvorlage oder durch Bearbeiten der Datei). Die Laufzusammenfassung führt sie als **Öffentliche Domains (E-Mail/DNS)** (`js.kv_domains`) auf.
2. Klicken Sie auf **Sicherheitsbewertung starten** (`gui.btn_run`). Die E-Mail-Prüfung läuft in der Phase „Expanded Posture Discovery“.
3. Optional, Tier 2: Genehmigen Sie in **02 · Ausführungsstufe & Governance** (`gui.card_tier`, Hilfe-ID `tier`; Hilfe-ID zur Aufgabengenehmigung `tier.tasks`) die Aufgabe `T2-EMAIL-SPOOFCHECK-01`. Sie prüft die Durchsetzung von DMARC und SPF anhand derselben DNS-Nachweise erneut und erfasst ein Prüfergebnis. Sie sendet **keine** E-Mails und testet **weder** STARTTLS **noch** Open Relay; ihre Zusammenfassung sagt das.
4. Lesen Sie die Ergebnisse in **04 · Ergebnisse & Executive-Hub** (`gui.card_deliverables`, Hilfe-ID `deliverables`). Ordnen Sie sie über die Auswahl der Rahmenwerke im Bericht zu (`wiz.fw_title`, Hilfe-ID `frameworks`).

**CLI.** Führen Sie die Befehle aus dem Ordner `tools` aus.

| Aufgabe | Befehl |
|---|---|
| Vollständiger geführter Lauf (mit E-Mail-Prüfung) | `./easy-run.ps1 -Tier 1` |
| Nur erweiterte Erkennung (E-Mail plus die anderen Lagemodule im Umfang) | `./Invoke-ExpandedDiscovery.ps1 -ScopePath <engagement>/scope.json -EngagementDir <engagement>` |
| Tier-2-Prüfung von DMARC/SPF | `./easy-run.ps1 -Tier 2 -NonInteractive -AdminName "<approver>" -ApproveTasks "T2-EMAIL-SPOOFCHECK-01"` |
| Bericht neu erstellen | `./build-report.ps1 -EngagementDir <engagement>` |

**Wo die Ergebnisse landen** (im Auftragsordner):

- `assets/email-domain-posture.json`: ein Eintrag pro bewerteter Domain.
- `assets/email-domain-unassessed.json`: Domains, deren SPF- oder DMARC-Abfrage **fehlgeschlagen** ist. Diese sind „nicht bewertet“, niemals „bestanden“, und der Bericht führt sie als Abdeckungslücke auf.
- `findings/F-NNNN.md`: Befunde wie fehlendes oder nur überwachendes DMARC und zu großzügiges SPF, geschrieben von `ConvertTo-Findings.ps1`.
- `assets/tier23-validation-results.json`: das Ergebnis von `T2-EMAIL-SPOOFCHECK-01`, falls ausgeführt.
- `report/posture-report.html`: der erstellte Bericht.

**So prüfen Sie das Ergebnis.** Öffnen Sie `assets/email-domain-posture.json` und vergleichen Sie `spfRecord` und `dmarcRecord` einer Domain mit einer manuellen Abfrage `nslookup -type=TXT _dmarc.<domain>`. Prüfen Sie `assets/email-domain-unassessed.json`, bevor Sie sagen, dass eine Domain in Ordnung ist. Die Abfragen verwenden `Resolve-DnsName` von Windows; unter Linux oder macOS ist zu erwarten, dass Domains in der Datei „unassessed“ landen — führen Sie die Prüfungen dann von Hand mit `dig` durch.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Geltungsbereich & Auftrag |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Geltungsbereich & Auftrag |
| `js.kv_domains` | Public Domains (Email/DNS) | Öffentliche Domains (E-Mail/DNS) |
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Ausführungsstufe & Governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Ausführungsstufe |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aufgabenfreigabe für Stufe 2 / Stufe 3 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
| `help.frameworks.title` | Frameworks in the report | Rahmenwerke im Bericht |
<!-- labels:end -->
