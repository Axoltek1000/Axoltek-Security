<!-- translation: lang=de source=plugins/resilience-and-response/skills/incident-response-readiness/SKILL.md source-sha256=42b12bfbb9c4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Bereitschaft für die Reaktion auf Sicherheitsvorfälle (Incident Response Readiness)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Ein Vorfall ist nicht der richtige Moment, um festzustellen, dass der Plan veraltet ist und niemand weiß, wen man anrufen soll. Dieser Skill bewertet, ob die Organisation einen Vorfall tatsächlich von Anfang bis Ende bewältigen könnte – erkennen, entscheiden, eindämmen, wiederherstellen und daraus lernen – anhand des Lebenszyklus nach NIST SP 800-61: Vorbereitung; Erkennung und Analyse; Eindämmung, Beseitigung und Wiederherstellung; sowie Nachbereitung.

**Voraussetzungen:** Die Scope-Prüfung ist bestanden; die IR-Dokumentation, SOC/MDR-Verträge sowie Fallbearbeitungs- und DFIR-Werkzeuge im Scope sind in `engagement/scope.md` benannt, und Sie arbeiten nach `safety-ruleset`. Pläne, Playbooks, Verträge und Übungsaufzeichnungen zu prüfen ist Stufe 1 (Tier 1; nur lesend, autonom). Jede Live-Bedrohungssuche oder DFIR-Sammlung auf Produktivsystemen ist eingreifend, wird mit dem Blue Team abgestimmt und gehört zu Stufe 2 (Tier 2; ausdrückliche menschliche Genehmigung). Kein Deaktivieren von Kontrollen, keine Vernichtung von Nachweisen und nichts, was einen echten Vorfall oder eine zerstörerische Aktion simuliert (auf jeder Stufe verboten).

## Vorbereitung bewerten

- **Plan und Playbooks.** Bestätigen Sie, dass ein IR-Plan existiert, aktuell ist (in einem vernünftigen Zeitraum überprüft) und durch Szenario-Playbooks gestützt wird – Ransomware, Business E-Mail Compromise, Datenschutzverletzung, Kompromittierung eines Cloud-Kontos. Ein Plan ohne konkrete Schritte ist ein Wunsch, kein Arbeitsmittel.
- **Rollen und Eskalation.** Wer leitet den Vorfall? Sind Bereitschaftspläne, Eskalationswege, Kontakte außerhalb der normalen Kanäle und Entscheidungsbefugnisse (isolieren, Systeme vom Netz nehmen, melden) festgelegt und erreichbar? Prüfen Sie, ob Recht, Kommunikation, Datenschutz und die Benachrichtigung der Geschäftsleitung eingebunden sind, einschließlich der neuseeländischen Melde- und Berichtspflichten bei Datenschutzverletzungen.
- **SOC/MDR-Vereinbarungen.** Ob die Überwachung intern, als Managed Service oder hybrid erfolgt; Abdeckungszeiten; Reaktions-SLAs; und die Übergabe zwischen Dienstleister und Organisation. Bestätigen Sie, dass der Vertrag die Maßnahmen erlaubt, von denen die Playbooks ausgehen.

## Erkennung, Analyse und forensische Bereitschaft bewerten

- Bestätigen Sie, dass der Weg vom Alarm zum triagierten Vorfall funktioniert – hier stützt sich dieser Skill auf `detection-and-logging-coverage`, um zu klären, ob das Signal zur Erkennung des Vorfalls überhaupt existiert.
- **Forensische Bereitschaft.** Sind die Protokollquellen, die Aufbewahrung und die Zugriffe, die für eine Untersuchung nötig sind, schon vor einem Vorfall verfügbar? Gibt es einen dokumentierten, belastbaren Prozess für den Umgang mit Nachweisen und die Chain of Custody, damit Befunde einer Prüfung standhalten?
- Vom Team betriebene Werkzeuge als Beispiele: Velociraptor (Endpoint-DFIR und Suche), TheHive mit Cortex (Fallverwaltung und Analyse von Observables – beachten Sie, dass TheHive 5 kommerziell und Cortex Open Source ist), Wazuh (offenes SIEM/XDR für Referenztelemetrie). Halten Sie Werkzeug und Version fest; sie unterstützen Prüfung und abgestimmte Suchen, sie greifen nicht an und simulieren keinen Vorfall.

## Wiederherstellung und Lernen nach dem Vorfall bewerten

- Die Wiederherstellung verbindet sich mit `backup-and-ransomware-resilience`: Der IR-Plan muss auf getestete Wiederherstellungsverfahren verweisen und darf nicht einfach annehmen, dass Backups funktionieren.
- **Rhythmus der Planspiele (Tabletop).** Werden Übungen regelmäßig durchgeführt, sind neben den Einsatzkräften auch Entscheidungsträger beteiligt, und werden Erkenntnisse bis zum Abschluss verfolgt?
- Bestätigen Sie, dass ein echter Nachbereitungsschritt (Lessons Learned) Verbesserungen in Erkennungen, Playbooks und Kontrollen zurückführt – der Kreislauf, der aus einem Vorfall weniger künftige macht.

## Befunde festhalten

Schreiben Sie jeden Befund im Schema von `risk-scoring` nach `engagement/findings/`: was, wo (maskierte Referenz auf System, Team oder Vertrag), Nachweis (Planauszug, Übungsaufzeichnung oder Notiz zu einer abgestimmten Suche – niemals Ausgaben eines simulierten Vorfalls), geschäftliche Auswirkung (langsamere Erkennung, misslungene Wiederherstellung, nicht erfüllte Pflichten), Behebung und Framework-Bezüge – Lebenszyklusphase nach NIST SP 800-61; NIST CSF 2.0 Respond und Recover; CIS Control 17 (Incident Response Management); NZISM; NZ PSR. Fassen Sie nach Grundursache zusammen und kennzeichnen Sie nicht verifizierte Punkte als `candidate` (plausibel).

## Schutzregeln

- Standardmäßig nur prüfen. Nichts hier simuliert einen echten Vorfall, setzt echte Ransomware ein oder führt zerstörerische Aktionen aus (auf jeder Stufe verboten) – die Bereitschaft wird anhand von Dokumentation, Prozessen und abgestimmter Prüfung beurteilt.
- Jede Live-Suche oder DFIR-Sammlung auf Produktivsystemen ist Stufe 2, mit dem Blue Team abgestimmt und in `activity-log.md` protokolliert; behandeln Sie erfasste Geheimnisse oder personenbezogene Daten gemäß `safety-ruleset` (maskieren, niemals einfügen).
- Kombinieren Sie mit `detection-and-logging-coverage` für die Erkennungsseite und `backup-and-ransomware-resilience` für die Wiederherstellung; bewerten Sie mit `risk-scoring`, vergleichen Sie mit `maturity-benchmark` und berichten Sie an `engagement-orchestrator`.

## Ausführen mit Axoltek

Die Bereitschaftsprüfung (Plan, Rollen, SOC/MDR-Vertrag, Aufzeichnungen der Planspiele) ist **reine Methodik**: Lesen Sie die Dokumente und halten Sie Befunde fest. Axoltek ergänzt vier Hilfsmittel, die den Plan auf Papier zu etwas Testbarem machen. Jedes hat einen eigenen Skill mit den Details: `containment-and-dfir`, `compromise-assessment`, `deception-and-canary-tokens` und `alerting-and-approved-auto-response`.

**Weg über die GUI.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS).

- **„Alarme und Genehmigungen“** (`dev28.alert_title`, Hilfe-ID `rf.alerting`), ein Bereich in der Karte **„WLAN-, Netzwerk- & Funkwerkzeuge“** (`dev28.card_title`, Hilfe-ID `rf.v28`). Klicken Sie auf **Aktualisieren** (Refresh), um zu sehen, ob der Alarmdienst läuft, wie viele Genehmigende eingerichtet sind und welche Eindämmungsanfragen auf zwei Genehmigende warten. Eine fehlende zweite genehmigende Person ist für sich schon ein Befund zur Bereitschaft.
- **„04 · Ergebnisse & Executive-Hub“** (`gui.card_deliverables`, Hilfe-ID `deliverables`): Wählen Sie unter **„Rahmenwerke im Bericht“** (`wiz.fw_title`, Hilfe-ID `frameworks`) NIST CSF 2.0, CIS Controls v8 oder NZISM, um IR-Befunde zuzuordnen, und erstellen Sie das **„Nachweispaket für Prüfer“** (`wiz.pack_title`, Hilfe-ID `auditorpack`) für Nachweise zu Plan und Übungen. Nur eine Zuordnung, niemals ein Urteil über Compliance.

Eine eigene IR-Karte gibt es noch nicht; verwenden Sie für den Rest die CLI unten.

**CLI.** Aus dem Ordner `tools` ausführen (der Auftragsordner liegt daneben):

| Aufgabe | Befehl |
|---|---|
| Paket zur forensischen Bereitschaft und Checkliste zur Protokollaufbewahrung | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |
| Welche Eindämmungs-Runbooks existieren (deckt der Plan sie ab?) | `python -m axoltek.response runbooks` |
| Meldefristen bei Datenschutzverletzungen für ein Planspiel | `python -m axoltek.response timers --facts facts.json --regimes nz,au,gdpr` |
| Ist die Alarmierung sicher eingerichtet? | `python -m axoltek.alerting status --engagement ../engagement` |
| Ist der Audit-Trail der Alarme intakt? | `python -m axoltek.alerting verify --engagement ../engagement` |

`facts.json` enthält nur Daten, die Sie selbst angeben, zum Beispiel `{"aware_at": "2026-01-10T09:00:00Z"}`. Die Ausgabe der Fristen ist eine Planungshilfe mit dem Hinweis „verify with legal counsel“ (mit Rechtsberatung prüfen); sie ist keine Rechtsberatung und entscheidet nicht, ob eine Verletzung meldepflichtig ist. Vorlagen für jedes Regime liegen in `docs/templates/`.

**Wo die Ergebnisse landen.** `engagement/response/dfir-triage-pack.json` und `.md` (die Liste der Velociraptor-Artefakte und die Sammelreihenfolge „flüchtig zuerst“), `engagement/response/log-retention-assessment.json` (zu beantwortende Aufbewahrungsfragen), Ihre Befunde in `engagement/findings/`, der Bericht in `engagement/report/`.

**Stufe.** Dokumente prüfen und das DFIR-Paket, die Runbook-Liste und die Fristen erzeugen ist Stufe 1: Es werden nur Dateien im Auftragsordner geschrieben, kein System wird berührt. Eine Live-Suche oder Velociraptor-Sammlung auf Produktivsystemen ist Stufe 2, abgestimmt mit dem Blue Team. Jede Eindämmungsmaßnahme ist Stufe 3 mit zwei namentlich genannten menschlichen Genehmigenden (siehe `containment-and-dfir`). Fragen Sie im Chat niemals nach Passwörtern für SOC, EDR oder SIEM; die Erfassung mit Anmeldedaten erfolgt nur über den Assistenten der GUI (`credentialed-host-collection`).

**So prüfen Sie das Ergebnis.** Öffnen Sie `dfir-triage-pack.md` und gehen Sie den Plan des Kunden damit durch: Kann er jedes Artefakt tatsächlich sammeln, und erfüllen die Antworten zur Protokollaufbewahrung, was eine Untersuchung braucht? Eine Aufbewahrungsprüfung, die Sie nicht bestätigen konnten, bleibt `candidate`, nicht bestätigt. `alerting verify` muss `"ok": true` melden.

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `dev28.alert_title` | Alerts and approvals | Alarme und Genehmigungen |
| `help.rf.alerting.title` | Alerts and approvals | Alarme und Genehmigungen |
| `dev28.card_title` | Wi-Fi, network & radio tools | WLAN-, Netzwerk- & Funkwerkzeuge |
| `help.rf.v28.title` | Wi-Fi, network and radio tools | WLAN-, Netzwerk- und Funkwerkzeuge |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
| `help.frameworks.title` | Frameworks in the report | Rahmenwerke im Bericht |
| `wiz.pack_title` | Findings pack for an auditor | Befundpaket für Prüfer |
| `help.auditorpack.title` | Auditor evidence pack | Nachweispaket für Prüfer |
<!-- labels:end -->
