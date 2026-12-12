<!-- translation: lang=de source=plugins/security-architecture/skills/third-party-and-saas-risk/SKILL.md source-sha256=7fdc068f3ef4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Risiken durch Dritte und SaaS (Third-Party and SaaS Risk)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Die Sicherheit einer Behörde ist nur so stark wie der schwächste Anbieter, der ihre Daten hält oder an ihren Mandanten angebunden ist. Dieser Bereich wird bei Behörden zunehmend auditiert, und das schwache Glied ist oft eine kleine angebundene SaaS-App oder eine zu weit berechtigte Integration, für die sich niemand zuständig fühlt. Dieser Skill erstellt ein Bild dieser externen Angriffsfläche und bewertet, wie gut jede Abhängigkeit gesteuert wird.

**Voraussetzungen:** Die Scope-Prüfung ist bestanden, Anbieter/SaaS/Integrationen im Scope sind in `engagement/scope.md` vermerkt, und Verträge, Bestätigungen (Attestierungen) und Mandantenexporte liegen vor. Es handelt sich um eine Governance- und Dokumentenprüfung (Stufe 1 / Tier 1) nach `safety-ruleset` – sie berührt kein System eines Dritten.

## Anbieter, SaaS und Integrationen erfassen

- Listen Sie Anbieter, SaaS-Produkte und Integrationen auf sowie die Daten, die jeweils gehalten oder abgerufen werden (Einstufung, personenbezogene Daten, ob geschäftskritisch für die Behörde).
- Erfassen Sie OAuth-Anwendungsberechtigungen und Verbindungen von Dienstprinzipalen in den Mandanten – übernehmen Sie diese aus `entra-m365-review` und markieren Sie zu weit gefasste, ungenutzte oder nicht zuordenbare Einwilligungen.

## Die Sicherheitslage der Anbieter bewerten

- **Bestätigungen vor Fragebögen.** Bevorzugen Sie einen aktuellen SOC 2 Type II-Bericht oder ein ISO 27001-Zertifikat; verwenden Sie strukturierte Fragebögen (z. B. SIG), wo keines vorliegt. Vermerken Sie Umfang und Datum – eine abgelaufene oder eng gefasste Bestätigung ist eine Lücke.
- **Vertrag und Pflichten.** Prüfen Sie Sicherheitsklauseln, Fristen für die Meldung von Sicherheitsvorfällen, Auditrechte und die Offenlegung von Unterauftragsverarbeitern.
- **Datenstandort und Datenhoheit.** Bestätigen Sie, wo Daten der neuseeländischen Regierung gespeichert und verarbeitet werden, gemessen an den Erwartungen zu Datenhoheit und NZ PSR.

## Konzentrations- und Abhängigkeitsrisiko bewerten

Ermitteln Sie kritische Single Points of Failure – ein Anbieter, auf dem viele Dienste beruhen, oder ein gemeinsamer vorgelagerter Anbieter, von dem mehrere Anbieter abhängen. Konzentration ist ein eigener Befund, unabhängig von der Sicherheitslage einzelner Anbieter.

## Befunde festhalten

Schreiben Sie jeden Befund im Schema von `risk-scoring` nach `engagement/findings/`: was, wo (Anbieter/Integration und gehaltene Daten), Nachweis (Verweis auf die Bestätigung, Einwilligungseintrag, Vertragsklausel), geschäftliche Auswirkung, Behebung (eine Einwilligung widerrufen oder passend einschränken, eine Bestätigung einholen, eine Vertragsklausel ergänzen, eine Abhängigkeit verringern) und Framework-Bezüge (entspricht NIST CSF Govern – Cyber Supply Chain Risk Management, NIST SP 800-161, Lieferantenanforderungen von NZISM und NZ PSR, CIS Control 15 „Service Provider Management“). Bewerten Sie über `risk-scoring`; legen Sie die Reihenfolge über `engagement-orchestrator` fest.

## Schutzregeln

- Testen, scannen oder sondieren Sie niemals aktiv die Systeme eines Dritten ohne dessen eigene Autorisierung – das liegt hier außerhalb des Scopes und gehört in einen separaten, genehmigten Auftrag. Dieser Skill prüft Dokumente, Verträge und den eigenen Mandanten der Behörde.
- Stützen Sie Urteile über die Sicherheitslage auf Nachweise (Bestätigungen, Verträge), nicht auf Werbeaussagen der Anbieter.
- Behandeln Sie Anbieterlisten und Angaben zu gehaltenen Daten gemäß `safety-ruleset`; protokollieren Sie die Prüfung in `activity-log.md`.

## Ausführen mit Axoltek

**Nur Methodik, keine eingebaute Automatisierung.** Axoltek sammelt keine Anbieterbestätigungen, prüft keine Verträge und erfasst keine angebundenen SaaS-Dienste. Führen Sie diese Prüfung von Hand durch und schreiben Sie die Ergebnisse selbst als Befunde. Zwei Teile der Plattform helfen:

- **Nachweise zu OAuth und Dienstprinzipalen auf Mandantenseite** kommen aus `entra-m365-review` und `non-human-identity-and-oauth-review`. Beachten Sie die Grenze: Die Stufe-2-Aufgabe `T2-NHI-OAUTH-01` zählt nur veraltete Dienstkonten aus Active Directory. Sie hält fest, dass Dienstprinzipale und OAuth-Einwilligungen **nicht** bewertet wurden; stellen Sie sie daher nie als Prüfung der Einwilligungen dar.
- **Framework-Zuordnung im Bericht.** Befunde, die Sie schreiben, werden über die Framework-Auswahl des Berichts Kontrollen zugeordnet. Hilfreiche Frameworks sind hier `ISO-27001-2022` (Lieferantenbeziehungen), `SOC2-TSC` und `NIST-CSF-2.0` (Govern, Lieferkettenrisiko).

**Weg über die GUI.** Öffnen Sie in **„04 · Ergebnisse & Executive-Hub“** (`gui.card_deliverables`, Hilfe-ID `deliverables`) den Bereich **„Frameworks in the report“** (`wiz.fw_title`, Hilfe-ID `frameworks`), haken Sie die Frameworks an und drücken Sie **„Save framework choice“** (`wiz.fw_save`). Die Zuordnung zeigt, wie Befunde mit Kontrollen zusammenhängen. Sie ist weder eine Zertifizierung noch ein Prüfungsurteil.

**CLI.** Vom Stammverzeichnis des Repositorys ausführen. Setzen Sie vor den Befehlen `python -m axoltek...` in PowerShell `$env:PYTHONPATH='tools'` bzw. in bash `PYTHONPATH=tools`.

| Aufgabe | Befehl |
|---|---|
| Bericht mit den gewählten Frameworks erzeugen | `python -m axoltek.report.cli render <eng> --frameworks ISO-27001-2022,SOC2-TSC` |

**Wo die Ergebnisse landen.** Schreiben Sie jeden Anbieterbefund als Markdown-Datei in `<eng>/findings/` im Schema von `risk-scoring`; bewahren Sie Verträge und Bestätigungen außerhalb des Auftragsordners auf, sofern der Kunde sie dort nicht erlaubt, und verweisen Sie auf sie mit Name und Datum. Der Bericht wird in `<eng>/report/` erstellt.

**Stufe.** Stufe 1: Dokumenten- und Vertragsprüfung plus die eigenen Mandantendaten der Behörde. Es wird nie ein System eines Dritten kontaktiert.

**So prüfen Sie das Ergebnis.** Erstellen Sie den Bericht neu und prüfen Sie, dass jeder Anbieterbefund mit seinem Nachweisverweis und dem Datum der zugrunde liegenden Bestätigung erscheint. Jeder Anbieter ohne aktuellen Nachweis sollte als Lücke erscheinen, nicht als „konform“.

---

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
| `help.frameworks.title` | Frameworks in the report | Rahmenwerke im Bericht |
| `wiz.fw_save` | Save framework choice | Auswahl der Rahmenwerke speichern |
<!-- labels:end -->
