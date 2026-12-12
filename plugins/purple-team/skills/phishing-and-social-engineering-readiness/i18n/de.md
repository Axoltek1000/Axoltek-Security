<!-- translation: lang=de source=plugins/purple-team/skills/phishing-and-social-engineering-readiness/SKILL.md source-sha256=4bca49188b2b status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Bereitschaft gegen Phishing und Social Engineering (Phishing and Social Engineering Readiness)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Phishing ist in der Praxis der häufigste Weg zum Erstzugriff bei Behörden; die menschliche Ebene muss daher wie jede andere Kontrolle gemessen werden. Dieser Skill führt autorisierte Phishing-Simulationen und Messungen des Sicherheitsbewusstseins durch, um zu erfahren, wie Menschen reagieren – wie viele klicken, wie viele melden, wie schnell – und macht daraus bessere Schulungen und Abläufe. Die Mitarbeitenden werden dabei als Verteidigung der Organisation behandelt, nicht als deren Ziel.

**Voraussetzungen:** Die Scope-Prüfung ist bestanden; die Zielgruppe, Ausnahmen und Freigaben sind in `engagement/scope.md` festgehalten, und Sie arbeiten nach `safety-ruleset`. Kampagnen zu entwerfen und aggregierte Ergebnisse auszuwerten ist vorbereitend. **Alles, was an echte Mitarbeitende geht, ist Stufe 2 (Tier 2)** – ausdrückliche Freigabe vor dem Start, mit Zustimmung von Geschäftsleitung, Personalabteilung und interner Kommunikation (und Information von Gewerkschaft/Betriebsrat, wo relevant). Landingpages dürfen niemals echte Passwörter erfassen – erfassen Sie nur das Klick-/Absende-Ereignis, speichern Sie niemals Zugangsdaten (**verboten**). Kein strafendes Herausgreifen namentlich genannter Personen; berichten Sie aggregiert.

## Die Kampagne ethisch gestalten

- Holen Sie zuerst die Freigaben ein: Die Sponsorin/der Sponsor aus der Geschäftsleitung, die Personalabteilung und die interne Kommunikation müssen Umfang, Zeitpunkt und Botschaften genehmigen; informieren Sie Gewerkschaft/Betriebsrat, wo relevant.
- Gestalten Sie Szenarien mit realistischem Schwierigkeitsgrad, die sich an echten Bedrohungen orientieren, und vermeiden Sie schädliche Köder (Stellenabbau, Boni, Trauerfälle, Gesundheit), die Vertrauen und Wohlbefinden beschädigen.
- Vereinbaren Sie vorab den Plan für das Wohlbefinden: keine Bloßstellung, vertrauliche Ergebnisse und die klare Botschaft, dass die Übung das System misst, nicht den Wert einzelner Menschen.

## Autorisierte Simulationen sicher durchführen

- Vom Team betriebene Werkzeuge: Gophish für die autorisierte Kampagnenzustellung und Ereigniserfassung. Halten Sie Werkzeug + Version und das verwendete Szenario fest.
- Landingpages erfassen nur das Verhaltensereignis – Seitenaufruf, Linkklick und „hätte abgesendet“ – und dürfen keine echten Zugangsdaten annehmen, übertragen oder speichern. Entfernen und verwerfen Sie alles, was in ein Feld eingegeben wird.
- Schulen Sie sofort: Leiten Sie nach einem Klick auf eine kurze, unterstützende Lernseite weiter statt in eine Sackgasse.

## Messen und Schulung fördern, nicht bestrafen

- Messen Sie Klickrate, Melderate (die wichtigste Kennzahl – nutzen die Menschen die Melde-Schaltfläche?) und die Rate simulierter Zugangsdaten-Eingaben sowie die Zeit bis zur Meldung.
- Berichten Sie auf Team-/Aggregatebene; erstellen Sie niemals Ranglisten und nennen Sie keine Einzelpersonen. Nutzen Sie die Ergebnisse, um Sensibilisierungsschulungen gezielt einzusetzen, den Meldeablauf zu verbessern und technische Kontrollen (MFA, E-Mail-Filterung) zu begründen – nicht, um jemanden zu disziplinieren.

## Befunde festhalten

Schreiben Sie jeden Befund im Schema von `risk-scoring` nach `engagement/findings/`: was, wo (aggregierte Gruppe und Abteilungsbereiche, keine namentlich genannten Personen), Nachweis (Klick-/Melde-/Absenderaten, Zeit bis zur Meldung – niemals erfasste Zugangsdaten), geschäftliche Auswirkung (Wahrscheinlichkeit eines Erstzugriffs), Behebung (Sensibilisierungsschulung, Nutzung der Melde-Schaltfläche, MFA und E-Mail-Filterung) und Framework-Bezüge (NIST CSF 2.0 Protect – Awareness and Training, CIS Control 14 „Security Awareness and Skills Training“, NZISM Personalsicherheit, NZ PSR).

## Ausführen mit Axoltek

Nur Methodik, keine eingebaute Automatisierung. Axoltek versendet keine Phishing-Kampagnen, verfolgt sie nicht und bewertet sie nicht, und es hat für diesen Skill keine Stufe-2-Aufgabe.

Was Axoltek bietet:

- Die Karte **„Sicherheitstools“** (Beschriftung `gui.card_tools`, Hilfe `tools`; Dashboard starten mit `tools/easy-run.ps1 -Gui`) kann Gophish installieren. Es wird mit einem Hinweis zur autorisierten Nutzung angeboten. Eine Kampagne durchzuführen bleibt ein vom Team betriebener Stufe-2-Schritt mit den oben genannten Freigaben.
- Erfassen Sie die Kampagnenergebnisse von Hand als aggregierte Befunde in `engagement/findings/` (keine Namen, keine erfassten Zugangsdaten). Erstellen Sie dann den Bericht neu mit `./tools/build-report.ps1 -EngagementDir ./engagement`; die erzeugten Berichte landen in `report/`.
- Um zu prüfen, ob der Schutz gegen E-Mail-Spoofing funktioniert (SPF, DKIM, DMARC) – was die Wahrscheinlichkeit senkt, dass echtes Phishing ankommt –, verwenden Sie `email-and-domain-security`. Die Stufe-2-Aufgabe `T2-EMAIL-SPOOFCHECK-01` von Axoltek gehört zu diesem Skill.

**So prüfen Sie das Ergebnis:** Der Bericht zeigt Ihre aggregierten Befunde genau so, wie Sie sie erfasst haben. Axoltek prüft die Kampagnenzahlen nicht; geben Sie daher im Nachweisfeld an, woher sie stammen (Werkzeug, Version, Kampagnenzeitraum).

## Schutzregeln

- Senden Sie nichts an echte Mitarbeitende ohne Stufe-2-Freigabe und Zustimmung von Geschäftsleitung/Personalabteilung/Kommunikation; beachten Sie vereinbarte Ausnahmen und Zeitpunkte.
- Erfassen, übertragen oder speichern Sie niemals echte Zugangsdaten – erfassen Sie nur das Ereignis; keine schädlichen oder täuschenden Köder, die dem Wohlbefinden schaden.
- Keine strafende oder personenbezogene Berichterstattung; nur aggregiert. Protokollieren Sie jede Kampagne in `activity-log.md`; eskalieren Sie unklare Schritte über `engagement-orchestrator`.

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_tools` | Security Tools | Sicherheitstools |
<!-- labels:end -->
