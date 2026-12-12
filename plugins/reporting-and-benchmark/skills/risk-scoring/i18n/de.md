<!-- translation: lang=de source=plugins/reporting-and-benchmark/skills/risk-scoring/SKILL.md source-sha256=b5a2080a1ca4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Risikobewertung (Risk Scoring)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Konsistenz ist der ganze Sinn: Dieselbe Schwachstelle muss dieselbe Bewertung erhalten, ganz gleich, welcher Arbeitsbereich oder welche Sitzung sie gefunden hat. Bewerten Sie jeden Befund auf dieselbe Weise und halten Sie ihn im selben Schema fest, damit der Abschlussbericht eine einzige, vergleichbare Liste ordnet.

## So wird bewertet: technischer Schweregrad × geschäftlicher Kontext

**1. Technischer Schweregrad (mit CVSS beginnen).** Bewerten Sie die Schwachstelle mit **einer** CVSS-Version pro Engagement und halten Sie fest, mit welcher. Verwenden Sie standardmäßig CVSS v3.1 (die meisten Herstellerhinweise und NVD-Daten veröffentlichen sie noch); verwenden Sie v4.0 nur, wenn das ganze Engagement v4.0 verwendet. Mischen Sie niemals Versionen in einem Register, weil derselbe Vektor unterschiedliche Zahlen ergibt. Regeln:

- Halten Sie den **Vektor-String** und `cvss_version` fest; der Wert wird mit dem offiziellen FIRST-Rechner (oder Code, der ihn nachbildet) aus dem Vektor berechnet, nie von Hand eingetippt oder aus einem Schweregradwort geraten.
- Wenn es für die CVE einen Vektor des Herstellers oder der NVD gibt, verwenden Sie ihn und nennen Sie die Quelle. Andernfalls schreiben Sie Ihren eigenen Vektor und erklären jede Metrik, bei der Sie unsicher sind.
- Wenn Sie keinen Vektor bilden können (z. B. bei einer Konfigurations- oder Prozesslücke), schreiben Sie `cvss: n/a (not scored)` und `cvss_version: n/a` und bewerten den Befund mit den Definitionen aus Schritt 3. Setzen Sie nicht standardmäßig 5.0 ein.

Der Basiswert ergibt ein vertretbares Ausgangsband:

| CVSS-Basiswert | Ausgangsband |
|---|---|
| 9.0–10.0 | Critical |
| 7.0–8.9 | High |
| 4.0–6.9 | Medium |
| 0.1–3.9 | Low |

**2. An den geschäftlichen Kontext anpassen** (ein Band nach oben oder unten, im Befund begründen):

- **Erreichbarkeit** – aus dem Internet erreichbar oder für alle Mitarbeitenden erreichbar → hoch; isoliert in einem segmentierten Management-VLAN, das nur wenige erreichen → runter.
- **Sensibilität von Daten / Funktion** – betrifft personenbezogene Daten, Finanzsysteme, maßgebliche Grundbuch- oder Registerdaten oder ein System von nationaler Bedeutung → hoch.
- **Aktuelle Ausnutzbarkeit** – ein öffentlicher Exploit existiert, keine Authentifizierung nötig, sie steht im CISA-Katalog Known Exploited Vulnerabilities (KEV) oder ihre EPSS-Wahrscheinlichkeit ist hoch → hoch. Halten Sie den KEV-Status, den EPSS-Wert bzw. das Perzentil und das Datum des Datenstands fest (siehe `threat-intel-and-vuln-prioritisation`); Threat Intelligence veraltet.
- **Ausgleichende Kontrollen** – wirksam abgemildert durch Segmentierung, MFA, WAF, Zero-Trust-Vermittlung über Zscaler, EDR oder eine Überwachung, die es erkennen würde → runter (nennen Sie die Kontrolle und wie Sie geprüft haben, dass sie tatsächlich greift).
- **Verkettung von Angriffspfaden** – ein Medium-Befund, der der Dreh- und Angelpunkt eines kritischen Angriffspfads ist, wird mit dem Schweregrad des Pfads gemeldet, mit Querverweis.

**3. Plausibilitätsprüfung anhand der Definitionen:**

- **Critical** – trivial ausnutzbar, hohe Auswirkung, führt wahrscheinlich zur Übernahme von Domäne, Tenant oder Daten; sofort beheben (Notfall-Change).
- **High** – ernst, mit mäßigem Aufwand oder unter Bedingungen ausnutzbar; in Tagen beheben.
- **Medium** – echte Schwäche, braucht eine Kette oder Bedingungen; in Wochen beheben.
- **Low** – geringfügig / gestaffelte Abwehr / Härtung; bei Gelegenheit beheben.
- **Info** – kein direktes Risiko; zur Kenntnis vermerkt.

**4. Die Reaktion mit einer Logik im Stil von SSVC festlegen** (bei Befunden mit CVE): Kombinieren Sie den Ausnutzungsstatus (aktiv / PoC / keiner), die Erreichbarkeit und die Auswirkung auf den Auftrag zu einer `ssvc_decision` mit **Act**, **Attend**, **Track\*** oder **Track** (schreiben Sie `not assessed`, wenn Sie keine getroffen haben). Die Entscheidung bestimmt den Zeitplan der Behebung; das Schweregradband bestimmt die Rangfolge. Ältere Befunde mit dem Schlüssel `ssvc` werden von `build-report.ps1` weiterhin gelesen (älterer Alias); schreiben Sie in neuen Befunden `ssvc_decision`.

Jeder endgültige Schweregrad, der vom CVSS-Ausgangsband abweicht, braucht eine schriftliche Begründung, die den geschäftlichen Kontextfaktor nennt, der ihn verschoben hat. Schreiben Sie sie in `severity_rationale` (eine Zeile); der Bericht zeigt sie neben dem Risikokontext an.

## Schema für Befunde (eine Datei pro Befund in `engagement/findings/`)

Das ist derselbe Vertrag wie `tools/templates/finding.template.md`, das `tools/ConvertTo-Findings.ps1` schreibt und `tools/build-report.ps1` darstellt. Verwenden Sie genau diese Schlüsselnamen; ein Schlüssel, den der Bericht nicht kennt, wird nicht dargestellt. Jeder Wert bleibt in einer Zeile.

```
id:            F-0001
title:         (short, specific — "Domain admins reused for service accounts")
severity:      Critical | High | Medium | Low | Info
severity_rationale: one line on why this severity (CVSS base, exposure, KEV/EPSS, SSVC decision, compensating controls)
cvss:          score + vector with version prefix (e.g. 8.8  (CVSS:3.1/AV:N/...) or 9.3  (CVSS:4.0/AV:N/...)), or "n/a (not scored)" — never guess a score from severity
cvss_version:  3.1 | 4.0 | n/a   (one version for the whole engagement)
cve:           CVE IDs, comma-separated (e.g. CVE-2024-3400), or "n/a (no CVE)"
workstream:    network | identity | cloud | wifi | exposure | patch | appsec | detection | host | database | ai | crypto | validation
assets:        (hosts / accounts / tenants affected — masked as needed)
status:        candidate | validated | confirmed | false-positive | risk-accepted | informational
check_id:      stable check identifier (with asset_key, the de-duplication and retest key)
asset_key:     the one asset this finding is about
kev:           yes | no + KEV catalog snapshot date (e.g. "yes (CISA KEV, added 2026-05-01; snapshot 2026-10-30)", "no (snapshot 2026-10-30)"), "not checked", or "n/a (no CVE)"
epss:          probability / percentile + snapshot date and source (e.g. "0.42 / 97th pct (FIRST.org, 2026-10-30)"), or "not checked"
ssvc_decision: Act | Attend | Track* | Track | not assessed   (the legacy key "ssvc" is still read by build-report)
description:   what it is
evidence:      pointer to engagement/evidence/… (sanitized, secrets masked)
attack_path:   how it could be abused, and what it chains with
mitre_attack:  ATT&CK technique IDs
business_impact: what it means for the agency in plain language
remediation:   concrete fix, owner-ready
detection_engineering: telemetry / detection to spot exploitation while fixing
verification_steps: safe, read-only check that confirms the fix
owner:         Platform | Network | Identity | Cloud | Endpoint | AppSec | SOC
effort:        Low | Medium | High
framework_refs: NZISM / PSR / CIS v8 / Essential Eight / NIST CSF (see maturity-benchmark)
confidence:    confirmed (credentialed) | likely (credentialed version) | potential   (CVE, end-of-life and hardening findings)
match_source:  nvd-banner | msrc | osv:<Ecosystem> | nvd-credentialed | endoflife.date | hardening-rules | winrm-patch
related_cves:  other CVE IDs fixed by the same update, comma-separated (the primary stays in cve)
installed_version: version found on the host, or n/a
fixed_version: version or KB that fixes it, "none (no vendor fix yet)", or n/a
kb:            KB number (Windows), or n/a
```

Die Schlüssel und Werte im Schema bleiben auf Englisch; Freitext wie `description`, `business_impact` oder `remediation` dürfen Sie auf Deutsch schreiben.

### Bestätigt oder potenziell (Prüfungen mit Anmeldung)

Wie sicher wir sind, dass eine Schwachstelle existiert, ist etwas anderes als wie schlimm sie ist. Halten Sie beides fest:

- **potential** (potenziell): abgeglichen anhand eines über das Netzwerk gesehenen Versionsbanners (`nvd-banner`). Backports und Hersteller-Patches täuschen Banner oft; behandeln Sie es daher als „möglich“.
- **likely (credentialed version)** (wahrscheinlich, Version mit Anmeldung): Die genau installierte Version wurde mit einer Anmeldung gelesen, aber die Hinweisdaten konnten es nicht sicher sagen.
- **confirmed (credentialed)** (bestätigt, mit Anmeldung): Eine maßgebliche Quelle (Update-Daten von Microsoft, die Pakethinweise der Distribution über OSV, endoflife.date oder eine Härtungsregel) und die installierte Version stimmen überein.

Die Erfassung mit Anmeldung (WinRM oder SSH mit Login) ist **Stufe 2 (Tier 2)**. Sie braucht die unterschriebene Autorisierung, einen SSH-Host-Key, der vor dem ersten Kontakt in der GUI freigegeben wurde, und eine Anmeldung, die die Person nur in der GUI oder in Umgebungsvariablen auf ihrem eigenen Computer eingibt (Linux verwendet SSH-Schlüssel, niemals Passwörter). Bitten Sie die Person niemals im Chat um ein Passwort, einen Schlüssel oder ein Token.

Wenn eine Prüfung mit Anmeldung einen potenziellen Befund bestätigt, führt der Bericht beide zu einem Befund zusammen. Wenn maßgebliche Daten zeigen, dass die Korrektur bereits installiert ist, wird der potenzielle Befund ausgeschlossen und gesondert mit Quelle und Datenstand aufgeführt. Erhöhen Sie den Schweregrad nicht, weil ein Befund bestätigt wurde, und senken Sie ihn nicht, weil er nur potenziell ist: Die Sicherheit ändert die Formulierung und die Dringlichkeit eines erneuten Tests, nicht den CVSS-Vektor.

Eine fehlende Paketkorrektur, für die es **noch keine Korrektur des Herstellers** gibt, bleibt ein Befund (bewerten Sie ihn nach seiner schlimmsten CVE; die Behebung besteht aus Abmilderung und Überwachung).

### Aktualität der Feeds

KEV, EPSS, Update-Daten von Microsoft, OSV-Hinweise und endoflife.date sind Momentaufnahmen. Schreiben Sie immer das Datum des Datenstands in `kev` und `epss` und sagen Sie, wie alt die Daten bei der Erstellung des Berichts waren. Ein KEV-Status aus Daten, die älter als ein paar Tage sind, kann falsch sein: Aktualisieren Sie die Daten, bevor Sie sich auf „no (not in KEV)“ verlassen.

## Regeln

- Halten Sie den Status ehrlich. **candidate** = rohes Werkzeugsignal oder Heuristik, die auf Prüfung durch einen Analysten wartet; **validated** = eine deterministische, nur lesende Beobachtung; **confirmed** = ein Analyst hat es bestätigt und den Weg der Ausnutzung bzw. Beobachtung beschrieben. Die Automatisierung schreibt nur `candidate` oder `validated`; nur ein Analyst schreibt `confirmed`. Stufen Sie einen Befund niemals hoch, um seinen Schweregrad zu erhöhen. Automatische Scanner-Treffer, Heuristiken und alles, was der Nachweis als „unbestätigt“ markiert, beginnen als `candidate`. Synthetische bzw. Demodaten (`synthetic: true`) sind in einem echten Bericht nie ein Befund.
- Jeder Critical- und High-Befund braucht einen Nachweis und eine konkrete, für die verantwortliche Person umsetzbare Behebung – ein Befund, auf den das Team nicht reagieren kann, ist nur ein halber Befund.
- Fassen Sie Doppelte zusammen: Dieselbe Grundursache auf 40 Hosts ist ein Befund mit einer Anzahl Betroffener, nicht 40 Befunde. Führen Sie jedes betroffene Asset auf (oder zählen Sie es mit einem Verweis auf die vollständige Liste), damit die Zusammenfassung nie einen Host vor der Behebung verbirgt.

## Ausführen mit Axoltek

- **GUI:** Die Bewertung erfolgt automatisch während eines Laufs (`gui.btn_run`, „Sicherheitsbewertung starten“; Hilfe-ID `run.controls`). Halten Sie die Schwachstellendaten im Abschnitt `wiz.cw_vuln_title` „Schwachstellendaten auf diesem Computer“ (Hilfe-ID `vulndata`) aktuell. Ergebnisse mit Anmeldung erscheinen unter `wiz.cw_res_title` „Ergebnisse der Prüfungen mit Anmeldung“ (Hilfe-ID `cred.results`). Lesen Sie die bewertete Liste in der Karte `gui.card_deliverables` (Hilfe-ID `deliverables`).
- **CLI** (PowerShell, aus dem Stammverzeichnis des Repositorys, nach `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Rebuild the facts model (adds KEV, EPSS and SSVC to each finding) without rendering HTML
  python -m axoltek.report.cli model ./engagement
  # Compute a CVSS v3.1 score from a vector instead of typing it in
  python -c "from axoltek.report.cvss import calculate_cvss31; print(calculate_cvss31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'))"
  # Record an analyst decision (risk accepted or false positive needs a name)
  python -m axoltek.lifecycle.store set-state ./engagement <fingerprint> risk_accepted --by "<name>" --note "<why>"
  python -m axoltek.lifecycle.store metrics ./engagement
  ```

  Die CVSS-Hilfsfunktion gibt `(base score, severity, impact, exploitability)` aus, zum Beispiel `(9.8, 'Critical', 5.87, 3.89)`.
- **Wo die Ergebnisse landen:** Befunddateien in `findings/` (eine pro Befund), angereicherte Fakten in `report/report-model.json` (`in_cisa_kev`, `epss_score`, `epss_percentile`, `confidence_badge`, `disproved_findings`) sowie Analystenstatus, SLA-Fälligkeiten und Behebungszeiten in `lifecycle/triage.json`.
- **Stufe:** Die Bewertung selbst braucht keine (sie liest nur Dateien). Der Nachweis mit Anmeldung hinter einem *bestätigten* Befund wurde auf Stufe 2 erfasst.
- **Ergebnis prüfen:** Jeder Critical- und High-Befund in `report/report-model.json` hat einen Nachweis und eine Behebung; `kev` und `epss` tragen ein Datum des Datenstands; kein Befund mit `confidence: potential` wird als bestätigt beschrieben; `lifecycle.store metrics` zeigt die erwartete Zahl überfälliger Punkte.

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Starten, Notaus und Neu beginnen |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | Schwachstellendaten auf diesem Computer |
| `help.vulndata.title` | Vulnerability data | Schwachstellendaten |
| `wiz.cw_res_title` | Credentialed results | Ergebnisse der Prüfungen mit Anmeldung |
| `help.cred.results.title` | Credentialed results | Ergebnisse der Prüfungen mit Anmeldung |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
<!-- labels:end -->
