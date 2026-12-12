<!-- translation: lang=de source=plugins/security-architecture/skills/threat-intel-and-vuln-prioritisation/SKILL.md source-sha256=02a7d90eaa27 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Threat Intelligence und Priorisierung von Schwachstellen (Threat Intel and Vulnerability Prioritisation)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Ein CVSS-Basiswert sagt, wie schlimm eine Schwachstelle theoretisch sein könnte; er sagt nichts darüber, ob jemand sie ausnutzt. Dieser Skill reichert die Befunde der Umgebung mit Threat Intelligence an – Status „bekannt ausgenutzt“ und Ausnutzungswahrscheinlichkeit –, damit die Behörde zuerst das patcht, worauf es ankommt, statt hohen CVSS-Werten nachzujagen, die kein Angreifer anrührt.

**Voraussetzungen:** Die Scope-Prüfung ist bestanden, und Befunde aus `vulnerability-scanning` und `patch-and-eol-review` liegen in `engagement/findings/` vor. Es handelt sich um eine nur lesende Analyse bereits gesammelter Daten (Stufe 1 / Tier 1) nach `safety-ruleset`.

## Die Befunde anreichern

1. **Zuerst CISA KEV.** Alles im Katalog der Known Exploited Vulnerabilities wird aktiv ausgenutzt – behandeln Sie es unabhängig vom CVSS-Wert als vorrangig zu patchen.
2. **EPSS ergänzen.** Das Exploit Prediction Scoring System von FIRST liefert die Wahrscheinlichkeit, dass eine CVE in naher Zukunft ausgenutzt wird; nutzen Sie es, um den langen Rest zu ordnen, der (noch) nicht in KEV steht.
3. **Korrekturdaten der Hersteller vor NVD-Schätzungen.** Wo Hosts mit Anmeldedaten gelesen wurden, verwenden Sie die eigenen Korrekturdaten des Herstellers: Microsoft Security Response Center (MSRC) für Windows, die Distributionshinweise von OSV.dev für Linux-Pakete (niemals NVD für Linux-Pakete: Distributionen portieren Korrekturen zurück, daher liefern NVD-Versionsbereiche Falschmeldungen) und endoflife.date für Produkte, die überhaupt keine Korrekturen mehr erhalten.
4. **Optionaler Austausch von Informationen.** MISP kann IOCs und Informationen aus einer Community aufnehmen und korrelieren, sofern die Behörde an einer Austauschgemeinschaft teilnimmt. Die Werkzeuge hier werden vom Team betrieben und sind Beispiele.

## Abwägen, wie sicher jeder Befund ist

Priorisieren Sie nach der Stärke des Nachweises ebenso wie nach der Ausnutzung. Axoltek kennzeichnet jeden CVE-Befund mit seiner Sicherheit:

- **confirmed (credentialed)** (bestätigt, mit Anmeldedaten): Die installierte Version wurde auf dem Host gelesen, und die Herstellerdaten besagen, dass sie verwundbar ist. Handeln Sie hier zuerst.
- **likely (credentialed version)** (wahrscheinlich, Version mit Anmeldedaten): Die Version wurde auf dem Host gelesen, aber der Abgleich ist weniger genau (zum Beispiel eine Installation pro Benutzer oder eine lose Produktzuordnung).
- **potential (version-based)** (potenziell, versionsbasiert): nur aus einem Netzwerk-Banner geschätzt. Nennen Sie es nie bestätigt. Eine spätere Prüfung mit Anmeldedaten bestätigt es entweder (zu einem Befund zusammengeführt), schließt es aus (im Anhang des Berichts zu ausgeschlossenen Befunden aufgeführt, nicht gelöscht) oder lässt es ungeklärt.

Eine in KEV gelistete CVE, die nur „potenziell“ ist, muss trotzdem dringend *geprüft* werden – aber die Maßnahme lautet „auf dem Host bestätigen“, nicht „dieser Host ist kompromittiert“.

## Nach SSVC-artiger Logik entscheiden

Verbinden Sie drei Achsen zu einer Entscheidung statt zu einer einzigen Zahl:

- **Ausnutzung** – aktiv (KEV) / hoher EPSS-Wert / nicht beobachtet.
- **Exposition** – aus dem Internet erreichbar vs. segmentiert vs. nur intern.
- **Geschäftliche Auswirkung** – Kritikalität des betroffenen Systems und der Daten.

Ordnen Sie die Kombination **sofort handeln / einplanen / zurückstellen** zu. Eine bekannt ausgenutzte Schwachstelle auf einem exponierten kritischen System heißt „sofort handeln“, auch bei mittlerem CVSS; ein Problem mit hohem CVSS auf einem isolierten, wenig wertvollen Host mit EPSS nahe null kann eingeplant oder zurückgestellt werden.

## Befunde festhalten

Schreiben Sie die Anreicherung im Schema von `risk-scoring` zurück nach `engagement/findings/`: Ergänzen Sie bei jedem betroffenen Befund KEV-Status, EPSS-Perzentil, die SSVC-artige Entscheidung und die Begründung, und passen Sie den Schweregrad entsprechend an. Framework-Bezüge: CISA KEV, FIRST EPSS, SSVC, NIST CSF Identify, CIS Control 7 „Continuous Vulnerability Management“. Dieser Skill ergänzt und speist ausdrücklich `risk-scoring` – er ändert Schweregrade und Reihenfolge, er erzeugt keine separate Befundmenge. Legen Sie die Reihenfolge über `engagement-orchestrator` fest.

## Schutzregeln

- Es handelt sich nur um die Analyse vorhandener Befunde (Stufe 1); es wird nichts gescannt, sondiert oder ausgenutzt, um die Ausnutzbarkeit zu bestätigen.
- Threat Intelligence veraltet schnell – halten Sie das Datum des KEV/EPSS-Stands fest, damit eine veraltete Anreicherung nie für aktuell gehalten wird. Informationen, die älter als 7 Tage sind, dürfen nicht als aktuell beschrieben werden.
- Ein öffentlicher Proof of Concept allein erhöht nie die Priorität und verkürzt keine Frist; stützen Sie die Entscheidung auf KEV, EPSS, Exposition und Auswirkung.
- Behandeln Sie die Information, welche Systeme ausgenutzte Schwachstellen tragen, als vertraulich; gehen Sie damit gemäß `safety-ruleset` um und protokollieren Sie den Analyselauf in `activity-log.md`.

## Ausführen mit Axoltek

Das meiste geschieht automatisch: Bei jedem Erstellen des Berichts wird jeder CVE-Befund mit CISA-KEV-Status, EPSS-Wert und einer SSVC-artigen Entscheidung aus dem Offline-Cache (`data/intel-cache/`) angereichert. Ihre Aufgabe ist es, die Daten aktuell zu halten und das Ergebnis ehrlich zu lesen.

**Weg über die GUI.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS).

1. Prüfen Sie die Plakette **INTEL** auf der Karte **„Abwehr KI-gestützter Angreifer“** (`aad.title`, Hilfe-ID `aad`). FRESH = unter 24 Stunden, STALE = bis zu 7 Tage, NOT CURRENT = älter. Wenn sie nicht FRESH zeigt, aktualisieren Sie, bevor Sie sich auf die Rangfolge verlassen.
2. Im Assistenten für Prüfungen mit Anmeldedaten zeigt Schritt 5 **„Vulnerability data on this computer“** (`wiz.cw_vuln_title`, Hilfe-ID `vulndata`). **„Download the latest vulnerability data“** (`wiz.cw_vuln_download`) lädt die öffentlichen Daten von MSRC, OSV und endoflife.date. Es werden nur öffentliche Daten heruntergeladen; über das Netzwerk wird nichts gesendet.
3. Drücken Sie nach einem Download **„Re-check with latest vulnerability data“** (`wiz.cw_rematch_btn`) unter **„Credentialed results“** (Hilfe-ID `cred.results`). Damit wird offline neu abgeglichen, ohne neue Anmeldung.
4. Öffnen Sie den Bericht über **„04 · Ergebnisse & Executive-Hub“** (`gui.card_deliverables`, Hilfe-ID `deliverables`). Befunde zeigen KEV, EPSS, die SSVC-Entscheidung und die Plakette zur Sicherheit.

Für die KEV-Schnellspur und die Feeds behördlicher Sicherheitshinweise gibt es noch keine Schaltfläche in der GUI; verwenden Sie die CLI unten.

**CLI.** Vom Stammverzeichnis des Repositorys ausführen. Setzen Sie vor den Befehlen `python -m axoltek...` in PowerShell `$env:PYTHONPATH='tools'` bzw. in bash `PYTHONPATH=tools`.

| Aufgabe | Befehl |
|---|---|
| KEV, Tor-Exit-Liste und abuse.ch Feodo aktualisieren | `./tools/Update-Utilities.ps1 -UpdateThreatIntel` |
| EPSS und den NVD-Produktindex aktualisieren | `./tools/Update-Utilities.ps1 -UpdateCveFeed` |
| MSRC, OSV und endoflife.date aktualisieren | `./tools/Update-Utilities.ps1 -UpdateVulnContent` oder `python -m axoltek.intel.vuln_content_sync` |
| Aktualität der Schwachstellendaten anzeigen (ohne Netzwerk) | `python -m axoltek.intel.vuln_content_sync --status` |
| Einen Auftrag offline neu abgleichen | `python -m axoltek.intel.host_vuln_match <eng> --rematch` |
| KEV-Notfallliste mit Fristen (offline) | `python -m axoltek.intel.kev_fastlane <eng>`; ergänzen Sie `--delta-only` für CVEs, die seit dem letzten KEV-Snapshot hinzugekommen sind |
| Behördliche Sicherheitshinweise laden und dann mit dem Inventar abgleichen | `python -m axoltek.intel.advisories --update`, danach `python -m axoltek.intel.advisories --engagement <eng>` |
| Bericht mit der neuen Anreicherung neu erstellen | `python -m axoltek.report.cli render <eng>` |

Downloads erfolgen ausdrücklich und brauchen Internetzugang. Abgleich und Berichterstellung laufen offline.

**Wo die Ergebnisse landen.** Feed-Caches: `data/intel-cache/` (nur zur Laufzeit, nie ausgeliefert; Aktualität in `data/intel-cache/manifest.json`). Pro Auftrag: `<eng>/assets/host-vuln-status.json` (Status pro Host und CVE), `<eng>/findings/f-vuln-cred-*.md` (mit Anmeldedaten), `<eng>/findings/f-vuln-*.md` (potenziell, bannerbasiert), `<eng>/findings/f-eol-*.md` (Supportende), `<eng>/intel/kev-emergency.json` und `<eng>/intel/kev-version-checks.json` (Schnellspur), `<eng>/intel/advisory-matches.json` (Sicherheitshinweise). Die angereicherte Ansicht liegt in `<eng>/report/`.

**Stufe.** Stufe 1. Das Herunterladen öffentlicher Feeds berührt kein Ziel; jeder Abgleich erfolgt lokal.

**So prüfen Sie das Ergebnis.** `vuln_content_sync --status` und die Plakette INTEL zeigen das Alter jedes Feeds. Die Schnellspur gibt `KEV emergency items: N` aus; jeder Eintrag hat eine Frist in Stunden (standardmäßig 24 h für KEV mit Ransomware-Bezug, 48 h für aus dem Internet erreichbare Assets, 7 Tage für interne). Prüfen Sie im Bericht, dass in KEV gelistete Befunde die KEV-Markierung tragen und „potenzielle“ Befunde nicht als bestätigt beschrieben werden. Fehlt ein Feed, sagen Sie, dass die zugehörige Prüfung nicht bewertet wurde.

---

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `aad.title` | AI-Adversary Defence | Abwehr KI-gestützter Angreifer |
| `help.aad.title` | AI-Adversary Defence | Abwehr KI-gestützter Angreifer |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | Schwachstellendaten auf diesem Computer |
| `help.vulndata.title` | Vulnerability data | Schwachstellendaten |
| `wiz.cw_vuln_download` | Download the latest vulnerability data | Neueste Schwachstellendaten herunterladen |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | Mit den neuesten Schwachstellendaten erneut prüfen |
| `help.cred.results.title` | Credentialed results | Ergebnisse der Prüfungen mit Anmeldung |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
<!-- labels:end -->
