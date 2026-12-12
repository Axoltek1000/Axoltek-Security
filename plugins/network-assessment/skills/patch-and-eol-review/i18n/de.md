<!-- translation: lang=de source=plugins/network-assessment/skills/patch-and-eol-review/SKILL.md source-sha256=ee3b94141c51 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Patch- und EOL-Prüfung

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Wo eine GUI-Beschriftung hier nur über ihren Schlüssel genannt wird, steht der genaue Text in der Tabelle „GUI-Beschriftungen“ am Ende.

Nicht gepatchte und nicht mehr unterstützte Systeme sind die zuverlässigste ausgenutzte Schwäche in jeder Umgebung — nicht weil sie raffiniert sind, sondern weil sie überall vorkommen und leicht zu finden sind. Dieser Skill macht aus den rohen Versionsdaten ein klares Bild: was im Rückstand ist, was gar nicht mehr behoben werden kann und was zuerst behoben werden sollte.

**Voraussetzungen:** Die Umfangsprüfung ist bestanden, die Ziele stehen in `engagement/scope.md`, Ergebnisse authentifizierter Scans und das Inventar aus `asset-discovery` liegen vor, und Sie arbeiten nach dem `safety-ruleset` (diese Prüfung ist Tier 1, eine rein lesende Analyse).

## Das Bild des Patchstands aufbauen

1. **Mit Daten aus angemeldeter Erfassung beginnen.** Authentifizierte Scans aus `vulnerability-scanning` und das Inventar aus `asset-discovery` liefern die tatsächlich installierten Versionen und Patchstände — weit zuverlässiger als Vermutungen aus der Ferne.
2. **Aktuell und installiert gegenüberstellen.** Vergleichen Sie für jedes Betriebssystem und jede wichtige Anwendung die installierte Version bzw. den Patchstand mit der aktuell unterstützten Basis. Gruppieren Sie nach Grundursache: „Kumulatives Update dieses Monats fehlt auf 60 Hosts“ ist ein Befund mit einer Anzahl Betroffener.

## End-of-Life und nicht unterstützte Systeme erkennen

- **Betriebssysteme, Software, Firmware und Geräte.** Markieren Sie alles, was das End-of-Life oder End-of-Support des Herstellers überschritten hat — es erhält keine Sicherheitsupdates mehr, also wird kein Patch seine künftigen Schwachstellen je schließen. Beziehen Sie Netzwerkgeräte, Hypervisoren und eingebettete/OT-Geräte ein, die leicht vergessen werden.
- **EOL von bloßem Rückstand unterscheiden.** Ein System im Rückstand, das noch unterstützt wird, kann gepatcht werden; ein EOL-System muss ersetzt, isoliert oder per dokumentierter Risikoakzeptanz behandelt werden. Die Behebung ist eine andere, daher muss der Befund sagen, welcher Fall vorliegt.

## Verzögerung messen und priorisieren

- **Patch-Verzögerung gegenüber dem SLA.** Messen Sie die Zeit bis zum Patch gegen das SLA der Organisation und die Fristen der Essential Eight. Eine systematische Verzögerung ist ein Prozessbefund, getrennt von jedem einzelnen fehlenden Patch.
- **Nach Erreichbarkeit und KEV priorisieren.** Ordnen Sie nach tatsächlicher Erreichbarkeit (aus dem Internet erreichbar oder abgeschottet) und danach, ob der fehlende Patch eine CVE aus CISA KEV bzw. eine aktiv ausgenutzte CVE behebt — nicht nur nach CVSS. Eine ausgenutzte Lücke auf einem erreichbaren EOL-System steht ganz oben auf der Liste.

## Bestätigt oder potenziell, und wie aktuell die Daten sind

- **Sagen Sie, wie sicher jedes Ergebnis ist.** Eine aus einem Netzwerkbanner gelesene Version ist `potential`: Der Dienst kann durch einen Backport gepatcht sein, den das Banner nicht zeigt. Eine durch Anmeldung am Host gelesene Version ist `likely (credentialed version)` oder `confirmed (credentialed)`. Berichten Sie sie genau so; stellen Sie einen potenziellen Treffer niemals als bestätigten fehlenden Patch dar.
- **Ergebnisse mit Anmeldung ersetzen frühere Vermutungen.** Findet eine Prüfung mit Anmeldung dieselbe CVE auf demselben Host, wird der potenzielle Befund damit zusammengeführt. Zeigen die Herstellerdaten, dass der Fix installiert ist, wird der potenzielle Befund entfernt und unter „Durch Prüfung mit Anmeldung ausgeschlossen“ aufgeführt. Hosts, an denen keine Anmeldung möglich war, behalten ihre potenziellen Befunde mit einem Vermerk, warum.
- **EOL braucht Versionen aus angemeldeter Erfassung.** Axoltek erstellt End-of-Life-Befunde nur für Hosts, an denen es sich angemeldet hat (auf Basis der Daten von endoflife.date). Nicht authentifizierte Hosts werden nie als EOL markiert.
- **Zuerst die Aktualität der Daten prüfen.** Aussagen zu Patches und EOL sind nur so aktuell wie die heruntergeladenen Schwachstellendaten (MSRC für Windows, OSV für Linux-Distributionen, endoflife.date). Fehlen die Daten oder sind sie alt, sagen Sie das im Bericht, statt zu behaupten, die Umgebung sei aktuell.

## Befunde erfassen

Schreiben Sie jeden Befund nach `engagement/findings/` im Schema von `risk-scoring`: was, wo (maskierte Anzahl Betroffener), Nachweis (Scan-Referenz, Version, EOL-Datum), geschäftliche Auswirkung, Behebung (konkretes Update, Upgrade-Pfad, Ersatz oder Isolierung) und Bezüge zu Rahmenwerken (Reifegrad der Essential Eight „Patch Operating Systems“ und „Patch Applications“, CIS Control 7 „Continuous Vulnerability Management“, NZISM-Patching, NIST CSF Identify und Protect). Übernehmen Sie die Eingaben aus `asset-discovery` und `vulnerability-scanning`; bewerten Sie über `risk-scoring`; legen Sie die Reihenfolge über `engagement-orchestrator` fest.

## Schutzregeln

- Diese Prüfung ist eine rein lesende Analyse bereits gesammelter Daten (Tier 1); sie patcht, ändert oder startet nichts neu. Die Behebung läuft über den Änderungsprozess der Organisation.
- Verlassen Sie sich bei EOL-Aussagen nicht allein auf Versionsbanner aus der Ferne, wenn Daten aus angemeldeter Erfassung vorliegen — bestätigen Sie, bevor Sie ein System für nicht mehr unterstützt erklären.
- Behandeln Sie EOL- und Patchlücken-Details (die konkrete schwache Hosts nennen) nach dem `safety-ruleset`; protokollieren Sie den Analyselauf in `activity-log.md`.

## Mit Axoltek ausführen

**GUI-Weg.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS).

1. **Dieser Computer.** Klicken Sie in **Patch- und Update-Status** (Label-Schlüssel `gui.patch_title`, Hilfe-ID `patch`) auf **Meinen Patch-Status jetzt prüfen** (`gui.patch_check`). Das liest den eigenen Patchstand dieses Computers und wartende Updates. Rein lesend, es wird nichts installiert.
2. **Andere Computer (Tier 2).** Verwenden Sie die Karte für angemeldete Prüfungen (`wiz.cw_title`, Hilfe-ID `cred.wizard`); siehe `credentialed-host-collection`. Windows-Hosts liefern ihren Build, das letzte Update und wartende Updates; Linux-Hosts liefern Paketversionen.
3. **Schwachstellendaten.** In Schritt 5 dieses Assistenten zeigt die Karte zu den Schwachstellendaten auf diesem Computer (`wiz.cw_vuln_title`, Hilfe-ID `vulndata`), wie alt die Daten von MSRC, OSV und endoflife.date sind. Die Download-Schaltfläche (`wiz.cw_vuln_download`) aktualisiert sie; die Schaltfläche zum erneuten Prüfen (`wiz.cw_vuln_refresh`) liest den Status neu ein. Siehe `vulnerability-content-and-correlation`.
4. **Erneut prüfen, ohne Hosts zu kontaktieren.** Unter den Ergebnissen der angemeldeten Prüfungen (`wiz.cw_res_title`, Hilfe-ID `cred.results`) führt die Schaltfläche für die erneute Prüfung mit den neuesten Schwachstellendaten (`wiz.cw_rematch_btn`) den Offline-Abgleich und den Bericht erneut aus.

**CLI.** Führen Sie die Befehle im Stammverzeichnis des Repositorys aus; `python -m`-Module laufen aus dem Ordner `tools`.

| Aufgabe | Befehl |
|---|---|
| Patchstand dieses Computers | `python -m axoltek.patch.os_patch --engagement ../engagement` (optional `--now YYYY-MM-DD`) |
| Schwachstellendaten herunterladen (Netzwerk, nur öffentliche Feeds) | `./tools/Update-Utilities.ps1 -UpdateVulnContent` |
| Aktualität der Daten anzeigen (ohne Netzwerk) | `python -m axoltek.intel.vuln_content_sync --status` |
| End-of-Life-Prüfung (offline) | `python -m axoltek.intel.eol ../engagement` (mit `--sync` werden zuerst die Daten von endoflife.date heruntergeladen) |
| Alle Offline-Abgleiche und den Bericht erneut ausführen | `./tools/runner/run-engagement.ps1 -ScopePath engagement/scope.json -EngagementDir engagement -RematchOnly` |

**Wo die Ergebnisse landen (Auftragsordner).**

- `assets/patch-posture.json` und `findings/F-PATCH-*.md`: dieser Computer.
- `assets/remote-patch-results.json` und `findings/f-patch-remote-*.md`: über WinRM erreichte Windows-Hosts (Prüf-IDs `credentialed-os-patch-age`, `credentialed-pending-updates`).
- `findings/f-eol-*.md`: Ende des Herstellersupports (Prüf-ID `credentialed-eol`).
- `assets/host-vuln-status.json` und `findings/f-vuln-cred-*.md`: fehlende Fixes pro Host.
- Die heruntergeladenen Daten selbst bleiben in `data/intel-cache/` auf diesem Computer, außerhalb des Engagements, und werden nie weitergegeben.

**Tier.** Das Lesen dieses Computers und die Analyse gesammelter Daten sind Tier 1. Die Anmeldung an anderen Hosts ist Tier 2 mit einem schriftlichen Autorisierungsnachweis. Bitten Sie den Benutzer niemals, ein Passwort oder einen Schlüssel in den Chat einzugeben; die GUI nimmt Anmeldedaten nur für einen einzigen Lauf entgegen.

**So prüfen Sie das Ergebnis.** Jeder Befund hat eine Zeile `confidence`: Prüfen Sie, dass potenzielle Befunde nicht als bestätigt beschrieben werden. Führen Sie `python -m axoltek.intel.vuln_content_sync --status` aus und nennen Sie die `as_of`-Daten im Bericht. Die Liste „Durch Prüfung mit Anmeldung ausgeschlossen“ im Bericht erklärt jeden potenziellen Befund, der verschwunden ist.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.patch_title` | Patch & Update Status | Patch- und Update-Status |
| `help.patch.title` | Patch & Update Status | Patch- und Update-Status |
| `gui.patch_check` | Check my patch status now | Meinen Patch-Status jetzt prüfen |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Ihre Computer von innen prüfen (Prüfungen mit Anmeldung) |
| `help.cred.wizard.title` | Look inside your computers | Ihre Computer von innen prüfen |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | Schwachstellendaten auf diesem Computer |
| `help.vulndata.title` | Vulnerability data | Schwachstellendaten |
| `wiz.cw_vuln_download` | Download the latest vulnerability data | Neueste Schwachstellendaten herunterladen |
| `wiz.cw_vuln_refresh` | Check again | Erneut prüfen |
| `wiz.cw_res_title` | Credentialed results | Ergebnisse der Prüfungen mit Anmeldung |
| `help.cred.results.title` | Credentialed results | Ergebnisse der Prüfungen mit Anmeldung |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | Mit den neuesten Schwachstellendaten erneut prüfen |
<!-- labels:end -->
