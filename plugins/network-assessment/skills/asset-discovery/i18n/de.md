<!-- translation: lang=de source=plugins/network-assessment/skills/asset-discovery/SKILL.md source-sha256=4ef245af7427 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Asset-Erkennung

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Wo eine GUI-Beschriftung hier nur über ihren Schlüssel genannt wird, steht der genaue Text in der Tabelle „GUI-Beschriftungen“ am Ende.

Was Sie nicht kennen, können Sie weder bewerten noch patchen noch schützen. Die Erkennung schafft die verlässliche Grundlage — jeden Host, jeden Dienst und jede offene Schnittstelle —, auf der alle späteren Skills aufbauen. Ein Inventar, das unbemerkt ein Subnetz oder ein vergessenes Gerät auslässt, führt zu einer Bewertung, die überzeugt klingt und trotzdem falsch ist.

**Voraussetzungen:** Die Umfangsprüfung ist bestanden, die Bereiche und Cloud-Konten im Umfang stehen in `engagement/scope.md`, und Sie arbeiten nach dem `safety-ruleset` (passives Inventar und aktive Erkennung mit sicherer Rate sind Tier 1; alles Eingreifende ist Tier 2).

## Passiv beginnen — die maßgeblichen Quellen abgleichen

1. **Zuerst die maßgeblichen Datenbestände abrufen.** DHCP-Leases, interne DNS-Zonen, Computerobjekte im Active Directory und die CMDB liefern die Liste dessen, was „vorhanden sein sollte“, ohne einen einzigen Host zu berühren.
2. **Die Cloud-Inventare ergänzen.** AWS Config / Resource Explorer, Azure Resource Graph, GCP Asset Inventory sowie alle SaaS- und Container-Registries. Cloud-Assets weichen am ehesten von der lokalen CMDB ab.
3. **Abgleichen, keiner einzelnen Quelle trauen.** Jede Quelle irrt in eine andere Richtung — DHCP zeigt kurzlebige Geräte, die CMDB zeigt bereits stillgelegte. Die Lücken zwischen den Quellen sind selbst Befunde.

## Dann aktive Erkennung — prüfen, was wirklich vorhanden ist

1. **Host-Erkennung mit genehmigter Rate.** Durchsuchen Sie die Bereiche im Umfang nach aktiven Hosts (ICMP-, ARP-, TCP/UDP-Abfragen). Halten Sie die maximale Intensität und die Änderungssperren aus der Umfangsdatei ein.
2. **Port- und Dienstscan.** Ermitteln Sie offene TCP/UDP-Ports und die lauschenden Dienste. Werkzeuge (vom Team ausgeführt, beispielhaft): `nmap` für sorgfältige Dienst-/Versionserkennung, `masscan` für breite, wenig detaillierte Durchläufe mit gedrosselter Rate.
3. **Betriebssystem- und Dienstversionen erkennen.** Erfassen Sie Produkt, Version und Banner. Diese Daten gehen direkt an `vulnerability-scanning` und `patch-and-eol-review`, daher ist Genauigkeit wichtiger als Geschwindigkeit.
4. **Nicht verwaltete Geräte aufspüren.** Jeder aktive Host, der in AD/CMDB/Cloud-Inventar fehlt, ist ein möglicher nicht autorisierter, Schatten-IT- oder vergessener Host — markieren Sie ihn. Genau dort verbirgt sich die echte Gefährdung.

## Das Inventar aufbauen

Schreiben Sie das zusammengeführte Inventar nach `engagement/assets/`: Host, erkannte Adressen (maskiert wie im Umfang verlangt), offene Dienste und Versionen, Betriebssystem-Erkennung, in welcher maßgeblichen Quelle bzw. welchen Quellen er auftauchte, und eine Markierung verwaltet/nicht verwaltet/unbekannt. Dokumentieren Sie die Abdeckung ehrlich — welche Bereiche erreichbar waren, welche nicht und warum.

## Befunde erfassen

Schreiben Sie jeden Befund nach `engagement/findings/` im Schema von `risk-scoring`: was, wo (maskierte Anzahlen), Nachweis (welche Quellen sich widersprachen, Scan-Details), geschäftliche Auswirkung, Behebung (unter Verwaltung bringen, stilllegen oder dokumentieren) und Bezüge zu Rahmenwerken (CIS Control 1 „Inventory of Enterprise Assets“ und Control 2 „Inventory of Software Assets“, NZISM-Asset-Management, NIST CSF Identify). Geben Sie Versions- und EOL-Details an `vulnerability-scanning` und `patch-and-eol-review` weiter, nicht verwaltete Netz-Zugangspunkte an `internal-network-pentest`. Stimmen Sie den Umfang über `engagement-orchestrator` ab.

## Schutzregeln

- Halten Sie bei der aktiven Erkennung die genehmigte Rate ein; nehmen Sie sofort Tempo heraus, wenn ein empfindlicher Host oder eine Leitung Probleme bekommt. Empfindliche/OT-Segmente werden nur schonend und nur mit Genehmigung gescannt (Tier 2).
- Passive Erfassung berührt nur Systeme, die Sie abfragen dürfen; greifen Sie nicht über die Konten oder Bereiche im Umfang hinaus.
- Protokollieren Sie jeden aktiven Durchlauf in `activity-log.md` mit Uhrzeit, Bereich und Rate, damit jede Auswirkung nachvollziehbar ist.
- Melden Sie Abdeckungslücken als Lücken — stellen Sie ein unvollständiges Inventar niemals als vollständig dar.

## Mit Axoltek ausführen

**GUI-Weg.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS).

1. **01 · Geltungsbereich & Auftrag** (Label-Schlüssel `gui.card_scope`, Hilfe-ID `scope`): Geben Sie die Bereiche im Umfang ein und wenden Sie die Autorisierung an. Axoltek erweitert den Umfang niemals von sich aus. Aktive Hosts, die außerhalb des Umfangs gefunden werden, erscheinen unter **AUSSTEHENDE UMFANGSVORSCHLÄGE** (`gui.proposals_title`, Hilfe-ID `scope.proposals`) und werden erst gescannt, wenn eine Person sie annimmt.
2. Wählen Sie ein **Scan-Geschwindigkeitsprofil** (`gui.lbl_scan_profile`, Hilfe-ID `ai.profile`): Quick, Standard (Voreinstellung) oder Deep. Deep liefert die vollständigsten Dienst- und Versionsdetails.
3. Klicken Sie auf **Sicherheitsbewertung starten** (`gui.btn_run`, Hilfe-ID `run.controls`). Der Notaus in derselben Zeile hält jeden Scan an.
4. **Tieferes Inventar (optional, Tier 2).** Die Karte für angemeldete Prüfungen (`wiz.cw_title`, Hilfe-ID `cred.wizard`) meldet sich an Windows- und Linux-Hosts an, die der Eigentümer schriftlich genehmigt hat, und liest installierte Software und Sicherheitseinstellungen aus. Sie wird nur dann als nützlich angezeigt, wenn die Umgebung sie braucht: Ein Heimnetz ohne Domäne bekommt stattdessen einen einfachen Hinweis. Siehe `credentialed-host-collection`.

**CLI.** Führen Sie die Befehle im Stammverzeichnis des Repositorys aus; `python -m`-Module laufen aus dem Ordner `tools`.

| Aufgabe | Befehl |
|---|---|
| Geführter Tier-1-Lauf (Erkennung, Dienstscan, Befunde, Bericht) | `./tools/easy-run.ps1 -Tier 1 -ScanProfile Standard` |
| Vorschau ohne Scan | `./tools/easy-run.ps1 -Tier 1 -PlanOnly` |
| Runner direkt | `./tools/runner/run-engagement.ps1 -ScopePath engagement/scope.json -EngagementDir engagement -Execute` |
| Ein abgesicherter Befehl | `./tools/runner/Invoke-SafeScan.ps1 -Tool nmap -Target <ip> -ToolArgs @('-sV','-T3') -ScopePath engagement/scope.json -EngagementDir engagement` |
| Über Umfangsvorschläge entscheiden | `./tools/Resolve-ScopeProposal.ps1` |
| Umgebung einordnen (offline) | `python -m axoltek.discovery.environment_profile ../engagement` |
| Router, Drucker, Kameras, NAS erkennen (offline) | `python -m axoltek.patch.device_fingerprint ../engagement` (optional `--oui <file>`) |

**Wo die Ergebnisse landen (Auftragsordner).**

- `assets/inventory.json`: das vereinheitlichte Host- und Dienstinventar, das jeder spätere Schritt liest.
- `assets/environment-profile.json`: Heimnetz, Domäne, Cloud oder hybrid, und warum.
- `assets/software-inventory.json` und `assets/host-config.json`: nur nach einem Lauf mit Anmeldung; Einträge aus WinRM und SSH werden über die IP-Adresse zusammengeführt.
- `evidence/`: rohe Scannerausgabe (zum Beispiel nmap-XML) und `evidence/evidence-manifest.jsonl`.
- `scope-proposals.json`, `activity-log.md` und `findings/F-DEV-*.md` für Netzwerkgeräte.

**Tier.** Passives Inventar und Erkennung mit sicherer Rate sind Tier 1. Die Anmeldung an Hosts (angemeldete Erfassung) ist Tier 2 und braucht einen schriftlichen Autorisierungsnachweis in `scope.json`. Bitten Sie den Benutzer niemals, ein Passwort, einen Schlüssel oder eine Passphrase in den Chat einzugeben: Der GUI-Assistent nimmt Anmeldedaten nur für einen einzigen Lauf entgegen und speichert sie nie.

**So prüfen Sie das Ergebnis.** Öffnen Sie `assets/inventory.json` und vergleichen Sie die Anzahl der Hosts mit den maßgeblichen Quellen. Lesen Sie in `activity-log.md` jeden Durchlauf nach (Uhrzeit, Bereich, Rate). Der Bericht listet Abdeckungslücken auf; ein nicht erreichbarer Bereich muss als Lücke erscheinen, niemals als „sauber“.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Geltungsbereich & Auftrag |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Geltungsbereich & Auftrag |
| `gui.proposals_title` | PENDING SCOPE PROPOSALS | AUSSTEHENDE UMFANGSVORSCHLÄGE |
| `help.scope.proposals.title` | Pending Scope Proposals | Ausstehende Vorschläge zum Geltungsbereich |
| `gui.lbl_scan_profile` | Scan Speed Profile | Scan-Geschwindigkeitsprofil |
| `help.ai.profile.title` | Scan Speed Profile | Scan-Geschwindigkeitsprofil |
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Starten, Notaus und Neu beginnen |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Ihre Computer von innen prüfen (Prüfungen mit Anmeldung) |
| `help.cred.wizard.title` | Look inside your computers | Ihre Computer von innen prüfen |
<!-- labels:end -->
