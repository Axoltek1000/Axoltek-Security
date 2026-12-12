<!-- translation: lang=de source=plugins/assessment-tooling/skills/tool-installer/SKILL.md source-sha256=c18f91d172a1 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Werkzeug-Installation (Tool Installer)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

Die Skills dieses Playbooks nennen bestimmte Werkzeuge; dieser Skill bringt sie reproduzierbar auf den Computer der prüfenden Person. Er ist datengesteuert: `tools/tools.json` ist das einzige Inventar, und die Installationsskripte lesen es, sodass Werkzeugliste und Installationslogik nie auseinanderlaufen.

**Installieren Sie Werkzeuge nur auf einem Computer, den der Benutzer kontrolliert und für Bewertungen verwenden darf.** Die Installation von Sicherheitswerkzeugen auf einem Firmengerät kann selbst eine Genehmigung erfordern und EDR-Alarme auslösen: Bestätigen Sie dies vor der Ausführung und bevorzugen Sie einen eigenen Arbeitsplatz für Bewertungen.

## Was automatisch installiert wird und was nicht

- **Automatisch installierbar:** jedes Werkzeug mit der Kennzeichnung `cost: free` (Open Source oder kostenlos), für das eine Paketmethode für das Betriebssystem verfügbar ist.
- **Niemals automatisch installiert:** kommerzielle Werkzeuge oder Freeware mit Nutzungsbedingungen (Nessus, Qualys, Rapid7, Burp Pro, PingCastle, Purple Knight). Das Installationsprogramm gibt stattdessen Hinweise und die URL aus; der Benutzer beschafft diese Werkzeuge selbst unter der passenden Lizenz.

## So führen Sie es aus

Immer **zuerst auflisten, dann Probelauf, dann installieren**, jeweils eine Kategorie nach der anderen.

**Windows (PowerShell):**
```powershell
cd "<repo>/tools"
./install.ps1 -List                       # alles anzeigen
./install.ps1 -Category core -DryRun       # genaue Befehle vorab ansehen
./install.ps1 -Category recon,cloud,identity
./install.ps1 -Category all -DryRun        # den gesamten Satz vorab ansehen
```

**Linux / macOS (bash, benötigt jq):**
```bash
cd "<repo>/tools"
./install.sh --list
./install.sh --category core --dry-run
./install.sh --category recon,cloud,identity
```

Das Installationsprogramm erkennt Paketmanager automatisch (winget/scoop/choco/pipx/PowerShell-Module/go unter Windows; apt/brew/pipx/snap unter Linux/macOS) und wählt den ersten verfügbaren. Ist keiner vorhanden, sagt es dem Benutzer, er solle einen installieren (unter Windows scoop oder chocolatey) und es erneut ausführen; es tut nie stillschweigend nichts.

## Kategorien (entsprechen den Arbeitsbereichen der Bewertung)

`core` (nmap + Grundausstattung) · `recon` · `vuln` · `web` · `cloud` · `container` · `identity` · `wireless` · `cred` · `phishing` · `emulation` · `detection` · `hardening` · `secrets` · `supplychain` · `dfir`. Verwenden Sie `all` für den vollständigen kostenlosen Satz.

Installieren Sie nur die Kategorien, die der Geltungsbereich des Auftrags tatsächlich braucht: Legen Sie keine Werkzeuge zum Knacken von Anmeldedaten oder für Phishing auf einen Computer, der sie nicht verwenden wird.

## Leitplanken

- **Im Zweifel standardmäßig Probelauf.** Zeigen Sie dem Benutzer die Befehle, bevor Sie eine Installation ausführen; Installationen verändern sein System.
- Manche Werkzeuge sind ihrer Natur nach **Tier 2** (Hashcat, Gophish, CALDERA, aircrack-ng); sie zu installieren ist in Ordnung, aber sie gegen die Umgebung *einzusetzen*, bleibt durch das `safety-ruleset` gesperrt und braucht eine Genehmigung.
- Prüfen Sie Paket-IDs und Signaturen bei allem Sensiblen; das Manifest kennzeichnet Einträge, die manuell heruntergeladen werden müssen (BloodHound, Gophish, Velociraptor), mit einem Hinweis: Holen Sie diese aus dem offiziellen Release und prüfen Sie die Signaturen.
- `tools.json` bleibt die maßgebliche Quelle: Um ein Werkzeug hinzuzufügen oder zu korrigieren, bearbeiten Sie das Manifest, nicht die Skripte.
- Nicht festgelegte (unpinned) pip-/pipx-Einträge (und unter Windows PowerShell-Modul-Einträge) werden abgelehnt, es sei denn, der Bediener übergibt `-AllowUnpinned` (`--allow-unpinned` unter Linux/macOS), womit „das neueste Release aus der öffentlichen Registry“ akzeptiert wird. Schlagen Sie das nur vor, wenn der Benutzer diesen Kompromiss versteht.

## Prüfungen mit Anmeldung brauchen keine zusätzlichen Werkzeuge

Die Host-Prüfungen mit Anmeldung (Anmelden an Windows- oder Linux-Computern, um deren Inventar und Einstellungen auszulesen) kommen ohne Agent aus und verwenden Clients, die bereits auf dem Computer der prüfenden Person vorhanden sind, nichts aus `tools.json`:

- **Windows-Ziele:** der integrierte Windows PowerShell-/WinRM-Client.
- **Linux-Ziele:** der OpenSSH-Client des Systems, Version 8.0 oder neuer. Unter Windows stellt ihn die integrierte optionale Funktion `OpenSSH` bereit. Fehlt er, sagt der Assistent für Prüfungen mit Anmeldung das in einfachen Worten und zeigt, wie man ihn hinzufügt.

Installieren Sie niemals ein Passwort-Hilfsprogramm, um „SSH einfacher zu machen“, und bitten Sie den Benutzer niemals, ein Passwort in den Chat zu tippen oder einzufügen. Anmeldedaten gibt der Benutzer nur im GUI-Assistenten ein. Diese Erfassung ist Tier 2 und gehört zu den Skills `credentialed-host-collection` und `safety-ruleset`, nicht zu diesem.

## Mit Axoltek ausführen

**GUI-Weg.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS) und gehen Sie zur Karte **Sicherheitstools** (Label-Schlüssel `gui.card_tools`, Hilfe-ID `tools`).

1. Drücken Sie **Status aktualisieren** (`gui.tools_refresh`), um zu sehen, welche Werkzeuge installiert sind.
2. **Installieren** erscheint nur, wenn dieser Computer das Werkzeug wirklich installieren kann. Die Schaltfläche zeigt den genauen Befehl und Paketmanager und fragt nach, bevor etwas ausgeführt wird.
3. Jedes Werkzeug hat eine **i**-Schaltfläche mit manuellen Schritten für dieses Betriebssystem. Kostenpflichtige Werkzeuge verlinken nur auf ihre offizielle Website.
4. Werkzeuge mit der Kennzeichnung „nur für autorisierte Nutzung“ sind Tier-2-Angriffswerkzeuge. Installieren Sie sie nur für Aufträge, die der Benutzer durchführen darf.

Die Karte **Auditierte Umgebungsprüfung** (`gui.card_preflight`, Hilfe-ID `preflight`) zeigt auf einen Blick, ob die zentrale Werkzeugkette bereit ist.

**CLI.**

| Aufgabe | Befehl |
|---|---|
| Inventar auflisten | `./tools/install.ps1 -List` / `./tools/install.sh --list` |
| Eine Kategorie vorab ansehen | `./tools/install.ps1 -Category core -DryRun` / `./tools/install.sh --category core --dry-run` |
| Ein Werkzeug per ID installieren | `./tools/install.ps1 -Tool nuclei -DryRun`, dann ohne `-DryRun` / `./tools/install.sh --tool nuclei --dry-run` |
| Einen anderen Werkzeugordner verwenden | `-ToolsHome <folder>` / `--tools-home <folder>` (muss außerhalb des Repositorys liegen) |
| apt-/snap-Installationen unter Linux | `--allow-sudo` ergänzen; ohne diesen Schalter wird der Befehl nur als Hinweis ausgegeben |
| Rein lesende Bereitschaftsprüfung | `./tools/check-prereqs.ps1` (ändert nichts) |
| Fehlende kostenlose Werkzeuge während eines geführten Laufs installieren | `./tools/easy-run.ps1 -Tier 1 -AutoInstall` |
| Nach Updates für Werkzeuge und Vorlagen suchen | `./tools/Update-Utilities.ps1 -Check`, dann `-UpdateTemplates` oder `-UpgradeTool <name>` |

Schwachstellendaten (MSRC, OSV, endoflife.date) sind keine Werkzeuginstallation. Sie werden im Schritt „Schritt 5 von 5: Prüfen & ausführen“ des Assistenten für Prüfungen mit Anmeldung oder mit `./tools/Update-Utilities.ps1 -UpdateVulnContent` aktualisiert; siehe den Skill `vulnerability-content-and-correlation`.

**Wo die Ergebnisse landen.** Installationen verändern diesen Computer, nicht den Auftragsordner. Installationen über Paketmanager landen dort, wo der jeweilige Manager sie ablegt. Festgelegte Git-Klone und geprüfte Release-Downloads landen in `~/.axoltek-tools` (Release-Binärdateien in `~/.axoltek-tools/bin`, das die Startprogramme zum `PATH` hinzufügen). Im Repository wird nichts geschrieben.

**Tier.** Installieren ist keine Bewertungsaktion und berührt kein Ziel, hat also keine eigene Tier-Sperre, verändert aber das System des Benutzers: Zeigen Sie immer den Probelauf und holen Sie zuerst ein Ja ein. Ein Tier-2-Werkzeug (Hashcat, Gophish, CALDERA, aircrack-ng) gegen die Umgebung *einzusetzen*, bleibt durch das `safety-ruleset` gesperrt.

**So prüfen Sie das Ergebnis.** Drücken Sie **Status aktualisieren** in der Karte „Sicherheitstools“ (das Werkzeug zeigt „installiert“), oder führen Sie `./tools/install.ps1 -List` oder `./tools/check-prereqs.ps1` erneut aus. Öffnen Sie unter Windows ein neues Terminal, damit ein aktualisierter `PATH` übernommen wird. Im Listen- oder Kategoriemodus enden beide Installationsprogramme mit 1, wenn eine Installation fehlgeschlagen ist. Mit `-Tool` / `--tool` geben sie eine `AXOLTEK_RESULT {json}`-Zeile aus und enden mit 0 (installiert oder Probelauf), 1 (fehlgeschlagen), 2 (manuelle Schritte nötig, nichts installiert) oder 3 (abgelehnt, zum Beispiel keine festgelegte Version). Behandeln Sie jeden Code ungleich null als „nicht installiert“ und sagen Sie dem Benutzer klar, welches Werkzeug betroffen ist und warum, statt zu behaupten, die Einrichtung sei abgeschlossen. Exit 0 aus einem Probelauf bedeutet ebenfalls, dass noch nichts installiert wurde; prüfen Sie das Feld `status` in der Ergebniszeile.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_tools` | Security Tools | Sicherheitstools |
| `help.tools.title` | Security Tools | Sicherheitstools |
| `gui.tools_refresh` | Refresh status | Status aktualisieren |
| `gui.card_preflight` | Audited Environment Pre-Flight | Auditierte Umgebungsprüfung |
| `help.preflight.title` | Environment pre-flight | Umgebungsprüfung vor dem Start |
<!-- labels:end -->
