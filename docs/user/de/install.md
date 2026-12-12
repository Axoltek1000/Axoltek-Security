<!-- translation: lang=de source=INSTALL.md source-sha256=94ba05be0626 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Installation

Zwei Dinge werden „installiert“: die **Playbook-Skills** (in Claude Code) und die
**Bewertungswerkzeuge** (auf dem Computer des Betreibers). Sie können das eine ohne das andere
verwenden, aber zusammen ergeben sie den vollen Funktionsumfang.

## Normale Nutzung: Installationsprogramm und App

Installieren Sie Axoltek mit seinem Installationsprogramm, oder doppelklicken Sie im Axoltek-Ordner auf `easy-gui.bat` (Windows) bzw. starten Sie `./easy-gui.sh` (macOS, Linux). In der App installiert die Karte **Sicherheitstools** Scanwerkzeuge mit **Installieren** und zeigt die Schritte für jedes Werkzeug unter seiner Schaltfläche **i**; Schritt 5 des Assistenten für Prüfungen mit Anmeldung lädt die Schwachstellendaten herunter. Die Abschnitte unten mit der Kennzeichnung „Erweitert“ beschreiben Installation und Prüfung über eine Konsole.

Der Krisenraum, die neun Warnprüfungen und die eigene Sicherheitsprüfung von Axoltek brauchen nichts
zusätzlich: Sie sind Teil der App (Reiter **Abwehrkonsole**). Der optionale **KI-Helfer** braucht einen lokalen
Modellserver (Ollama) und ein Modell; die Karte **KI-Helfer** der App zeigt die Modellgröße, die zu diesem
Computer und Ihrer KI-Richtlinie passt, und installiert es nach Ihrer Bestätigung. Ohne Modell funktioniert alles
weiter mit den eingebauten Texten in einfacher Sprache. Ein Telefon oder Tablet tritt dem Krisenraum über dasselbe
lokale Netzwerk und den Warndienst bei (siehe [Warndienst und Freigaben per Telefon](../../GUIDE.md#alert-service-and-phone-approvals) im ausführlichen Handbuch); auf dem Telefon
wird keine App installiert.

## Erweitert: Voraussetzungen <!-- advanced -->

- **Claude Code** (CLI, Desktop oder IDE), um die Skills zu verwenden.
- **Windows PowerShell 5.1+** (7+ empfohlen) — die primäre Shell der Skripts.
  Unter Linux/macOS können Sie die `.sh`-Entsprechungen verwenden (benötigen `jq`). Wenn Windows
  „running scripts is disabled on this system“ meldet, führen Sie einmal
  `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` aus (oder starten Sie ein Skript mit
  `powershell -ExecutionPolicy Bypass -File <script>`), und wenden Sie `Unblock-File` auf die
  Skripts an, wenn das Repository aus einem heruntergeladenen ZIP stammt.
- **Python 3.11+** (getestet mit 3.11, 3.12 und 3.13) für die Web-GUI (`easy-gui`) und die
  Berichts-Engine. Der GUI-Starter läuft ab Python 3.8+, aber die Berichts-Engine ist unterhalb von
  3.11 nicht getestet. Unter Windows installieren Sie Python von
  python.org oder mit `winget install Python.Python.3.12`; der Alias-Platzhalter `python` aus dem
  Microsoft Store reicht nicht aus.
- Ein **Paketmanager** für die automatische Installation von Werkzeugen: winget (Win11), scoop oder
  chocolatey; pip/git für einige Werkzeuge.
- **Python-Pakete** für die Berichts-Engine und die Vertrauens- und Intel-Bereiche der GUI (jinja2,
  jsonschema, cryptography; per Hash festgelegt). Installieren Sie sie einmalig, idealerweise in
  einer virtuellen Umgebung:

  ```powershell
  py -3.12 -m venv .venv            # optional; macOS/Linux: python3 -m venv .venv
  .venv\Scripts\Activate.ps1        # macOS/Linux: source .venv/bin/activate
  python -m pip install --require-hashes -r tools/axoltek/requirements.txt
  ```

  Die Starter (`easy-gui`, `check-prereqs`) verwenden das Python der aktivierten virtuellen
  Umgebung, wenn eine aktiv ist, sodass die GUI mit dem Interpreter läuft, in den Sie die Pakete
  installiert haben.
- Führen Sie `tools\check-prereqs.ps1` aus, um zu sehen, was vorhanden ist und was fehlt (es meldet
  auch, ob sich die oben genannten Python-Pakete importieren lassen).

### Optional: Prüfungen mit Anmeldung (in Ihre Computer hineinschauen)

Nur nötig, wenn sich Axoltek an Computern anmelden und installierte Software, Updates und
Einstellungen lesen soll (Stufe 2 und höher, mit einem schriftlichen Erlaubnisnachweis). Auf
den geprüften Computern wird nichts zusätzlich installiert.

- **Windows-Computer (WinRM):** Auf den geprüften Computern muss WinRM eingeschaltet sein,
  vorzugsweise mit einem **HTTPS-Listener** (Port 5986) oder innerhalb der Domäne **per Name mit
  Kerberos** erreichbar. Legen Sie ein **eigenes Scan-Konto** mit lokalen Administratorrechten nur
  auf den Computern im Geltungsbereich an (zum Beispiel über eine Restricted-Groups-Richtlinie für
  diese OU), **kein Domain Admin**; schränken Sie ein, wo es sich anmelden darf, und deaktivieren
  Sie es, wenn Sie nicht scannen. Axoltek ändert niemals TrustedHosts, WinRM-Einstellungen, die
  Firewall oder Dienste und verwendet niemals CredSSP, Basic oder unverschlüsselte Verbindungen. Auf
  dem Computer, auf dem Axoltek läuft, wird für die Verbindung Windows PowerShell 5.1 oder
  PowerShell 7 verwendet.
- **Linux-/Unix-Server (SSH):** der **OpenSSH-Client, Version 8.0 oder neuer**, auf dem Computer,
  auf dem Axoltek läuft (Windows 10/11: *Einstellungen > System > Optionale Features >
  OpenSSH-Client*; Linux: das Paket `openssh-client`; macOS hat ihn bereits eingebaut). Axoltek
  verwendet nur diesen Systemclient, kein zusätzliches Python-Paket. Die Anmeldung erfolgt **nur per
  Schlüssel** (Ihr SSH-Agent, eine Schlüsseldatei oder ein Scan-Schlüssel, den die GUI unter
  `~/.ssh/axoltek_scan_ed25519` erstellen kann); geben Sie den passenden öffentlichen Schlüssel an
  die Serveradministration. **sudo ist optional und standardmäßig ausgeschaltet**; wird es verwendet,
  erlaubt die Administration nur die fünf reinen Lesebefehle, die die GUI auflistet.

Schritt-für-Schritt-Anleitungen finden Sie in der GUI und unter [`docs/user/`](../README.md); die
technische Spezifikation ist [`docs/CREDENTIALED-DEPTH-DESIGN.md`](../../CREDENTIALED-DEPTH-DESIGN.md).

### Optional: Schwachstellendaten

Schwachstellendaten der Hersteller (Microsoft MSRC, OSV.dev für Linux-Distributionen,
endoflife.date) werden **nicht mit Axoltek ausgeliefert**. Laden Sie sie herunter, wenn Sie sie
brauchen, über die Schaltfläche für Schwachstellendaten in der GUI oder mit:

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```

Sie werden in `data/intel-cache/msrc/`, `data/intel-cache/osv/` und `data/intel-cache/eol/`
gespeichert (von git ignoriert, nie in Exporten oder Installationsprogrammen enthalten) und
ausschließlich über HTTPS von `api.msrc.microsoft.com`, `osv-vulnerabilities.storage.googleapis.com`
und `endoflife.date` heruntergeladen. Wenn Ihr Netzwerk eine Positivliste (Allowlist) verwendet,
geben Sie diese Hosts frei. Nach dem Download läuft der Abgleich offline.

### Plattformunterstützung

| Funktion | Windows | Linux | macOS |
|---|---|---|---|
| GUI und Berichts-Engine | Ja | Ja | Ja |
| Bewertungs-Runner (`easy-run`) | Ja (PowerShell 7 empfohlen) | Ja (benötigt `pwsh`) | Ja (benötigt `pwsh`) |
| Gerät über USB-Seriell | Ja (eingebaut) | Benötigt das optionale Paket `pyserial` (`pip install pyserial`); ohne es weicht die Brücke auf den WLAN-Kopplungs-AP des Geräts aus und gibt eine Warnung aus | Wie Linux |
| Schutz gespeicherter Geheimnisse im Ruhezustand | Windows DPAPI (pro Benutzer) | Passphrasenbasiert | Passphrasenbasiert |
| Natives Installationsprogramm | `.exe` (Inno Setup) | `.deb` | `.pkg` |

Umgebungsvariablen, die das Verhalten ändern, sind in
[docs/CONFIGURATION.md](../../CONFIGURATION.md) aufgeführt; für die normale Nutzung ist keine nötig.

## 1. Das Playbook (Skills) installieren

Fügen Sie dieses Repository als Plugin-Marketplace für Claude Code hinzu, installieren Sie dann
zuerst den Router und anschließend die Plugins, die Sie brauchen:

```
/plugin marketplace add <path-or-url-to-this-repo>

/plugin install security-router@axoltek
/plugin install assessment-orchestrator@axoltek
/plugin install assessment-tooling@axoltek
/plugin install network-assessment@axoltek
/plugin install identity-assessment@axoltek
/plugin install cloud-assessment@axoltek
/plugin install application-security@axoltek
/plugin install purple-team@axoltek
/plugin install security-architecture@axoltek
/plugin install resilience-and-response@axoltek
/plugin install reporting-and-benchmark@axoltek
/plugin install ai-adversary-defense@axoltek
```

Installieren Sie `security-router` zuerst — er leitet jede Aufgabe an den richtigen Skill weiter und
setzt die Autorisierungsschranke durch. Fügen Sie den Rest nach Bedarf hinzu (ein Auftrag nur zu
Identitäten? Dann genügen Router + Orchestrator + identity-assessment + Berichterstellung).

## Erweitert: 2. Die Bewertungswerkzeuge installieren <!-- advanced -->

```powershell
cd <repo>
tools\install.ps1 -List
tools\install.ps1 -Category core -DryRun
tools\install.ps1 -Category core
```

Nur freie/Open-Source-Werkzeuge werden automatisch installiert. Kommerzielle Werkzeuge und Freeware
(Nessus, Burp Pro, PingCastle, Purple Knight) werden mit Hinweisen aufgeführt — beschaffen Sie sie
selbst unter der richtigen Lizenz. *(Linux/macOS: `tools/install.sh`.)*

Wie die Installationsprogramme auswählen (die Schaltfläche **Installieren** der GUI verwendet
dieselben Regeln):

- Reihenfolge unter Windows: winget (festgelegte `--version`), ein offizielles GitHub-Release
  (`release`-Einträge: in einen privaten temporären Ordner heruntergeladen, die festgelegte SHA-256
  wird **vor** dem Öffnen des Archivs und über dasselbe gesperrte Datei-Handle geprüft, nur die
  benannte Binärdatei wird nach `~/.axoltek-tools/bin` entpackt, nichts wird ausgeführt), ein
  offizielles Installationsprogramm des Herausgebers (`installer`-Einträge), Scoop, Chocolatey (nur
  aus einer Administratorsitzung), pipx, pip, PowerShell Gallery, Go (festgelegt `@vX.Y.Z`), git.
- **Nmap unter Windows** verwendet das offizielle `nmap-7.993-setup.exe` von nmap.org (winget hat
  nur Nmap 7.80 von 2019). Das Installationsprogramm prüft die SHA-256, die in der Digest-Datei von
  nmap.org veröffentlicht ist, **und** die Signatur nach Authenticode (*Nmap Software LLC*) und öffnet
  dann das eigene Installationsfenster von Nmap. Dieses Fenster braucht Ihre Klicks und eine
  **Administratorgenehmigung (UAC)**; lassen Sie **Npcap** angekreuzt. Wenn Sie die
  Berechtigungsabfrage oder das Installationsprogramm abbrechen, wird dies als *abgebrochen*
  gemeldet.
- **ZAP unter Windows** wird über winget installiert (ZAP 2.17.0), das eine
  Administratorgenehmigung verlangt und außerdem die benötigte Laufzeitumgebung Java 17 installiert;
  die GUI weist vor dem Start darauf hin. Ohne Administratorrechte verwenden Sie stattdessen den
  Extras-Bucket von Scoop (`scoop bucket add extras; scoop install extras/zaproxy`; benötigt
  Java 17 oder neuer). Axoltek fügt niemals selbst einen Scoop-Bucket hinzu: Bis Sie `extras`
  selbst hinzugefügt haben, meldet der Plan *Needs Scoop extras bucket* und zeigt diesen Befehl.
- Manche Python-Werkzeuge unterstützen das neueste Python noch nicht: `tools.json` nennt die
  Python-Version, die pipx für sie verwendet (`pipx install --python 3.13 prowler==5.53.0`);
  installieren Sie diese Python-Version also (python.org), bevor Sie sie installieren.
- `~/.axoltek-tools/bin` wird ans Ende des PATH der GUI, von `easy-run.ps1`,
  `run-engagement.ps1` und `check-prereqs.ps1` angehängt. Um diese Werkzeuge in Ihrem eigenen
  Terminal zu verwenden, fügen Sie es selbst hinzu, zum Beispiel in PowerShell:
  `$env:PATH += ";$HOME\.axoltek-tools\bin"` (oder fügen Sie es in den Windows-Einstellungen Ihrem
  Benutzer-PATH hinzu).
- Linux/macOS: apt / snap nur, wenn Sie bereits root sind (nie eine sudo-Abfrage; andernfalls wird
  der genaue Befehl `sudo apt install ...` angezeigt), Homebrew, pipx, pip, Go, git.
- Ein Werkzeug kann mit `"prefer"` in `tools.json` für ein Betriebssystem bestimmte Manager an den
  Anfang dieser Reihenfolge stellen (nur Namen aus der Reihenfolge dieses Betriebssystems zählen;
  alles andere wird ignoriert). **Nikto und testssl.sh unter Linux** verwenden `"prefer": ["git"]`:
  Die Schaltfläche **Installieren** klont das festgelegte Upstream-Tag (Nikto 2.6.1, testssl.sh 3.2.5)
  nach `~/.axoltek-tools/<tool>`, prüft, dass der Klon genau dem festgelegten Commit entspricht
  (`git_commit`; andernfalls wird der Klon gelöscht, sodass ein verschobenes Tag oder ein
  gleichnamiger Branch keinen anderen Code installieren kann) und schreibt einen kleinen Starter in
  `~/.axoltek-tools/bin` (`nikto`, `testssl.sh`). Beide werden auf ihre Identität geprüft, sodass
  sowohl die GUI als auch die Scan-Runner zuerst in diesem Ordner suchen. Das Distributionspaket
  (zum Beispiel Nikto 2.1.5 von Debian) wird nur verwendet, wenn git nicht verfügbar ist. Während der
  Installation wird nichts aus dem Klon ausgeführt. Die git-Versionen brauchen ihre
  Laufzeitbestandteile: Perl mit `XML::Writer` für Nikto (Debian / Ubuntu: `libxml-writer-perl`)
  sowie bash, OpenSSL und `hexdump` für testssl.sh (`bsdextrautils`); das Installationsprogramm
  warnt, wenn etwas fehlt, und der Werkzeugbereich meldet dann, dass das Werkzeug „noch nicht
  startet“, statt ein anderes Programm zu melden. Die Starter verweigern die Ausführung als root,
  solange der Klon einem normalen Benutzer gehört. Der Nikto-Starter legt den Programmordner von
  Nikto fest, sodass Nikto niemals Plugins aus dem Ordner lädt, in dem es gestartet wird. macOS
  bleibt bei Homebrew.
- **Lynis wird unter Linux nur aus dem Distributionspaket installiert** (`apt`), nie aus git:
  Lynis-Prüfungen laufen als root, und ein Klon oder Starter, der Ihrem Benutzer gehört, könnte von
  jedem Prozess, der unter Ihrem Benutzer läuft, ausgetauscht werden. Die GUI läuft nie als root,
  deshalb zeigt sie *Needs apt* und den genauen Befehl `sudo apt-get install -y lynis`
  (`install.sh --tool lynis --allow-sudo` führt ihn für Sie aus). Für das neuere Upstream-Release
  (Lynis 3.1.7) gibt die **i**-Anleitung optionale manuelle Schritte: als root
  `git clone --depth 1 --branch 3.1.7` in ein neues `/opt/lynis` (ein Ordner, den nur root ändern
  kann; brechen Sie ab, wenn das Klonen fehlschlägt oder der Ordner bereits existiert), prüfen, dass
  nur root ihn besitzt und ändern kann (`sudo find /opt/lynis ! -type l \( ! -user root -o -perm /022 \) -print`
  darf nichts ausgeben), prüfen, dass `git -C /opt/lynis rev-parse HEAD`
  `2e99f92265760b73fd6b139868eb8d4116624030` ausgibt, und dann `./lynis audit system` als root aus
  diesem Ordner ausführen. Für Lynis wird kein Starter geschrieben. Die GUI erkennt das
  Distributionspaket (auch in `/usr/sbin`, das Debian im `PATH` eines normalen Benutzers weglässt).
- **Downloads offizieller GitHub-Release-Dateien mit einem Klick gibt es nur unter Windows** (Nuclei,
  Subfinder, httpx, naabu, TruffleHog, Amass, und Gitleaks unter Linux). Unter macOS und Linux
  verwendet **Installieren** Homebrew, apt, snap, pipx oder Go, sofern sie auf dem Computer
  vorhanden sind, und die Karte Sicherheitstools weist oben darauf hin. Für diese Werkzeuge zeigt die
  **i**-Schaltfläche außerdem die genauen offiziellen Dateien für Ihren Prozessor (amd64 oder arm64)
  und eine kurze Anleitung: Laden Sie das Archiv und die Prüfsummendatei des Herausgebers mit `curl`
  herunter, prüfen Sie es mit `sha256sum -c` (Linux) oder `shasum -a 256 -c` (macOS) sowohl gegen
  die festgelegte SHA-256 als auch gegen die Prüfsummendatei des Herausgebers (beide müssen `OK`
  ausgeben), entpacken Sie nur die Binärdatei und kopieren Sie sie nach `~/.local/bin`. Achten Sie
  darauf, dass `~/.local/bin` in Ihrem `PATH` liegt.
- Ein fehlender Paketmanager wird **nie für Sie installiert**: Das Werkzeug wird als *Needs Go /
  Scoop* gemeldet, und die **i**-Schaltfläche der GUI zeigt manuelle Schritte.
- Ein Werkzeug nach dem anderen: `tools\install.ps1 -Tool nuclei` (oder `tools/install.sh --tool nuclei`)
  gibt `AXOLTEK_RESULT {...}` aus und endet mit 0 = installiert, 1 = fehlgeschlagen, 2 = nichts
  installiert, 3 = durch eine Lieferkettenregel abgelehnt.

Manuelle Schritte für jedes Werkzeug und Betriebssystem stehen in `tools/tool-install-guides.json`
sowie in den Installationsmethoden in `tools/tools.json`. Installieren Sie nur vom offiziellen
Herausgeber oder mit der genau angezeigten Paket-ID, prüfen Sie Prüfsummen oder Signaturen, lesen Sie
Skripts, bevor Sie sie ausführen, leiten Sie niemals einen Download direkt in eine Shell weiter, und
vermeiden Sie Administratorrechte, sofern der Hersteller sie nicht verlangt.

Pakete aus offenen Registries (pip, pipx, PowerShell Gallery) werden nur installiert, wenn
`tools.json` ihre Version festlegt. Jeder ausgelieferte Eintrag für winget, pip/pipx, PowerShell
Gallery, Go, git, Releases und Installationsprogramme ist festgelegt (alle Versionen wurden am
2026-11-27 mit den offiziellen Releases abgeglichen), sodass keine Installation eine zusätzliche
Bestätigung verlangt. apt, snap, brew, Chocolatey und Scoop installieren die Version, die ihr Kanal
anbietet. Unter Linux werden Nikto und testssl.sh zuerst aus ihrem festgelegten git-Tag installiert,
weil die apt-Pakete älter sind; apt ist nur die Ausweichlösung, wenn git nicht verfügbar ist, worauf
die (i)-Hinweise hinweisen. Lynis verwendet unter Linux nur das Distributionspaket (seine Prüfungen
laufen als root); sein festgelegtes git-Tag ist eine manuelle (i)-Option. Gophish hat keine
offizielle Prüfsummendatei und wird daher nie mit einem Klick installiert. Ein Eintrag, den Sie ohne
Festlegung hinzufügen, wird abgelehnt, sofern Sie nicht `-AllowUnpinned` (`install.ps1`) oder
`--allow-unpinned` (`install.sh`, auch im `--category`-Modus) übergeben; die GUI bittet Sie
stattdessen um eine Bestätigung. Dieser Schalter akzeptiert das neueste Release aus der Registry.

Versionsfestlegungen sind eine geprüfte Ausgangsbasis. Um auf ein neueres Release zu wechseln, lesen
Sie die Versionshinweise des Herausgebers, entnehmen Sie die neue SHA-256 der Prüfsummendatei des
Herausgebers (oder dem Asset-Digest der GitHub-API) und aktualisieren Sie `tools/tools.json` bewusst;
die Tests in `tools/axoltek/tests/test_tool_pins_and_platforms.py` prüfen, dass jeder Eintrag
festgelegt bleibt.

Die Werkzeuge sind Software von Drittanbietern unter ihren eigenen Lizenzen (das Feld `license` in
`tools/tools.json`; siehe `THIRD-PARTY-NOTICES.md`, Abschnitt 4). Axoltek vertreibt sie nicht; Sie
installieren sie von ihren Herausgebern und müssen deren Lizenzen einhalten.

Verwenden Sie vorzugsweise einen **eigenen Arbeitsplatz für Bewertungen** — die Installation von
Sicherheitswerkzeugen auf einem verwalteten Firmengerät kann eine Genehmigung erfordern und EDR
auslösen.

**Halten Sie Auftragsdaten aus synchronisierten Ordnern heraus.** Bevorzugen Sie einen lokalen,
nicht synchronisierten, verschlüsselten Klon (zum Beispiel `C:\work\security-playbook`). Wenn der
Klon unter OneDrive liegt (einschließlich der Windows-Funktion „Known Folder Move“ für
Documents/Desktop), in Dropbox, iCloud Drive oder Google Drive, legt die GUI Aufträge stattdessen in
einem privaten benutzerspezifischen Ordner ab (`%LOCALAPPDATA%\Axoltek\engagements` unter Windows)
und blockiert jeden Lauf, dessen Auftragsordner synchronisiert wird, mit der Ein-Klick-Lösung
**Lokalen Ordner verwenden**.
Siehe [docs/DATA-HANDLING.md](../../DATA-HANDLING.md).

## Erweitert: 3. Überprüfen <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```

Folgen Sie dann dem Schnellstart ([QUICKSTART.md](quickstart.md)), um Ihre erste Bewertung
durchzuführen. Leicht verständliche Benutzerhandbücher finden Sie unter [`docs/user/`](../README.md).

### Ein heruntergeladenes Installationsprogramm überprüfen

> **Gilt für künftige Binär-Releases.** Das erste Community-Release enthält nur Quellcode: Es gibt
> noch keine vorgefertigten Installationsprogramme und keine `SHA256SUMS-*`-Dateien zum Herunterladen.
> Erstellen Sie bei Bedarf selbst ein Installationsprogramm mit `tools/packaging/`.

Zu jedem Binär-Release gehört eine Prüfsummendatei (`SHA256SUMS-windows.txt`, `SHA256SUMS-deb.txt`,
`SHA256SUMS-pkg.txt`). Prüfen Sie die heruntergeladene Datei, bevor Sie sie ausführen:

```powershell
(Get-FileHash .\Axoltek-Setup-<version>.exe -Algorithm SHA256).Hash.ToLower()   # must match SHA256SUMS-windows.txt
Get-AuthenticodeSignature .\Axoltek-Setup-<version>.exe                          # Status must be Valid
```

```bash
sha256sum -c SHA256SUMS-deb.txt && gpg --verify SHA256SUMS-deb.txt.asc SHA256SUMS-deb.txt
shasum -a 256 -c SHA256SUMS-pkg.txt && pkgutil --check-signature Axoltek-<version>.pkg
```

Führen Sie ein Installationsprogramm nicht aus, wenn seine Prüfsumme oder Signatur nicht stimmt.

## Hinweise

- Dieses Repository ist öffentlich. Halten Sie jeden Klon oder Fork, der echte Auftragsdaten
  enthält, privat (siehe [SECURITY.md](../../../SECURITY.md)).
- Echte Auftragsdaten unter `engagement/` werden von git ignoriert und dürfen niemals committet
  werden. Regeln für Aufbewahrung, Abschluss und Vernichtung stehen in
  [docs/DATA-HANDLING.md](../../DATA-HANDLING.md).
- Um als Maintainer das Repository selbst zu validieren (JSON + Skill-Struktur), sind die Prüfungen
  einfache `python -c "import json"`- / Frontmatter-greps — siehe den Aufbau der Plugins im
  [ausführlichen Handbuch](../../GUIDE.md#-repository-structure).
