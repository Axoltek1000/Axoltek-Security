<!-- translation: lang=it source=INSTALL.md source-sha256=94ba05be0626 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Installazione

Le cose da "installare" sono due: le **skill del playbook** (in Claude Code) e gli **strumenti di
valutazione** (sul computer dell'operatore). Può usare gli uni senza gli altri, ma insieme
offrono l'esperienza completa.

## Uso normale: il programma di installazione e l'app

Installare Axoltek con il suo programma di installazione, oppure fare doppio clic su `easy-gui.bat` (Windows) o avviare `./easy-gui.sh` (macOS, Linux) nella cartella di Axoltek. Nell'app, la scheda **Strumenti di sicurezza** installa gli strumenti di scansione con **Installa** e mostra i passaggi per ogni strumento sotto il suo pulsante **i**, e il passo 5 della procedura guidata dei controlli con credenziali scarica i dati sulle vulnerabilità. Le sezioni contrassegnate come «Avanzato» qui sotto servono per installare e verificare da una console.

La sala crisi, i nove controlli di avviso e il controllo di sicurezza di Axoltek su sé stesso non richiedono
nulla in più: fanno parte dell'app (scheda **Console di difesa**). L'**Assistente IA** facoltativo richiede un server di
modelli locale (Ollama) e un modello; la scheda **Assistente IA** dell'app indica la dimensione di modello adatta a
questo computer e alla politica sull'IA, e lo installa con la propria conferma. Senza modello tutto continua a
funzionare con i testi integrati in linguaggio semplice. Un telefono o un tablet entra nella sala crisi attraverso la
stessa rete locale e il servizio di avviso (vedere [Servizio di avviso e approvazioni da telefono](../../GUIDE.md#alert-service-and-phone-approvals) nella guida completa); sul
telefono non viene installata alcuna app.

## Avanzato: Prerequisiti <!-- advanced -->

- **Claude Code** (CLI, desktop o IDE) per usare le skill.
- **Windows PowerShell 5.1+** (consigliato 7+) — la shell principale degli script.
  Gli operatori Linux/macOS possono usare gli equivalenti `.sh` (richiedono `jq`). Se Windows
  indica che "l'esecuzione di script è disabilitata nel sistema", esegua una volta
  `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` (oppure avvii uno script con
  `powershell -ExecutionPolicy Bypass -File <script>`), e applichi `Unblock-File` agli
  script se il repository proviene da un archivio ZIP scaricato.
- **Python 3.11+** (testato su 3.11, 3.12 e 3.13) per l'interfaccia grafica web (`easy-gui`) e il
  motore dei report. Il programma di avvio dell'interfaccia grafica parte con Python 3.8+, ma il
  motore dei report non è testato con versioni precedenti alla 3.11. Su Windows, lo installi da
  python.org o con `winget install Python.Python.3.12`; l'alias `python` di Microsoft Store
  non è sufficiente.
- Un **gestore di pacchetti** per l'installazione automatica degli strumenti: winget (Win11), scoop
  o chocolatey; pip/git per alcuni strumenti.
- I **pacchetti Python** per il motore dei report e per i pannelli di attendibilità/intelligence
  dell'interfaccia grafica (jinja2, jsonschema, cryptography; con hash bloccati). Li installi una
  volta, idealmente in un ambiente virtuale:

  ```powershell
  py -3.12 -m venv .venv            # optional; macOS/Linux: python3 -m venv .venv
  .venv\Scripts\Activate.ps1        # macOS/Linux: source .venv/bin/activate
  python -m pip install --require-hashes -r tools/axoltek/requirements.txt
  ```

  I programmi di avvio (`easy-gui`, `check-prereqs`) usano il Python dell'ambiente virtuale
  attivato quando ce n'è uno attivo, così l'interfaccia grafica gira sull'interprete in cui ha
  installato i pacchetti.
- Esegua `tools\check-prereqs.ps1` per vedere che cosa è presente e che cosa manca (indica anche
  se i pacchetti Python sopra elencati si importano correttamente).

### Facoltativo: controlli con credenziali (leggere dentro i propri computer)

Serve solo se desidera che Axoltek acceda ai computer e legga il software installato, gli
aggiornamenti e le impostazioni (Tier 2 e superiori, con un registro di autorizzazione scritto).
Sui computer controllati non viene installato nulla in più.

- **Computer Windows (WinRM):** sui computer da controllare, WinRM deve essere attivato,
  preferibilmente con un **listener HTTPS** (porta 5986) oppure raggiungibile **per nome con
  Kerberos** all'interno del dominio. Crei un **account di scansione dedicato** con diritti di
  amministratore locale solo sui computer nell'ambito (per esempio con un criterio Restricted
  Groups su quella OU), **non Domain Admin**; limiti dove può accedere e lo disattivi quando non
  esegue scansioni. Axoltek non modifica mai TrustedHosts, le impostazioni di WinRM, il firewall o
  i servizi, e non usa mai CredSSP, Basic o connessioni non cifrate. Sul computer che esegue
  Axoltek, per la connessione viene usato Windows PowerShell 5.1 o PowerShell 7.
- **Server Linux / Unix (SSH):** il **client OpenSSH, versione 8.0 o successiva**, sul computer
  che esegue Axoltek (Windows 10/11: *Impostazioni > Sistema > Funzionalità facoltative > Client
  OpenSSH*; Linux: il pacchetto `openssh-client`; macOS lo include già). Axoltek usa solo questo
  client di sistema, nessun pacchetto Python aggiuntivo. L'accesso avviene **solo con chiave** (il
  Suo agente SSH, un file di chiave o una chiave di scansione che l'interfaccia grafica può creare
  in `~/.ssh/axoltek_scan_ed25519`); consegni la chiave pubblica corrispondente all'amministratore
  del server. **sudo è facoltativo e disattivato per impostazione predefinita**; se viene usato,
  l'amministratore consente solo i cinque comandi di sola lettura elencati dall'interfaccia grafica.

Le istruzioni passo per passo si trovano nell'interfaccia grafica e in
[`docs/user/`](../README.md); il contratto tecnico è
[`docs/CREDENTIALED-DEPTH-DESIGN.md`](../../CREDENTIALED-DEPTH-DESIGN.md).

### Facoltativo: dati sulle vulnerabilità

I dati sulle vulnerabilità dei produttori (Microsoft MSRC, OSV.dev per le distribuzioni Linux,
endoflife.date) **non sono inclusi** in Axoltek. Li scarichi quando Le servono, con il pulsante dei
dati sulle vulnerabilità dell'interfaccia grafica oppure con:

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```

Vengono conservati in `data/intel-cache/msrc/`, `data/intel-cache/osv/` e `data/intel-cache/eol/`
(ignorati da git, mai inclusi in esportazioni o programmi di installazione) e scaricati tramite
HTTPS solo da `api.msrc.microsoft.com`, `osv-vulnerabilities.storage.googleapis.com` ed
`endoflife.date`. Se la Sua rete usa un elenco consentiti (allow-list), consenta questi host. Dopo
il download, il confronto avviene senza connessione.

### Piattaforme supportate

| Funzione | Windows | Linux | macOS |
|---|---|---|---|
| Interfaccia grafica e motore dei report | Sì | Sì | Sì |
| Runner della valutazione (`easy-run`) | Sì (consigliato PowerShell 7) | Sì (richiede `pwsh`) | Sì (richiede `pwsh`) |
| Dispositivo tramite seriale USB | Sì (integrato) | Richiede il pacchetto facoltativo `pyserial` (`pip install pyserial`); senza di esso il bridge ripiega sull'AP Wi-Fi di abbinamento del dispositivo e mostra un avviso | Come Linux |
| Protezione dei segreti salvati | Windows DPAPI (per utente) | Basata su passphrase | Basata su passphrase |
| Programma di installazione nativo | `.exe` (Inno Setup) | `.deb` | `.pkg` |

Le variabili d'ambiente che modificano il comportamento sono elencate in
[docs/CONFIGURATION.md](../../CONFIGURATION.md); nessuna è necessaria per l'uso normale.

## 1. Installare il playbook (skill)

Aggiunga questo repository come marketplace di plugin di Claude Code, poi installi prima il router
e quindi i plugin che Le servono:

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

Installi prima `security-router` — indirizza ogni attività alla skill giusta e applica il controllo
dell'autorizzazione. Aggiunga gli altri secondo necessità (un incarico solo sulle identità? basta
router + orchestrator + identity-assessment + reporting).

## Avanzato: 2. Installare gli strumenti di valutazione <!-- advanced -->

```powershell
cd <repo>
tools\install.ps1 -List
tools\install.ps1 -Category core -DryRun
tools\install.ps1 -Category core
```

Solo gli strumenti gratuiti/open source si installano automaticamente. Gli strumenti commerciali o
freeware (Nessus, Burp Pro, PingCastle, Purple Knight) sono elencati con indicazioni — li ottenga
Lei stesso con la licenza appropriata. *(Linux/macOS: `tools/install.sh`.)*

Come scelgono i programmi di installazione (il pulsante **Installa** dell'interfaccia grafica usa
le stesse regole):

- Ordine su Windows: winget (`--version` fissata), una release ufficiale su GitHub (voci
  `release`: scaricata in una cartella temporanea privata, lo SHA-256 fissato viene verificato
  **prima** di aprire l'archivio e tramite lo stesso handle di file bloccato, solo il binario
  indicato viene estratto in `~/.axoltek-tools/bin`, nulla viene eseguito), il programma di
  installazione ufficiale di un editore (voci `installer`), Scoop, Chocolatey (solo da una sessione
  di amministratore), pipx, pip, PowerShell Gallery, Go (`@vX.Y.Z` fissato), git.
- **Nmap su Windows** usa il file ufficiale `nmap-7.993-setup.exe` di nmap.org (winget ha solo
  Nmap 7.80 del 2019). Il programma di installazione verifica lo SHA-256 pubblicato nel file di
  digest di nmap.org **e** la firma Authenticode (*Nmap Software LLC*), poi apre la finestra del
  programma di installazione di Nmap. Quella finestra richiede i Suoi clic e
  **l'approvazione dell'amministratore (UAC)**; lasci selezionato **Npcap**. L'annullamento della
  richiesta di autorizzazione o del programma di installazione viene segnalato come *annullato*.
- **ZAP su Windows** si installa tramite winget (ZAP 2.17.0), che chiede l'approvazione
  dell'amministratore e installa anche il runtime Java 17 di cui ha bisogno; l'interfaccia grafica
  lo segnala prima di iniziare. Senza diritti di amministratore, usi invece il bucket Extras di
  Scoop (`scoop bucket add extras; scoop install extras/zaproxy`; richiede Java 17 o successivo).
  Axoltek non aggiunge mai un bucket di Scoop al posto Suo: finché non ha aggiunto Lei stesso
  `extras`, il piano indica *Needs Scoop extras bucket* e mostra quel comando.
- Alcuni strumenti Python non supportano ancora il Python più recente: `tools.json` indica la
  versione di Python che pipx usa per loro (`pipx install --python 3.13 prowler==5.53.0`), quindi
  installi quella versione di Python (python.org) prima di installarli.
- `~/.axoltek-tools/bin` viene aggiunto alla fine del PATH dell'interfaccia grafica, di
  `easy-run.ps1`, `run-engagement.ps1` e `check-prereqs.ps1`. Per usare quegli strumenti nel Suo
  terminale, lo aggiunga Lei stesso, per esempio in PowerShell:
  `$env:PATH += ";$HOME\.axoltek-tools\bin"` (oppure lo aggiunga al PATH del Suo utente nelle
  Impostazioni di Windows).
- Linux/macOS: apt / snap solo quando si è già root (mai una richiesta di sudo; altrimenti viene
  mostrato il comando esatto `sudo apt install ...`), Homebrew, pipx, pip, Go, git.
- Uno strumento può spostare dei gestori in testa a quell'ordine per un sistema operativo con
  `"prefer"` in `tools.json` (contano solo i nomi presenti nell'ordine di quel sistema; il resto
  viene ignorato). **Nikto e testssl.sh su Linux** usano `"prefer": ["git"]`: il pulsante
  **Installa** clona il tag upstream fissato (Nikto 2.6.1, testssl.sh 3.2.5) in
  `~/.axoltek-tools/<tool>`, verifica che il clone corrisponda esattamente al commit fissato
  (`git_commit`; altrimenti il clone viene eliminato, così un tag spostato o un branch con lo
  stesso nome non può installare altro codice) e scrive un piccolo programma di avvio in
  `~/.axoltek-tools/bin` (`nikto`, `testssl.sh`). Entrambi vengono verificati nell'identità,
  quindi sia l'interfaccia grafica sia i runner di scansione cercano prima in quella cartella. Il
  pacchetto della distribuzione (per esempio Nikto 2.1.5 di Debian) viene usato solo quando git
  non è disponibile. Durante l'installazione non viene eseguito nulla del clone. Le versioni git
  richiedono i rispettivi componenti di runtime: Perl con `XML::Writer` per Nikto (Debian /
  Ubuntu: `libxml-writer-perl`) e bash, OpenSSL e `hexdump` per testssl.sh (`bsdextrautils`); il
  programma di installazione avvisa quando ne manca uno e il pannello degli strumenti indica allora
  che lo strumento "non si avvia ancora" invece di segnalare un programma diverso. I programmi di
  avvio rifiutano di essere eseguiti come root quando il clone appartiene a un utente normale. Il
  programma di avvio di Nikto fissa la cartella del programma Nikto, così Nikto non carica mai
  plugin dalla cartella da cui viene avviato. Su macOS resta Homebrew.
- **Lynis su Linux si installa solo dal pacchetto della distribuzione** (`apt`), mai da git: i
  controlli di Lynis vengono eseguiti come root, e un clone o un programma di avvio di proprietà
  del Suo utente potrebbe essere sostituito da qualsiasi processo eseguito con il Suo utente.
  L'interfaccia grafica non viene mai eseguita come root, quindi mostra *Needs apt* e il comando
  esatto, `sudo apt-get install -y lynis` (`install.sh --tool lynis --allow-sudo` lo esegue per
  Lei). Per la release upstream più recente (Lynis 3.1.7) la guida **i** fornisce passaggi manuali
  facoltativi: come root, `git clone --depth 1 --branch 3.1.7` in una nuova cartella `/opt/lynis`
  (una cartella che solo root può modificare; si fermi se il clone non riesce o se la cartella
  esiste già), verifichi che solo root ne sia proprietario e possa modificarla
  (`sudo find /opt/lynis ! -type l \( ! -user root -o -perm /022 \) -print` non deve stampare
  nulla), verifichi che `git -C /opt/lynis rev-parse HEAD` stampi
  `2e99f92265760b73fd6b139868eb8d4116624030`, poi esegua `./lynis audit system` come root da
  quella cartella. Per Lynis non viene scritto alcun programma di avvio. L'interfaccia grafica
  rileva il pacchetto della distribuzione (anche in `/usr/sbin`, che Debian esclude dal `PATH` di
  un utente normale).
- **I download con un clic dei file delle release ufficiali su GitHub sono solo per Windows**
  (Nuclei, Subfinder, httpx, naabu, TruffleHog, Amass, e Gitleaks su Linux). Su macOS e Linux,
  **Installa** usa Homebrew, apt, snap, pipx o Go quando sono presenti sul computer, e la scheda
  Strumenti di sicurezza lo indica in alto. Per quegli strumenti il pulsante **i** mostra anche i
  file ufficiali esatti per il Suo processore (amd64 o arm64) e una breve procedura: scaricare
  l'archivio e il file dei checksum dell'editore con `curl`, verificarlo con `sha256sum -c`
  (Linux) o `shasum -a 256 -c` (macOS) sia rispetto allo SHA-256 fissato sia rispetto al file dei
  checksum dell'editore (entrambi devono stampare `OK`), estrarre solo il binario e copiarlo in
  `~/.local/bin`. Si assicuri che `~/.local/bin` sia nel Suo `PATH`.
- Un gestore di pacchetti mancante **non viene mai installato al posto Suo**: lo strumento viene
  segnalato come *Needs Go / Scoop* e il pulsante **i** dell'interfaccia grafica mostra i passaggi
  manuali.
- Uno strumento alla volta: `tools\install.ps1 -Tool nuclei` (oppure `tools/install.sh --tool nuclei`)
  stampa `AXOLTEK_RESULT {...}` ed esce con 0 se installato, 1 se non riuscito, 2 se non è stato
  installato nulla, 3 se rifiutato da una regola della catena di fornitura.

I passaggi manuali per ogni strumento e sistema operativo si trovano in
`tools/tool-install-guides.json`, oltre ai metodi di installazione in `tools/tools.json`. Installi
solo dall'editore ufficiale o dall'ID esatto del pacchetto indicato, verifichi checksum o firme,
legga gli script prima di eseguirli, non invii mai un download direttamente a una shell tramite
pipe, ed eviti l'account di amministratore a meno che il produttore non lo richieda.

I pacchetti dai registri aperti (pip, pipx, PowerShell Gallery) si installano solo quando
`tools.json` ne fissa la versione. Ogni voce winget, pip/pipx, PowerShell Gallery, Go, git, release
e installer distribuita è fissata (tutte le versioni sono state verificate rispetto alle release
ufficiali il 2026-11-27), quindi nessuna installazione chiede una conferma aggiuntiva. apt, snap,
brew, Chocolatey e Scoop installano la versione distribuita dal rispettivo canale. Su Linux, Nikto
e testssl.sh si installano prima dal loro tag git fissato, perché i pacchetti apt sono più vecchi;
apt è solo la soluzione di riserva quando git non è disponibile, come indicano le note (i). Lynis
su Linux usa solo il pacchetto della distribuzione (i suoi controlli vengono eseguiti come root);
il suo tag git fissato è un'opzione manuale (i). Gophish non ha un file di checksum ufficiale,
quindi non viene mai installato con un clic. Una voce aggiunta da Lei senza versione fissata viene
rifiutata a meno che non passi `-AllowUnpinned` (`install.ps1`) o `--allow-unpinned`
(`install.sh`, anche in modalità `--category`); l'interfaccia grafica Le chiede invece una
conferma. Questa opzione accetta la release più recente presente nel registro.

Le versioni fissate sono una base di riferimento verificata. Per passare a una release più recente,
controlli le note di rilascio dell'editore, prenda il nuovo SHA-256 dal file dei checksum
dell'editore (o dal digest dell'asset fornito dall'API di GitHub) e aggiorni `tools/tools.json` in
modo consapevole; i test in `tools/axoltek/tests/test_tool_pins_and_platforms.py` verificano che
ogni voce resti fissata.

Gli strumenti sono software di terze parti con le proprie licenze (il campo `license` in
`tools/tools.json`; veda `THIRD-PARTY-NOTICES.md`, sezione 4). Axoltek non li distribuisce; li
installa Lei dai rispettivi editori e deve rispettarne le licenze.

È preferibile una **postazione dedicata alle valutazioni** — installare strumenti di sicurezza su
un dispositivo aziendale gestito può richiedere un'approvazione e può attivare l'EDR.

**Tenga i dati dell'incarico fuori dalle cartelle sincronizzate.** È preferibile un clone locale,
non sincronizzato e cifrato (per esempio `C:\work\security-playbook`). Se il clone si trova in
OneDrive (compreso lo "Spostamento cartelle note" di Windows per Documenti/Desktop), Dropbox,
iCloud Drive o Google Drive, l'interfaccia grafica conserva invece gli incarichi in una cartella
privata per utente (`%LOCALAPPDATA%\Axoltek\engagements` su Windows) e blocca qualsiasi esecuzione
la cui cartella dell'incarico sia sincronizzata, offrendo come soluzione con un clic **Usa una
cartella locale**. Veda [docs/DATA-HANDLING.md](../../DATA-HANDLING.md).

## Avanzato: 3. Verificare <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```

Poi segua la [guida rapida (QUICKSTART.md)](quickstart.md) per eseguire la Sua prima valutazione. Le guide per
l'utente in linguaggio semplice si trovano in [`docs/user/`](../README.md).

### Verificare un programma di installazione scaricato

> **Si applica alle future release binarie.** La prima release della community contiene solo il
> codice sorgente: non ci sono ancora programmi di installazione precompilati né file
> `SHA256SUMS-*` da scaricare. Se Le serve un programma di installazione, lo crei Lei stesso con
> `tools/packaging/`.

Ogni release binaria è accompagnata da un file di checksum (`SHA256SUMS-windows.txt`,
`SHA256SUMS-deb.txt`, `SHA256SUMS-pkg.txt`). Verifichi il file scaricato prima di eseguirlo:

```powershell
(Get-FileHash .\Axoltek-Setup-<version>.exe -Algorithm SHA256).Hash.ToLower()   # must match SHA256SUMS-windows.txt
Get-AuthenticodeSignature .\Axoltek-Setup-<version>.exe                          # Status must be Valid
```

```bash
sha256sum -c SHA256SUMS-deb.txt && gpg --verify SHA256SUMS-deb.txt.asc SHA256SUMS-deb.txt
shasum -a 256 -c SHA256SUMS-pkg.txt && pkgutil --check-signature Axoltek-<version>.pkg
```

Non esegua un programma di installazione se il suo checksum o la sua firma non risultano validi.

## Note

- Questo repository è pubblico. Mantenga privato qualsiasi clone o fork che contenga dati reali di
  un incarico (veda [SECURITY.md](../../../SECURITY.md)).
- I dati degli incarichi in corso in `engagement/` sono ignorati da git e non devono mai essere
  inclusi in un commit. Le regole di conservazione, chiusura e distruzione sono in
  [docs/DATA-HANDLING.md](../../DATA-HANDLING.md).
- Per validare il repository stesso (JSON + struttura delle skill) come maintainer, i controlli
  sono semplici `python -c "import json"` / ricerche grep nel frontmatter — veda la struttura dei
  plugin nella [guida completa](../../GUIDE.md#-repository-structure).
