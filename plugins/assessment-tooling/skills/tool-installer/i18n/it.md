<!-- translation: lang=it source=plugins/assessment-tooling/skills/tool-installer/SKILL.md source-sha256=c18f91d172a1 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Installazione degli strumenti

Le skill del playbook indicano strumenti specifici; questa skill li installa sul
computer di chi esegue la valutazione in modo riproducibile. È guidata dai dati:
`tools/tools.json` è l'unico inventario e gli script di installazione lo leggono, così
l'elenco degli strumenti e la logica di installazione non divergono mai.

**Installi strumenti solo su un computer che l'utente controlla ed è autorizzato a usare per
la valutazione.** Installare strumenti di sicurezza su un dispositivo aziendale può a sua
volta richiedere un'approvazione e attivare l'EDR: chieda conferma prima di procedere e
preferisca una postazione dedicata alle valutazioni.

## Cosa si installa automaticamente e cosa no

- **Installabili automaticamente:** ogni strumento contrassegnato `cost: free` (open source o
  gratuito) con un metodo di pacchetto disponibile per il sistema operativo.
- **Mai installati automaticamente:** strumenti commerciali o freeware con condizioni
  (Nessus, Qualys, Rapid7, Burp Pro, PingCastle, Purple Knight). L'installatore mostra invece
  indicazioni e l'URL: l'utente li ottiene da sé con la licenza corretta.

## Come eseguirlo

Sempre **prima elencare, poi la prova senza modifiche (dry run), poi installare**, una
categoria alla volta.

**Windows (PowerShell):**
```powershell
cd "<repo>/tools"
./install.ps1 -List                       # see everything
./install.ps1 -Category core -DryRun       # preview exact commands
./install.ps1 -Category recon,cloud,identity
./install.ps1 -Category all -DryRun        # preview the full set
```

**Linux / macOS (bash, richiede jq):**
```bash
cd "<repo>/tools"
./install.sh --list
./install.sh --category core --dry-run
./install.sh --category recon,cloud,identity
```

L'installatore rileva automaticamente i gestori di pacchetti (winget/scoop/choco/pipx/moduli
PowerShell/go su Windows; apt/brew/pipx/snap su Linux/macOS) e sceglie il primo disponibile.
Se non ne trova nessuno, chiede all'utente di installarne uno (scoop o chocolatey su Windows)
e di rieseguire: non termina mai in silenzio senza fare nulla.

## Categorie (corrispondono ai filoni della valutazione)

`core` (nmap + base) · `recon` · `vuln` · `web` · `cloud` · `container` · `identity` ·
`wireless` · `cred` · `phishing` · `emulation` · `detection` · `hardening` · `secrets` ·
`supplychain` · `dfir`. Usi `all` per l'intero set gratuito.

Installi solo le categorie realmente necessarie all'ambito dell'incarico: non metta strumenti
di cracking delle credenziali o di phishing su un computer che non li userà.

## Salvaguardie

- **Prova senza modifiche come impostazione predefinita** nel dubbio. Mostri all'utente i
  comandi prima di eseguire qualsiasi installazione: le installazioni modificano il suo
  sistema.
- Alcuni strumenti sono **Tier 2** per natura (Hashcat, Gophish, CALDERA, aircrack-ng);
  installarli va bene, ma *usarli* contro l'ambiente resta soggetto a `safety-ruleset` e
  richiede un'approvazione.
- Verifichi ID dei pacchetti e firme per tutto ciò che è sensibile; il manifesto segnala con
  una nota le voci che richiedono un download manuale (BloodHound, Gophish, Velociraptor):
  le scarichi dalla release ufficiale e ne controlli le firme.
- `tools.json` resta la fonte di riferimento: per aggiungere o correggere uno strumento,
  modifichi il manifesto, non gli script.
- Le voci pip / pipx senza versione fissata (e le voci di moduli PowerShell su Windows)
  vengono rifiutate a meno che l'operatore non passi `-AllowUnpinned` (`--allow-unpinned` su
  Linux/macOS), che accetta "la release più recente dal registro pubblico". Lo suggerisca solo
  quando l'utente comprende questo compromesso.

## I controlli con credenziali non richiedono strumenti aggiuntivi

I controlli con credenziali sugli host (accedere a computer Windows o Linux per leggerne
inventario e impostazioni) sono senza agente e usano client già presenti sul computer di chi
esegue la valutazione, non elementi di `tools.json`:

- **Obiettivi Windows:** il client Windows PowerShell / WinRM integrato.
- **Obiettivi Linux:** il client OpenSSH di sistema, versione 8.0 o successiva. Su Windows lo
  fornisce la funzionalità facoltativa integrata `OpenSSH`. Se manca, la procedura guidata con
  credenziali lo dice con parole semplici e mostra come aggiungerlo.

Non installi mai un programma di supporto per le password per "semplificare SSH" e non chieda
mai all'utente di digitare o incollare una password nella chat. I dati di accesso vengono
inseriti dall'utente solo nella procedura guidata dell'interfaccia grafica. Quella raccolta è
Tier 2 e appartiene alle skill `credentialed-host-collection` e `safety-ruleset`, non a
questa.

## Eseguirlo con Axoltek

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS) e vada alla scheda **Strumenti di sicurezza** (chiave
dell'etichetta `gui.card_tools`, help id `tools`).

1. Prema **Aggiorna stato** (`gui.tools_refresh`) per vedere quali strumenti sono installati.
2. **Installa** compare solo quando questo computer può davvero installare quello strumento.
   Mostra il comando esatto e il gestore di pacchetti e chiede conferma prima di eseguire
   qualsiasi cosa.
3. Ogni strumento ha un pulsante **i** con i passaggi manuali per questo sistema operativo.
   Gli strumenti a pagamento rimandano solo al sito ufficiale.
4. Gli strumenti contrassegnati "solo uso autorizzato" sono strumenti di attacco Tier 2. Li
   installi solo per incarichi che l'utente è autorizzato a svolgere.

La scheda **Pre-verifica ambiente sottoposto ad audit** (`gui.card_preflight`, help id
`preflight`) mostra a colpo d'occhio se la dotazione di base è pronta.

**CLI.**

| Attività | Comando |
|---|---|
| Elencare l'inventario | `./tools/install.ps1 -List` / `./tools/install.sh --list` |
| Anteprima di una categoria | `./tools/install.ps1 -Category core -DryRun` / `./tools/install.sh --category core --dry-run` |
| Installare un solo strumento per id | `./tools/install.ps1 -Tool nuclei -DryRun`, poi senza `-DryRun` / `./tools/install.sh --tool nuclei --dry-run` |
| Usare un'altra cartella per gli strumenti | `-ToolsHome <folder>` / `--tools-home <folder>` (deve essere fuori dal repository) |
| Installazioni apt / snap su Linux | aggiungere `--allow-sudo`; senza, il comando viene solo mostrato come indicazione |
| Verifica di prontezza in sola lettura | `./tools/check-prereqs.ps1` (non modifica nulla) |
| Installare gli strumenti gratuiti mancanti durante un'esecuzione guidata | `./tools/easy-run.ps1 -Tier 1 -AutoInstall` |
| Cercare aggiornamenti di strumenti e template | `./tools/Update-Utilities.ps1 -Check`, poi `-UpdateTemplates` o `-UpgradeTool <name>` |

I dati sulle vulnerabilità (MSRC, OSV, endoflife.date) non sono un'installazione di
strumenti. Si aggiornano dal passaggio di verifica ed esecuzione della procedura guidata con
credenziali o con `./tools/Update-Utilities.ps1 -UpdateVulnContent`; vedere la skill
`vulnerability-content-and-correlation`.

**Dove finiscono i risultati.** Le installazioni modificano questo computer, non la cartella
dell'incarico. Le installazioni tramite gestore di pacchetti vanno dove le colloca quel
gestore. I clone git con versione fissata e i download di release verificati vanno in
`~/.axoltek-tools` (i binari delle release in `~/.axoltek-tools/bin`, che i launcher
aggiungono al `PATH`). Nulla viene scritto all'interno del repository.

**Tier.** Installare non è un'azione di valutazione e non tocca alcun obiettivo, quindi non ha
un proprio controllo di tier, ma modifica il sistema dell'utente: mostri sempre la prova senza
modifiche e ottenga prima un sì. *Usare* uno strumento Tier 2 (Hashcat, Gophish, CALDERA,
aircrack-ng) contro l'ambiente resta soggetto a `safety-ruleset`.

**Come verificare.** Prema **Aggiorna stato** nella scheda Strumenti di sicurezza (lo
strumento risulta "installato") oppure riesegua `./tools/install.ps1 -List` o
`./tools/check-prereqs.ps1`. Su Windows apra un nuovo terminale perché venga letto il `PATH`
aggiornato. In modalità elenco o categoria entrambi gli installatori terminano con 1 se
un'installazione non è riuscita. Con `-Tool` / `--tool` stampano una riga
`AXOLTEK_RESULT {json}` e terminano con 0 (installato o prova senza modifiche), 1 (non
riuscito), 2 (servono passaggi manuali, nulla installato) o 3 (rifiutato, ad esempio per
mancanza di versione fissata). Consideri qualsiasi codice diverso da zero come "non
installato" e dica chiaramente all'utente quale strumento e perché, invece di dichiarare
completata la configurazione. Anche l'uscita 0 di una prova senza modifiche significa che
non è ancora stato installato nulla; controlli il campo `status` nella riga del risultato.

---

**Lingua.** Risponda nella lingua dell'utente. Comandi, opzioni, nomi di file e nomi delle
skill restano in inglese. Il file `SKILL.md` in inglese fa fede.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.card_tools` | Security Tools | Strumenti di sicurezza |
| `help.tools.title` | Security Tools | Strumenti di sicurezza |
| `gui.tools_refresh` | Refresh status | Aggiorna stato |
| `gui.card_preflight` | Audited Environment Pre-Flight | Pre-verifica ambiente sottoposto ad audit |
| `help.preflight.title` | Environment pre-flight | Pre-verifica dell'ambiente |
<!-- labels:end -->
