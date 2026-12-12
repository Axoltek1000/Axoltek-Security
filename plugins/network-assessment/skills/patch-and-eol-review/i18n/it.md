<!-- translation: lang=it source=plugins/network-assessment/skills/patch-and-eol-review/SKILL.md source-sha256=ee3b94141c51 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisione di patch e fine vita (EOL)

I sistemi non aggiornati e non più supportati sono la debolezza sfruttata con più
regolarità in qualsiasi parco IT: non perché siano sottili, ma perché sono ovunque e facili
da trovare. Questa skill trasforma i dati grezzi sulle versioni in un quadro chiaro di
cosa è indietro, cosa non si può più correggere affatto e cosa correggere per primo.

**Prerequisiti:** ambito superato, obiettivi in `engagement/scope.md`, risultati delle
scansioni autenticate e inventario di `asset-discovery` disponibili, e attività svolta
secondo `safety-ruleset` (questa revisione è Tier 1, analisi in sola lettura).

## Costruire il quadro dello stato delle patch

1. **Partire dai dati con credenziali.** Le scansioni autenticate di `vulnerability-scanning`
   più l'inventario di `asset-discovery` forniscono versioni e livelli di patch realmente
   installati, molto più affidabili delle stime da remoto.
2. **Confrontare versione attuale e installata.** Per ogni sistema operativo e applicazione
   principale, confronti la versione/il livello di patch installato con la baseline
   supportata attuale. Raggruppi per causa principale: "manca l'aggiornamento cumulativo di
   questo mese su 60 host" è un unico rilievo con un numero di sistemi interessati.

## Individuare ciò che è a fine vita e non supportato

- **Sistemi operativi, software, firmware e apparati.** Segnali tutto ciò che ha superato la
  fine vita o la fine del supporto del fornitore: non riceve più aggiornamenti di sicurezza,
  quindi nessuna patch chiuderà mai le sue vulnerabilità future. Includa apparati di rete,
  hypervisor e apparati embedded/OT, facili da dimenticare.
- **Distinguere fine vita da semplice ritardo.** Un sistema indietro ma supportato si può
  aggiornare; un sistema a fine vita richiede sostituzione, isolamento o un'accettazione del
  rischio documentata. Il rimedio è diverso, quindi il rilievo deve dire di quale caso si
  tratta.

## Misurare il ritardo e stabilire le priorità

- **Ritardo delle patch rispetto allo SLA.** Misuri il tempo di applicazione delle patch
  rispetto allo SLA dell'ente e alle finestre di Essential Eight. Un ritardo sistematico è un
  rilievo di processo, distinto da qualsiasi singola patch mancante.
- **Priorità per esposizione + KEV.** Ordini per esposizione reale (esposto su Internet o
  segmentato) e per se la patch mancante corregge una CVE presente in CISA KEV / sfruttata
  attivamente, non solo per CVSS. Una falla sfruttata su un sistema a fine vita esposto è in
  cima alla lista.

## Confermato o potenziale, e quanto sono aggiornati i dati

- **Dire quanto è sicuro ogni risultato.** Una versione letta da un banner di rete è
  `potential`: il servizio potrebbe essere stato corretto con un backport che il banner non
  mostra. Una versione letta accedendo all'host è `likely (credentialed version)` o
  `confirmed (credentialed)`. Li riporti così; non presenti mai una corrispondenza
  potenziale come patch mancante confermata.
- **I risultati con credenziali sostituiscono le stime precedenti.** Quando un controllo con
  credenziali trova la stessa CVE sullo stesso host, il rilievo potenziale viene unito a
  quello. Quando i dati del fornitore mostrano che la correzione è installata, il rilievo
  potenziale viene rimosso ed elencato in "Escluso dal controllo con credenziali". Gli host
  su cui non è stato possibile accedere mantengono i rilievi potenziali, con una nota che ne
  spiega il motivo.
- **Il fine vita richiede versioni lette con credenziali.** Axoltek genera rilievi di fine
  vita solo per gli host a cui ha avuto accesso (dai dati di endoflife.date). Gli host non
  autenticati non vengono mai segnati come a fine vita.
- **Controllare prima l'aggiornamento dei dati.** Le valutazioni su patch e fine vita sono
  aggiornate quanto i dati sulle vulnerabilità scaricati (MSRC per Windows, OSV per le
  distribuzioni Linux, endoflife.date). Se i dati mancano o sono vecchi, lo dica nel report
  invece di affermare che il parco è aggiornato.

## Registrare i rilievi

Scriva ciascuno in `engagement/findings/` nello schema di `risk-scoring`: cosa, dove
(conteggi mascherati dei sistemi interessati), evidenze (riferimento della scansione,
versione, data di fine vita), impatto sul business, rimedio (aggiornamento specifico,
percorso di upgrade, sostituzione o isolamento) e riferimenti ai framework (corrisponde alla
maturità Essential Eight "Patch Operating Systems" e "Patch Applications", CIS Control 7
"Continuous Vulnerability Management", patching NZISM, NIST CSF Identify e Protect). Prenda
gli input da `asset-discovery` e `vulnerability-scanning`; assegni i punteggi tramite
`risk-scoring`; la sequenza tramite `engagement-orchestrator`.

## Salvaguardie

- Questa revisione è un'analisi in sola lettura di dati già raccolti (Tier 1); non applica
  patch, non modifica e non riavvia nulla. Il rimedio passa per il processo di modifica
  dell'ente.
- Non si fidi dei soli banner di versione remoti per dichiarare un fine vita quando esistono
  dati con credenziali: confermi prima di dichiarare un sistema non supportato.
- Gestisca i dettagli su fine vita e patch mancanti (che indicano specifici host deboli)
  secondo `safety-ruleset`; registri l'analisi in `activity-log.md`.

## Eseguirlo con Axoltek

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS).

1. **Questo computer.** In **Stato di aggiornamenti e patch** (chiave dell'etichetta
   `gui.patch_title`, help id `patch`) prema **Controlla ora lo stato degli aggiornamenti**
   (`gui.patch_check`). Legge il livello di patch e gli aggiornamenti in attesa di questo
   computer. In sola lettura, non installa nulla.
2. **Altri computer (Tier 2).** Usi **Guardare dentro i propri computer (controlli con
   credenziali)** (`wiz.cw_title`, help id `cred.wizard`); vedere
   `credentialed-host-collection`. Gli host Windows forniscono build, ultimo aggiornamento e
   aggiornamenti in attesa; gli host Linux le versioni dei pacchetti.
3. **Dati sulle vulnerabilità.** Nel passaggio 5 di quella procedura guidata, **Dati sulle
   vulnerabilità su questo computer** (`wiz.cw_vuln_title`, help id `vulndata`) mostra
   l'età dei dati MSRC, OSV ed endoflife.date. **Scarica i dati più recenti sulle vulnerabilità** (`wiz.cw_vuln_download`) li aggiorna; **Ricontrolla**
   (`wiz.cw_vuln_refresh`) rilegge lo stato. Vedere `vulnerability-content-and-correlation`.
4. **Ricontrollare senza contattare gli host.** In **Risultati con credenziali**
   (`wiz.cw_res_title`, help id `cred.results`), **Ricontrolla con i dati più recenti sulle vulnerabilità** (`wiz.cw_rematch_btn`) riesegue il confronto offline e il report.

**CLI.** Eseguire dalla radice del repository; i moduli `python -m` si eseguono dalla
cartella `tools`.

| Attività | Comando |
|---|---|
| Stato delle patch di questo computer | `python -m axoltek.patch.os_patch --engagement ../engagement` (facoltativo `--now YYYY-MM-DD`) |
| Scaricare i dati sulle vulnerabilità (rete, solo feed pubblici) | `./tools/Update-Utilities.ps1 -UpdateVulnContent` |
| Mostrare quanto sono aggiornati i dati (senza rete) | `python -m axoltek.intel.vuln_content_sync --status` |
| Controllo di fine vita (offline) | `python -m axoltek.intel.eol ../engagement` (aggiungere `--sync` per scaricare prima i dati di endoflife.date) |
| Rieseguire tutto il confronto offline e il report | `./tools/runner/run-engagement.ps1 -ScopePath engagement/scope.json -EngagementDir engagement -RematchOnly` |

**Dove finiscono i risultati (cartella dell'incarico).**

- `assets/patch-posture.json` e `findings/F-PATCH-*.md`: questo computer.
- `assets/remote-patch-results.json` e `findings/f-patch-remote-*.md`: host Windows
  raggiunti tramite WinRM (id dei controlli `credentialed-os-patch-age`,
  `credentialed-pending-updates`).
- `findings/f-eol-*.md`: fine del supporto del fornitore (id del controllo
  `credentialed-eol`).
- `assets/host-vuln-status.json` e `findings/f-vuln-cred-*.md`: correzioni mancanti per host.
- I dati scaricati restano in `data/intel-cache/` su questo computer, fuori dall'incarico, e
  non vengono mai distribuiti.

**Tier.** Leggere questo computer e analizzare i dati raccolti è Tier 1. Accedere ad altri
host è Tier 2 con un registro di autorizzazione scritto. Non chieda mai all'utente di
digitare una password o una chiave nella chat; l'interfaccia grafica raccoglie i dati di
accesso per una sola esecuzione.

**Come verificare.** Ogni rilievo ha una riga `confidence`: controlli che i rilievi
potenziali non siano descritti come confermati. Esegua
`python -m axoltek.intel.vuln_content_sync --status` e citi le date `as_of` nel report.
L'elenco "Escluso dal controllo con credenziali" del report spiega ogni rilievo potenziale
scomparso.

---

**Lingua.** Risponda nella lingua dell'utente. Comandi, opzioni, nomi di file e nomi delle
skill restano in inglese. Il file `SKILL.md` in inglese fa fede.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.patch_title` | Patch & Update Status | Stato di aggiornamenti e patch |
| `help.patch.title` | Patch & Update Status | Stato di aggiornamenti e patch |
| `gui.patch_check` | Check my patch status now | Controlla ora lo stato degli aggiornamenti |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Guardare dentro i propri computer (controlli con credenziali) |
| `help.cred.wizard.title` | Look inside your computers | Guardare dentro i propri computer |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | Dati sulle vulnerabilità su questo computer |
| `help.vulndata.title` | Vulnerability data | Dati sulle vulnerabilità |
| `wiz.cw_vuln_download` | Download the latest vulnerability data | Scarica i dati più recenti sulle vulnerabilità |
| `wiz.cw_vuln_refresh` | Check again | Ricontrolla |
| `wiz.cw_res_title` | Credentialed results | Risultati con credenziali |
| `help.cred.results.title` | Credentialed results | Risultati con credenziali |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | Ricontrolla con i dati più recenti sulle vulnerabilità |
<!-- labels:end -->
