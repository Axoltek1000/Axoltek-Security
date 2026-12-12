<!-- translation: lang=it source=plugins/security-architecture/skills/threat-intel-and-vuln-prioritisation/SKILL.md source-sha256=02a7d90eaa27 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Threat intelligence e prioritizzazione delle vulnerabilità (Threat Intel and Vulnerability Prioritisation)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Un punteggio base CVSS dice quanto grave potrebbe essere una falla in teoria; non dice nulla
sul fatto che qualcuno la stia sfruttando. Questa skill arricchisce i rilievi dell'ambiente
con la threat intelligence (stato di sfruttamento noto e probabilità di sfruttamento), così
l'organizzazione applica prima le patch che contano, invece di inseguire punteggi CVSS alti che
nessun attaccante usa.

**Prerequisiti:** il controllo del perimetro è superato e i rilievi di
`vulnerability-scanning` e `patch-and-eol-review` sono disponibili in `engagement/findings/`.
Si tratta di un'analisi in sola lettura di dati già raccolti (Tier 1) nel rispetto di
`safety-ruleset`.

## Arricchire i rilievi

1. **Prima CISA KEV.** Tutto ciò che compare nel catalogo Known Exploited Vulnerabilities viene
   sfruttato attivamente: va corretto per primo, indipendentemente dal CVSS.
2. **Aggiungere EPSS.** L'Exploit Prediction Scoring System di FIRST fornisce la probabilità
   che una CVE venga sfruttata a breve; usarlo per ordinare la lunga coda che non è (ancora) in
   KEV.
3. **Dati di correzione del fornitore prima delle stime NVD.** Dove gli host sono stati letti
   con credenziali, usare i dati di correzione del fornitore stesso: Microsoft Security
   Response Center (MSRC) per Windows, i bollettini delle distribuzioni di OSV.dev per i
   pacchetti Linux (mai NVD per i pacchetti Linux: le distribuzioni riportano le correzioni
   sulle versioni precedenti, quindi gli intervalli di versione NVD danno falsi positivi) ed
   endoflife.date per i prodotti che non ricevono più alcuna correzione.
4. **Condivisione facoltativa dell'intelligence.** MISP può acquisire e correlare IOC e
   intelligence della comunità, dove l'organizzazione partecipa a una comunità di condivisione.
   Gli strumenti qui sono gestiti dal team e indicati a titolo di esempio.

## Valutare quanto è certo ogni rilievo

Dare priorità in base alla solidità delle evidenze oltre che allo sfruttamento. Axoltek
etichetta ogni rilievo CVE con il suo grado di confidenza:

- **confirmed (credentialed)**: la versione installata è stata letta sull'host e i dati del
  fornitore dicono che è vulnerabile. Intervenire prima su questi.
- **likely (credentialed version)**: la versione è stata letta sull'host, ma la corrispondenza
  è meno precisa (ad esempio un'installazione per singolo utente o una mappatura del prodotto
  approssimativa).
- **potential (version-based)**: dedotto solo da un banner di rete. Non definirlo mai
  confermato. Una successiva lettura con credenziali lo conferma (unito in un unico rilievo),
  lo esclude (elencato nell'appendice degli esclusi del report, non eliminato) oppure lo lascia
  irrisolto.

Una CVE elencata in KEV ma solo "potential" va comunque *verificata* con urgenza, ma l'azione è
"confermare sull'host", non "questo host è compromesso".

## Decidere con una logica in stile SSVC

Combinare tre assi in una decisione, non in un singolo numero:

- **Sfruttamento**: attivo (KEV) / EPSS alto / nessuno osservato.
- **Esposizione**: esposto su internet, segmentato o solo interno.
- **Impatto sul business**: criticità del sistema e dei dati interessati.

Tradurre la combinazione in **agire subito / pianificare / rinviare**. Una falla sfruttata
nota su un sistema critico esposto richiede di agire subito anche con CVSS moderato; un
problema con CVSS alto su un host isolato e di scarso valore, con EPSS quasi nullo, può essere
pianificato o rinviato.

## Registrare i rilievi

Riportare l'arricchimento in `engagement/findings/` secondo lo schema di `risk-scoring`:
aggiungere a ogni rilievo interessato lo stato KEV, il percentile EPSS, la decisione in stile
SSVC e la motivazione, adeguando la gravità di conseguenza. Riferimenti ai framework: CISA KEV,
FIRST EPSS, SSVC, NIST CSF Identify, CIS Control 7 "Continuous Vulnerability Management".
Questa skill integra e alimenta esplicitamente `risk-scoring`: modifica gravità e sequenza, non
crea un insieme separato di rilievi. Pianificare la sequenza tramite `engagement-orchestrator`.

## Tutele

- È solo un'analisi dei rilievi esistenti (Tier 1); non scansiona, non sonda e non sfrutta
  nulla per confermare la sfruttabilità.
- La threat intelligence invecchia in fretta: registrare la data dello snapshot KEV/EPSS,
  così un arricchimento datato non viene mai scambiato per attuale. Un'intelligence più vecchia
  di 7 giorni non deve essere descritta come attuale.
- L'esistenza di una proof of concept pubblica, da sola, non aumenta mai la priorità né
  accorcia una scadenza; basare la decisione su KEV, EPSS, esposizione e impatto.
- Considerare sensibile l'informazione su quali sistemi specifici presentano falle sfruttate;
  trattarla secondo `safety-ruleset` e registrare l'analisi in `activity-log.md`.

## Eseguirlo con Axoltek

La maggior parte avviene automaticamente: ogni generazione del report arricchisce ciascun
rilievo CVE con lo stato CISA KEV, il punteggio EPSS e una decisione in stile SSVC presi dalla
cache di intelligence offline (`data/intel-cache/`). Il Suo compito è mantenere i dati
aggiornati e leggere il risultato con onestà.

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS).

1. Controlli l'indicatore **INTEL** sulla scheda **Difesa dagli avversari che usano l'IA**
   (`aad.title`, help id `aad`). FRESH = meno di 24 ore, STALE = fino a 7 giorni, NOT CURRENT =
   più vecchio. Quando non è FRESH, aggiorni prima di fare affidamento sull'ordinamento.
2. Nella procedura guidata con credenziali, il passo 5 mostra **Dati sulle vulnerabilità su
   questo computer** (`wiz.cw_vuln_title`, help id `vulndata`). **Scarica i dati più recenti sulle vulnerabilità** (`wiz.cw_vuln_download`) scarica i dati pubblici MSRC, OSV ed
   endoflife.date. Vengono scaricati solo dati pubblici; non viene inviato nulla sulla rete.
3. Dopo un download, prema **Ricontrolla con i dati più recenti sulle vulnerabilità**
   (`wiz.cw_rematch_btn`) in **Risultati con credenziali** (help id `cred.results`). Riesegue
   le corrispondenze offline, senza un nuovo accesso.
4. Apra il report da **04 · Deliverable & hub dirigenziale** (`gui.card_deliverables`, help id
   `deliverables`). I rilievi mostrano KEV, EPSS, la decisione SSVC e il badge di confidenza.

Non esiste ancora un pulsante nell'interfaccia grafica per la corsia rapida KEV o per i feed
dei bollettini governativi; usi la CLI qui sotto.

**CLI.** Eseguire dalla radice del repository. Prima dei comandi `python -m axoltek...`,
impostare `$env:PYTHONPATH='tools'` in PowerShell o `PYTHONPATH=tools` in bash.

| Attività | Comando |
|---|---|
| Aggiornare KEV, elenco dei nodi di uscita Tor e abuse.ch Feodo | `./tools/Update-Utilities.ps1 -UpdateThreatIntel` |
| Aggiornare EPSS e l'indice prodotti NVD | `./tools/Update-Utilities.ps1 -UpdateCveFeed` |
| Aggiornare MSRC, OSV ed endoflife.date | `./tools/Update-Utilities.ps1 -UpdateVulnContent` oppure `python -m axoltek.intel.vuln_content_sync` |
| Mostrare l'aggiornamento dei dati sulle vulnerabilità (senza rete) | `python -m axoltek.intel.vuln_content_sync --status` |
| Ricontrollare offline un incarico | `python -m axoltek.intel.host_vuln_match <eng> --rematch` |
| Elenco di emergenza KEV con scadenze (offline) | `python -m axoltek.intel.kev_fastlane <eng>`; aggiungere `--delta-only` per le CVE aggiunte dall'ultimo snapshot KEV |
| Scaricare i bollettini governativi, poi confrontarli con l'inventario | `python -m axoltek.intel.advisories --update`, poi `python -m axoltek.intel.advisories --engagement <eng>` |
| Rigenerare il report con il nuovo arricchimento | `python -m axoltek.report.cli render <eng>` |

I download sono espliciti e richiedono l'accesso a internet. Le corrispondenze e la
generazione del report sono offline.

**Dove finiscono i risultati.** Cache dei feed: `data/intel-cache/` (solo in fase di
esecuzione, mai distribuite; aggiornamento in `data/intel-cache/manifest.json`). Per incarico:
`<eng>/assets/host-vuln-status.json` (stato per host e per CVE),
`<eng>/findings/f-vuln-cred-*.md` (con credenziali), `<eng>/findings/f-vuln-*.md`
(potenziali, basati sui banner), `<eng>/findings/f-eol-*.md` (fine supporto),
`<eng>/intel/kev-emergency.json` e `<eng>/intel/kev-version-checks.json` (corsia rapida),
`<eng>/intel/advisory-matches.json` (bollettini). La vista arricchita è in `<eng>/report/`.

**Tier.** Tier 1. Scaricare feed pubblici non tocca alcun obiettivo; tutte le corrispondenze
sono locali.

**Come verificare.** `vuln_content_sync --status` e l'indicatore INTEL danno l'età di ciascun
feed. La corsia rapida stampa `KEV emergency items: N`; ogni voce ha una scadenza in ore (per
impostazione predefinita 24 h per KEV collegate a ransomware, 48 h per gli asset esposti su
internet, 7 giorni per quelli interni). Nel report, verifichi che i rilievi elencati in KEV
riportino il contrassegno KEV e che i rilievi "potential" non siano descritti come confermati.
Se un feed manca, dica che il controllo collegato non è stato valutato.

---

**Lingua.** Se l'utente scrive in italiano, risponda in italiano, usando la formulazione di
questo file e le etichette esatte dell'interfaccia grafica riportate nella tabella seguente.
Comandi, opzioni, nomi di file e nomi delle skill restano in inglese.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `aad.title` | AI-Adversary Defence | Difesa dagli avversari che usano l'IA |
| `help.aad.title` | AI-Adversary Defence | Difesa dagli avversari che usano l'IA |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | Dati sulle vulnerabilità su questo computer |
| `help.vulndata.title` | Vulnerability data | Dati sulle vulnerabilità |
| `wiz.cw_vuln_download` | Download the latest vulnerability data | Scarica i dati più recenti sulle vulnerabilità |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | Ricontrolla con i dati più recenti sulle vulnerabilità |
| `help.cred.results.title` | Credentialed results | Risultati con credenziali |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
<!-- labels:end -->