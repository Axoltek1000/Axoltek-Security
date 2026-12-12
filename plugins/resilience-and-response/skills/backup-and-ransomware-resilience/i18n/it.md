<!-- translation: lang=it source=plugins/resilience-and-response/skills/backup-and-ransomware-resilience/SKILL.md source-sha256=65c4762fe0c4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Backup e resilienza al ransomware (Backup and Ransomware Resilience)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

L'unica misura onesta della resilienza al ransomware è sapere se l'organizzazione può
ripristinare, abbastanza in fretta, da copie che l'attaccante non può raggiungere. Questa skill
valuta tale capacità di recupero esaminando il progetto dei backup, la copertura e, soprattutto,
le evidenze che i ripristini siano stati davvero testati. Un backup mai ripristinato è una
speranza, non un controllo.

**Prerequisiti:** il controllo del perimetro è superato; i sistemi di backup nel perimetro,
l'inventario dei sistemi critici e i record dei test di ripristino sono indicati in
`engagement/scope.md`; si opera nel rispetto di `safety-ruleset`. Esaminare la configurazione
dei backup, la documentazione e le evidenze dei test di ripristino è Tier 1 (sola lettura,
autonomo). **La resilienza si valuta SOLO tramite revisione.** Simulare un ransomware, cifrare
o eliminare dati reali, distribuire malware di prova o provocare un evento distruttivo
nell'ambiente è Vietato a ogni Tier, senza eccezioni.

## Valutare il progetto dei backup rispetto a 3-2-1-1-0

Esaminare il progetto, sulla base di configurazione e documentazione:

- **3 copie, 2 supporti, 1 fuori sede**: almeno tre copie dei dati, su due tipi di supporto
  diversi, di cui una conservata fuori sede. Verificarlo dalla configurazione, non dalla
  brochure del fornitore.
- **1 offline/immutabile**: almeno una copia air-gapped o immutabile (WORM / object-lock),
  così un attaccante con accesso al dominio non può cifrarla o eliminarla.
- **0 errori di ripristino**: i ripristini sono stati testati e si completano senza errori. È
  il numero più importante e quello che più spesso manca.

## Valutare copertura, obiettivi e protezione del sistema di backup

- **Copertura.** Verificare che i backup includano davvero i sistemi e i dati critici da cui
  dipende l'attività (identità, applicazioni chiave, database, configurazione e dati cloud), non
  solo i file server più semplici.
- **RPO/RTO rispetto alle esigenze.** Confrontare gli obiettivi di punto e di tempo di
  ripristino con la tolleranza dichiarata dall'attività. Un RPO di 24 ore su un sistema che non
  può perdere nemmeno un'ora è un rilievo, per quanto buoni siano per il resto i backup.
- **Proteggere il sistema di backup stesso.** I backup sono un bersaglio primario del
  ransomware: verificare credenziali separate, che l'infrastruttura di backup non sia unita
  allo stesso dominio AD che protegge, la MFA sulle console di backup e una raggiungibilità di
  rete limitata. Gli attaccanti eliminano i backup prima di cifrare.

## Valutare i ripristini testati (l'evidenza decisiva)

- Richiedere evidenze dei ripristini effettivamente eseguiti: date, perimetro, chi li ha
  eseguiti, tempo impiegato e se hanno rispettato l'RTO. Preferire esercitazioni di recupero
  completo del sistema in ambiente isolato ai controlli a campione su singoli file.
- Verificare che la procedura testata corrisponda a ciò che il piano di risposta agli incidenti
  presuppone: questo si collega direttamente a `incident-response-readiness`, dove il recupero
  è una fase del ciclo di vita.
- Approccio gestito dal team, a titolo di esempio: esaminare i report del prodotto di backup,
  le impostazioni di immutabilità e object-lock e i record delle esercitazioni di ripristino.
  Nessuno strumento fa detonare o cifra alcunché; le conclusioni sulla resilienza derivano da
  configurazione ed evidenze.

## Registrare i rilievi

Scrivere ciascun rilievo in `engagement/findings/` secondo lo schema di `risk-scoring`: che
cosa, dove (riferimento mascherato a sistema/repository), evidenza (estratto di configurazione,
impostazione di immutabilità o record di un test di ripristino; mai output di un attacco
simulato), impatto sul business (dati non recuperabili, superamento dell'RTO, backup eliminabili
da un intruso), risoluzione e riferimenti ai framework: ASD Essential Eight "Regular Backups"
(livello di maturità 0-3); NIST CSF 2.0 Recover; CIS Control 11 (Data Recovery); NZISM; NZ PSR.
Eliminare i duplicati per causa principale e marcare gli elementi non verificati come
`candidate` (plausibile).

## Tutele

- Non simulare mai un ransomware, non cifrare o eliminare dati reali e non provocare eventi
  distruttivi (Vietato a ogni Tier). La resilienza si giudica da progetto, configurazione ed
  evidenze dei test di ripristino: qui nulla fa detonare alcunché.
- Sola lettura dall'inizio alla fine: durante la valutazione non avviare ripristini che
  sovrascrivono la produzione, non modificare le pianificazioni dei backup e non cambiare la
  conservazione.
- Non esportare dati di backup fuori sede; lavorare su report e campioni mascherati concordati,
  e trattare eventuali segreti acquisiti secondo `safety-ruleset`. Registrare i passi della
  revisione in `activity-log.md`.
- Collegamento a `incident-response-readiness` per la fase di recupero; punteggio tramite
  `risk-scoring`, confronto tramite `maturity-benchmark` e report a `engagement-orchestrator`.

## Eseguirlo con Axoltek

**Solo metodologia, nessuna automazione integrata per la revisione dei backup in sé.** Oggi
nessun collettore Axoltek legge i prodotti di backup, le impostazioni di immutabilità o
object-lock o i record dei test di ripristino. I controlli Tier 2 con credenziali
(`credentialed-host-collection`) leggono aggiornamenti e impostazioni di sicurezza dei computer
Windows e Linux; non esaminano i job di backup. Svolga questa revisione a mano seguendo i passi
sopra, poi usi Axoltek per registrare, mappare e consegnare i risultati.

**Ottenere le evidenze.** Chieda all'utente di aprire personalmente la console di backup e di
esportare in un file i report su job, copertura, immutabilità ed esercitazioni di ripristino.
Non gli chieda mai di condividere una password della console di backup o di un account di
servizio e non ne digiti mai una in un comando. Se un report mostra segreti o dati personali, li
mascheri prima che finiscano in `engagement/evidence/`.

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS) e vada alla scheda **04 · Deliverable & hub dirigenziale**
(chiave dell'etichetta `gui.card_deliverables`, help id `deliverables`).

1. In **Framework nel report** (`wiz.fw_title`, help id `frameworks`), selezioni i framework
   che coprono i backup, ad esempio ASD Essential Eight (Regular backups), NIST CSF 2.0
   (Recover) e CIS Controls v8 (Control 11), poi prema **Salva la scelta dei framework**
   (`wiz.fw_save`). Questo mappa i rilievi sui controlli. Non è una certificazione né un
   verdetto di conformità.
2. In **Pacchetto di evidenze per l'auditor** (`wiz.pack_title`, help id `auditorpack`), prema
   **Crea il pacchetto di evidenze per l'auditor** (`wiz.pack_build`) per consegnare a un
   auditor le evidenze dei test di ripristino con impronte che rendono evidente ogni
   manomissione. Selezioni **Includere i file di evidenza** solo se l'auditor ne ha bisogno e
   Lei è autorizzato a condividerli.

**CLI.** Eseguire dalla cartella `tools`:

| Attività | Comando |
|---|---|
| Report con i framework sui backup | `python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,NIST-CSF-2.0,CIS-Controls-v8` |
| Versione per il consiglio di amministrazione o per l'assicuratore | aggiungere `--variant board` oppure `--variant insurer` (gli assicuratori chiedono dei ripristini testati) |
| Pacchetto di evidenze per l'auditor | `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ASD-Essential-Eight,NIST-CSF-2.0 --lang en` |
| Checklist di conservazione dei log (condivisa con la risposta agli incidenti) | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |

**Dove finiscono i risultati.** I Suoi rilievi vanno in `engagement/findings/`, le esportazioni
di supporto in `engagement/evidence/`. Il report viene scritto in
`engagement/report/posture-report.html` (e `.md`), il pacchetto in
`engagement/report/auditor-evidence-pack.zip`, la checklist di conservazione in
`engagement/response/log-retention-assessment.json`.

**Tier.** Tier 1: solo revisione di configurazione e documenti. Qui nulla ripristina, cifra,
elimina o simula un attacco.

**Come verificare.** Apra il report e controlli che ogni rilievo sui backup compaia con la sua
mappatura Essential Eight / CSF / CIS e la confidenza corretta (un ripristino di cui ha visto le
evidenze è confermato; un'affermazione senza record di ripristino resta `candidate`). Apra il
pacchetto di evidenze e verifichi che il suo manifesto elenchi i file dei test di ripristino che
ha aggiunto.

---

**Lingua.** Se l'utente scrive in italiano, risponda in italiano, usando la formulazione di
questo file e le etichette esatte dell'interfaccia grafica riportate nella tabella seguente.
Comandi, opzioni, nomi di file e nomi delle skill restano in inglese.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
| `wiz.fw_title` | Frameworks in the report | Framework nel report |
| `help.frameworks.title` | Frameworks in the report | Framework nel report |
| `wiz.fw_save` | Save framework choice | Salva la scelta dei framework |
| `wiz.pack_title` | Findings pack for an auditor | Pacchetto dei rilievi per l'auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacchetto di evidenze per l'auditor |
| `wiz.pack_build` | Build auditor evidence pack | Crea il pacchetto di evidenze per l'auditor |
<!-- labels:end -->