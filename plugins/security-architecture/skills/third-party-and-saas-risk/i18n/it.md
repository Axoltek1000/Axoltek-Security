<!-- translation: lang=it source=plugins/security-architecture/skills/third-party-and-saas-risk/SKILL.md source-sha256=7fdc068f3ef4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Rischio di terze parti e SaaS (Third-Party and SaaS Risk)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

La sicurezza di un'organizzazione è forte quanto il fornitore più debole che ne detiene i dati
o è collegato al suo tenant. È un'area sempre più sottoposta ad audit nella pubblica
amministrazione, e l'anello debole è spesso una piccola app SaaS collegata o un'integrazione
con permessi eccessivi che nessuno gestisce. Questa skill ricostruisce il quadro di questa
superficie d'attacco esterna e valuta quanto bene è governata ogni dipendenza.

**Prerequisiti:** il controllo del perimetro è superato; fornitori, SaaS e integrazioni nel
perimetro sono indicati in `engagement/scope.md`; contratti, attestazioni ed esportazioni del
tenant sono disponibili. Si tratta di una revisione di governance e documenti (Tier 1) nel
rispetto di `safety-ruleset`: non tocca alcun sistema di terze parti.

## Inventariare fornitori, SaaS e integrazioni

- Elencare fornitori, prodotti SaaS e integrazioni, e i dati che ciascuno detiene o a cui
  accede (classificazione, dati personali, se è critico per l'organizzazione).
- Enumerare le concessioni ad applicazioni OAuth e le connessioni dei service principal nel
  tenant, ricavandole da `entra-m365-review`, e segnalare i consensi con permessi eccessivi,
  inutilizzati o non attribuiti.

## Valutare la postura di sicurezza dei fornitori

- **Attestazioni prima dei questionari.** Preferire un SOC 2 Type II o un certificato ISO 27001
  in corso di validità; usare questionari strutturati (ad es. SIG) dove non esistono. Annotare
  perimetro e data: un'attestazione scaduta o con perimetro ristretto è una lacuna.
- **Contratto e obblighi.** Verificare clausole di sicurezza, tempi di notifica delle
  violazioni, diritto di audit e divulgazione dei sub-responsabili.
- **Residenza e sovranità dei dati.** Confermare dove vengono conservati e trattati i dati
  della pubblica amministrazione neozelandese rispetto ai requisiti di sovranità e alle
  aspettative NZ PSR.

## Valutare il rischio di concentrazione e dipendenza

Individuare i singoli punti critici di guasto: un fornitore su cui poggiano molti servizi, o
un fornitore a monte condiviso da cui dipendono diversi fornitori. La concentrazione è un
rilievo a sé, distinto dalla postura di un singolo fornitore.

## Registrare i rilievi

Scrivere ciascun rilievo in `engagement/findings/` secondo lo schema di `risk-scoring`: che
cosa, dove (fornitore/integrazione e dati detenuti), evidenza (riferimento all'attestazione,
record del consenso, clausola contrattuale), impatto sul business, risoluzione (revocare o
ridimensionare un consenso, ottenere un'attestazione, aggiungere una clausola contrattuale,
ridurre una dipendenza) e riferimenti ai framework (NIST CSF Govern — Cyber Supply Chain Risk
Management, NIST SP 800-161, requisiti sui fornitori NZISM e NZ PSR, CIS Control 15 "Service
Provider Management"). Assegnare il punteggio tramite `risk-scoring`; pianificare la sequenza
tramite `engagement-orchestrator`.

## Tutele

- Non testare, scansionare o sondare mai attivamente i sistemi di una terza parte senza
  l'autorizzazione di quella parte: qui è fuori perimetro e appartiene a un incarico separato
  e autorizzato. Questa skill esamina documenti, contratti e il tenant dell'organizzazione
  stessa.
- Basare i giudizi sulla postura su evidenze (attestazioni, contratti), non sul marketing dei
  fornitori.
- Trattare gli elenchi dei fornitori e i dettagli sui dati detenuti secondo `safety-ruleset`;
  registrare la revisione in `activity-log.md`.

## Eseguirlo con Axoltek

**Solo metodologia, nessuna automazione integrata.** Axoltek non raccoglie attestazioni dei
fornitori, non esamina contratti e non inventaria i SaaS collegati. Svolga questa revisione a
mano e scriva Lei stesso i risultati come rilievi. Due parti della piattaforma aiutano:

- **Le evidenze lato tenant su OAuth e service principal** provengono da `entra-m365-review` e
  `non-human-identity-and-oauth-review`. Attenzione al limite: l'attività Tier 2
  `T2-NHI-OAUTH-01` conta solo gli account di servizio legacy di Active Directory. Registra che
  service principal e concessioni di consenso OAuth **non** sono stati valutati, quindi non la
  presenti mai come revisione dei consensi.
- **Mappatura sui framework nel report.** I rilievi che scrive vengono mappati sui controlli
  tramite la scelta dei framework del report. Framework utili qui sono `ISO-27001-2022`
  (rapporti con i fornitori), `SOC2-TSC` e `NIST-CSF-2.0` (Govern, rischio della catena di
  fornitura).

**Percorso nell'interfaccia grafica.** In **04 · Deliverable & hub dirigenziale**
(`gui.card_deliverables`, help id `deliverables`), apra **Framework nel report**
(`wiz.fw_title`, help id `frameworks`), selezioni i framework e prema **Salva la scelta dei framework** (`wiz.fw_save`). La mappatura mostra come i rilievi si collegano ai controlli. Non
è una certificazione né un parere di audit.

**CLI.** Eseguire dalla radice del repository. Prima dei comandi `python -m axoltek...`,
impostare `$env:PYTHONPATH='tools'` in PowerShell o `PYTHONPATH=tools` in bash.

| Attività | Comando |
|---|---|
| Generare il report con i framework scelti | `python -m axoltek.report.cli render <eng> --frameworks ISO-27001-2022,SOC2-TSC` |

**Dove finiscono i risultati.** Scriva ogni rilievo sui fornitori come file Markdown in
`<eng>/findings/` secondo lo schema di `risk-scoring`; tenga contratti e attestazioni fuori
dalla cartella dell'incarico, a meno che il cliente non ne consenta l'inserimento, e li citi
per nome e data. Il report viene generato in `<eng>/report/`.

**Tier.** Tier 1: revisione di documenti e contratti più i dati del tenant
dell'organizzazione. Nessun sistema di terze parti viene mai contattato.

**Come verificare.** Rigeneri il report e controlli che ogni rilievo sui fornitori compaia con
il suo riferimento di evidenza e la data dell'attestazione su cui si basa. Ogni fornitore senza
evidenze aggiornate deve risultare come lacuna, non come "conforme".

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
<!-- labels:end -->
