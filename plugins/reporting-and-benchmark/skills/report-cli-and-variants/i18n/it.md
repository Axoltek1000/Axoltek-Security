<!-- translation: lang=it source=plugins/reporting-and-benchmark/skills/report-cli-and-variants/SKILL.md source-sha256=c7dc16b27bc8 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# CLI dei report e versioni per i destinatari (Report CLI and Audience Versions)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Ogni esecuzione di Axoltek termina con un report, ma spesso serve di nuovo: in un'altra lingua,
per un lettore diverso, con altri framework, o dopo che un analista ha modificato un rilievo.
Rigenerarlo è sicuro e rapido perché legge solo la cartella dell'incarico. Non contatta mai un
obiettivo, quindi non richiede alcun tier né nuovi permessi.

Usi `posture-report-generator` per sapere che cosa deve dire un buon report. Usi questa skill
per sapere **come produrre i file**.

## Che cosa si può generare

| Output | A che cosa serve | File nella cartella dell'incarico |
|---|---|---|
| Report di postura | Il deliverable completo: sintesi esecutiva, registro dei rischi, percorsi di attacco, maturità, roadmap, copertura | `report/posture-report.html`, `report/posture-report.md` |
| Piano di risoluzione | Passaggi in linguaggio semplice in ordine di priorità (Tier 1 guidato, Tier 2 assistito, revisione prima dell'esecuzione) | `report/remediation-report.html` |
| Modello dei fatti | Ogni numero mostrato dal report, in JSON; altri strumenti lo leggono | `report/report-model.json` |
| Versione `board` | Una pagina per gli amministratori: le poche cose che contano | `report/variant-board.html` |
| Versione `regulator` | Per un'autorità di controllo o un revisore; sceglie i framework da `reporting.jurisdictions` e `reporting.sectors` in `scope.json` | `report/variant-regulator.html` |
| Versione `insurer` | Risposte alle domande più comuni delle assicurazioni cyber | `report/variant-insurer.html` |
| Versione `itadmin` | Un elenco di cose da fare del lunedì mattina per l'amministratore IT | `report/variant-itadmin.html`, `report/variant-itadmin.md` |
| Versione `auditor` | La pagina iniziale HTML del pacchetto di evidenze per l'auditor | `report/variant-auditor.html` |

Tutte le versioni sono generate dallo stesso modello dei fatti, quindi i loro numeri coincidono
sempre con il report principale. L'interfaccia grafica offre board, regulator/auditor, insurer
e IT admin; la pagina iniziale `auditor` si genera dalla riga di comando.

## Lingue

Il testo del report può essere prodotto in `en`, `es`, `fr`, `de`, `it`, `pt`, `ja`, `ko`,
`zh-Hans` e `zh-Hant`. Titoli, etichette e banner provengono dal catalogo di stringhe
revisionato. Gli id dei controlli, le attribuzioni dei framework, i comandi e i nomi dei file
restano in inglese. I titoli dei controlli dei framework per ora sono dati in inglese (i titoli
per lingua sono previsti nei file di dati dei controlli), quindi un report tradotto può
mostrare un titolo di controllo in inglese accanto a titoli tradotti; spieghi al lettore che è
normale.

## Mascheramento (chi può vedere i nomi)

A meno che `scope.json` non imposti `reporting.credentialDisclosure` a `full`, i nomi degli
account, i nomi delle reti Wi-Fi e i nomi host trovati durante l'incarico vengono sostituiti da
token stabili come `ACCT-01`, `SSID-01` e `HOST-01` in ogni file di report e in ogni versione.
La mappa dei token viene scritta in `assets/report-mask-map.json`, fuori da `report/`, così non
viene condivisa per errore. La conservi presso chi esegue la valutazione. Non passi a `full`
solo per rendere un report "più leggibile"; serve l'approvazione descritta in
`posture-report-generator`.

## Eseguirlo con Axoltek

- **Interfaccia grafica:**
  - Il report viene generato automaticamente alla fine di un'esecuzione (`gui.btn_run`, "Avvia
    valutazione sicurezza"; help id `run.controls`) nella lingua scelta nel menu delle lingue
    dell'interfaccia grafica.
  - Apra i file nella scheda `gui.card_deliverables` ("04 · Deliverable & hub dirigenziale";
    help id `deliverables`).
  - Generi le versioni per i lettori nella scheda "Difesa dagli avversari che usano l'IA"
    (`aad.title`), sezione `aad.var_title` "Versioni del report per i destinatari" (help id
    `aad.variants`): selezioni `aad.var_board`, `aad.var_regulator`, `aad.var_insurer` o
    `aad.var_itadmin`, poi prema `aad.var_build`. Serve prima un report completato.
  - Scelga le viste delle lacune per framework in `wiz.fw_title` "Framework nel report" (help id
    `frameworks`), poi rigeneri.
- **CLI** (PowerShell, dalla radice del repository, dopo `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Full rebuild in Spanish, plus board and IT-admin versions
  python -m axoltek.report.cli render ./engagement --lang es --variant board,itadmin
  # Every version at once
  python -m axoltek.report.cli render ./engagement --variant all
  # Gap views for chosen frameworks (exact keys; an unknown key stops with exit code 2)
  python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,PCI-DSS-4.0.1
  # Rebuild without updating the finding lifecycle (safe for a quick look)
  python -m axoltek.report.cli render ./engagement --no-lifecycle-write
  # Facts only
  python -m axoltek.report.cli model ./engagement
  # The PowerShell wrapper used by the runner (adds the dry-run file names)
  ./tools/build-report.ps1 -EngagementDir ./engagement -Lang fr -Variant board
  ./tools/build-report.ps1 -EngagementDir ./engagement -DryRun
  ```

  `--demo-mode` (o `-DemoMode`) serve solo per i dati di esempio inclusi; aggiunge il banner
  DEMO DATA. Non lo usi mai su un incarico reale.
- **Dove finiscono i risultati:** vedere la tabella sopra. Una prova a vuoto (dry run) scrive
  solo `report/posture-report.dryrun.md` e `.dryrun.html` e non sostituisce mai il report reale.
  I dettagli dei rilievi (titoli, descrizioni, passaggi per la correzione) restano in inglese in
  tutte le lingue, e ogni report tradotto lo indica all'inizio; dica al lettore che è previsto.
- **Tier:** nessuno necessario. La rigenerazione legge solo la cartella dell'incarico.
- **Verificare il risultato:**
  1. Il comando stampa una riga per ogni file scritto; li apra tutti.
  2. Il numero di rilievi nella sintesi esecutiva è uguale al registro dei rischi in
     `report/report-model.json`.
  3. Cerchi in una copia condivisa un nome host o un nome account reale dell'incarico; con il
     mascheramento attivo deve trovare solo token.
  4. I domini non testati dall'esecuzione riportano "Non valutato"; le viste delle lacune
     riportano "Indicatore di allineamento, non certificazione".

## Regole

- Rigenerare, non modificare a mano. Se un numero è sbagliato, correggere il file del rilievo o
  lo stato dell'analista, poi rigenerare, così il modello dei fatti e ogni versione restano
  allineati.
- Condividere la versione più breve che risponde alla domanda del lettore. Il consiglio di
  amministrazione non ha bisogno dei nomi host; l'amministratore IT sì.
- Ogni report contiene dettagli sensibili sulla rete. Non inserire mai i report in git e non
  incollarne mai il contenuto in una chat con un servizio cloud, a meno che l'utente non sia
  d'accordo.

**Lingua.** Se l'utente scrive in italiano, risponda in italiano, usando la formulazione di
questo file e le etichette esatte dell'interfaccia grafica riportate nella tabella seguente.
Comandi, opzioni, nomi di file e nomi delle skill restano in inglese.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Avvia valutazione sicurezza |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Avvia, Arresto di emergenza e Ricomincia da capo |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
| `aad.title` | AI-Adversary Defence | Difesa dagli avversari che usano l'IA |
| `aad.var_title` | Audience versions of the report | Versioni del report per i destinatari |
| `help.aad.variants.title` | Report versions for different readers | Versioni del report per lettori diversi |
| `aad.var_board` | Board | Consiglio di amministrazione |
| `aad.var_regulator` | Regulator / auditor | Autorità di controllo / revisore |
| `aad.var_insurer` | Insurer | Assicuratore |
| `aad.var_itadmin` | IT admin | Amministratore IT |
| `aad.var_build` | Build selected versions | Genera le versioni selezionate |
| `wiz.fw_title` | Frameworks in the report | Framework nel report |
<!-- labels:end -->