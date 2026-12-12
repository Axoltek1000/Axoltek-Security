<!-- translation: lang=it source=plugins/governance-and-compliance/skills/privacy-dsar-pii-retention/SKILL.md source-sha256=946919c9a2dd status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Privacy: inventario dei dati personali, richieste degli interessati e conservazione (Privacy: PII Inventory, Data-Subject Requests and Retention)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Una valutazione raccoglie informazioni personali: nomi host come il nome del portatile di una
persona, nomi utente, membri dei gruppi amministrativi, indirizzi e-mail e indirizzi IP. Ai sensi
del NZ Privacy Act 2020 e del GDPR si tratta di informazioni personali, e chi esegue la
valutazione deve averne cura. Questa skill aiuta in tre attività, **solo sulla cartella
dell'incarico**:

1. **Inventario**: quali informazioni personali si trovano nella cartella e quanto sono
   sensibili.
2. **Richieste degli interessati**: trovare e, se richiesto, cancellare i dati di una persona.
3. **Conservazione**: eliminare i dati grezzi allo scadere del periodo di conservazione e
   conservarne traccia.

Non decide se un'organizzazione è conforme a una legge sulla privacy e non costituisce
consulenza legale. Per una richiesta reale di una persona, è il responsabile della privacy
dell'organizzazione a decidere che cosa comunicare o cancellare ed entro quando (NZ: in genere
entro 20 giorni lavorativi; GDPR: in genere un mese).

## Prima di iniziare

- Confermare quale cartella dell'incarico e che l'utente sia autorizzato a trattare quei dati.
- Se l'utente non è sicuro, lavorare prima su una **copia**. Cancellazione e conservazione
  modificano i file e non si possono annullare.
- I comandi stampano conteggi e nomi di file, non i dati personali stessi. Non stampare in chat
  valori grezzi di dati personali. Se l'utente preferisce che Lei non veda affatto
  l'identificatore di una persona, gli lasci eseguire i comandi nel proprio terminale.

Per queste attività **non esiste ancora un pannello nell'interfaccia grafica**. Si eseguono
dalla riga di comando. Esegua i comandi Python dalla cartella `tools/` (la radice di
importazione Python), oppure imposti `PYTHONPATH=tools` dalla radice del repository.

## 1. Inventario dei dati personali (sola lettura)

```
python -c "import json,sys; from axoltek.compliance import PiiClassifier; r=PiiClassifier().scan_engagement(sys.argv[1]); print(json.dumps({k: r[k] for k in ('total_pii_records','tier_counts','category_counts')}, indent=2))" <engagement>
```

| Livello | Che cosa trova |
|---|---|
| `TIER_1_CRITICAL` | Chiavi API e token, valori nello stile `password=`, numeri di carte di pagamento |
| `TIER_2_HIGH` | Indirizzi e-mail, numeri nello stile del National Health Index (NHI) neozelandese |
| `TIER_3_OPERATIONAL` | Indirizzi IP, indirizzi MAC |

Sia onesto sui suoi limiti: si basa sulla corrispondenza di schemi. **Non** trova nomi di
persone, nomi utente o nomi host, può scambiare altri codici per numeri NHI o di carte, e salta
i file `.log` e `.tsv`. Lo usi come punto di partenza, non come prova che una cartella sia
pulita. Qualsiasi risultato `TIER_1_CRITICAL` significa che un segreto potrebbe essere
conservato in chiaro: lo dica all'utente e segua la skill `secrets-and-exposure-scanning`.

## 2. Richiesta dell'interessato (DSAR)

**Prima la ricerca (sola lettura).** Elenca quali file menzionano la persona e quante volte:

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).search_subject(sys.argv[2]); print(json.dumps({'files_scanned': r.get('files_scanned'), 'total_matches': r.get('total_matches'), 'files': [[h['file'], h['match_count']] for h in r.get('hits', [])], 'error': r.get('error')}, indent=2))" <engagement> "<identifier>"
```

Usi l'identificatore più preciso disponibile (indirizzo e-mail completo, nome utente completo).
La ricerca è una corrispondenza testuale di almeno 3 caratteri, senza distinzione tra maiuscole
e minuscole, quindi anche una parola breve o comune corrisponde all'interno di altre parole.
Legge solo file di testo (`.md`, `.json`, `.jsonl`, `.txt`, `.html`, `.xml`, `.yml`, `.yaml`,
`.csv`, `.tsv`, `.log`); le catture di pacchetti e gli altri file binari non vengono esaminati e
vanno controllati a mano.

**Cancellare solo su richiesta confermata.** Questo modifica i file sul posto. Ottenga un
chiaro "procedi" dall'utente (Tier 2: modifica dati) e gli mostri prima il risultato della
ricerca.

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).erase_subject(sys.argv[2], operator=sys.argv[3]); print(json.dumps({k: r.get(k) for k in ('ok','status','receipt_id','modified_files_count','total_redactions','failed_files','log_file','message')}, indent=2))" <engagement> "<identifier>" "<operator id>"
```

Che cosa fa: sostituisce ogni corrispondenza con `[REDACTED-DSAR]` e aggiunge una ricevuta a
`assets/dsar-erasure-log.json` (id della ricevuta, ora, operatore, motivo, file modificati,
`complete` o `partial`). La ricevuta conserva un hash SHA-256 dell'identificatore, non
l'identificatore. L'hash usa un salt fisso, quindi chiunque conosca già l'identificatore può
confermare che è quello cancellato; consideri anche il registro come dato personale.

Avvisi l'utente prima di cancellare:

- **Rompe le impronte delle evidenze.** I file di evidenza modificati risultano TAMPERED in un
  successivo pacchetto per l'auditor. Crei prima ogni pacchetto per l'auditor che le serve
  ancora e annoti la cancellazione (id della ricevuta) nelle note dell'incarico.
- **File di controllo.** Se la ricerca trova `scope.json`, `approvals.json` o
  `activity-log.md`, la cancellazione modifica il record dei permessi e invalida le firme
  dell'operatore (`scope.json.sig`). Si fermi e chieda all'utente come vuole gestire quei
  file; spesso la risposta giusta è conservare il record dei permessi e documentarne il motivo.
  **Il comando di cancellazione non può saltare file. Riscrive ogni file trovato dalla
  ricerca.** Se la ricerca trova `scope.json`, `scope.json.sig`, `approvals.json` o
  `activity-log.md` e l'utente vuole conservare il record dei permessi, **non** esegua il
  comando di cancellazione. Oscuri a mano gli altri file elencati (o su una copia) e registri la
  decisione e le modifiche nelle note dell'incarico.
- **Risultati parziali.** `status: partial` elenca i file che non è stato possibile riscrivere
  (testo non UTF-8 / UTF-16). Questi richiedono una cancellazione manuale.
- **Copie altrove.** Report inviati, pacchetti per l'auditor, archivi di chiusura, backup e
  cronologia della sincronizzazione cloud si trovano fuori dalla cartella. Li elenchi perché
  l'utente se ne occupi.

## 3. Applicazione della conservazione

Il periodo di conservazione viene registrato quando si crea un incarico
(`tools/new-engagement.ps1 -RetentionDays <n>`, predefinito 90, scrive `retention.json`).

```powershell
# Dry run (the default): shows each engagement, days left, and what would be deleted
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder with engagements>

# Enforce: only after the user confirms (Tier 2: it deletes files)
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder> -DryRun:$false -Operator "<operator id>"
```

`-EngagementsDir` può essere una singola cartella di incarico o una cartella di incarichi. Lo
script richiede `uv` nel PATH (esegue Python tramite il runtime del progetto con hash
bloccati). Non usi apostrofi in `-Operator` né nel percorso della cartella.

Che cosa fa l'applicazione, così da poterlo spiegare con esattezza:

- Elimina solo i file di cattura grezzi in `evidence/` e `assets/`: `*.pcap`, `*.cap`,
  `*.dmp`, `*.raw` e i nomi che contengono `unmasked`. Rilievi, report, registro delle attività
  e il resto della cartella restano. Per rimuovere l'intero incarico, usi la procedura di
  chiusura (`tools/new-engagement.ps1 -Archive ... -DestroyAfterArchive`, vedere la guida sulla
  gestione dei dati).
- Scrive `retention-destruction-record.json`: che cosa è stato eliminato, gli eventuali file
  che non è stato possibile eliminare e gli hash SHA-256 del report conservato, del manifesto
  delle evidenze e del perimetro. Il suo campo `tombstone_signature` è una semplice impronta
  SHA-256, **non** una firma crittografica; non lo descriva come firmato.
- Eliminare un file è un'eliminazione logica. Cestino, cronologia delle versioni cloud, residui
  sugli SSD e backup richiedono comunque i passaggi manuali della guida sulla gestione dei dati.

**Limite noto (lo dica all'utente).** Lo script legge la data di distruzione da `scope.json`
(`retention.destroyBy`, `retention.retentionDays` o `destroyBy`). **Non** legge ancora
`retention.json`, che è dove `new-engagement.ps1` la scrive. Se `scope.json` non ha una data,
lo script usa `createdAt` / `startDate`, oppure l'ora dell'ultima modifica della cartella, più
90 giorni. Con questo ricorso all'ora della cartella, la data si sposta in avanti ogni volta che
un file viene aggiunto o rimosso nella cartella principale dell'incarico, quindi un incarico può
restare ACTIVE indefinitamente e una prova a vuoto può mostrare una data successiva a quella di
ieri. Finché lo script non legge `retention.json`, aggiunga
`"retention": {"destroyBy": "<date from retention.json>"}` a `scope.json` (questo modifica
`scope.json`, quindi la firma dell'operatore va rifatta) oppure tenga traccia della data a
mano. Confronti sempre le date della prova a vuoto con `retention.json` prima di applicare la
conservazione. Per verificare direttamente la data di un incarico:

```
python -c "import json,sys; from axoltek.compliance import check_engagement_expiry; print(json.dumps(check_engagement_expiry(sys.argv[1]), indent=2))" <engagement>
```

## Eseguirlo con Axoltek

**Percorso nell'interfaccia grafica.** Ancora nessuno; solo riga di comando (vedere sopra). Il
pacchetto per l'auditor dell'interfaccia grafica (skill `auditor-evidence-pack`) esclude per
impostazione predefinita i file di evidenza, il che tiene i dati personali fuori da ciò che
invia.

**Riga di comando.** `./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder>` esegue il controllo della conservazione. Senza `-DryRun:$false` è solo una prova a vuoto: mostra ogni incarico, i giorni rimasti e quanti file verrebbero cancellati, senza cancellare nulla. Lo script richiede PowerShell 7 e `uv` (vedere la sezione 3).

**Dove finiscono i risultati.** Inventario e ricerca stampano solo a schermo. La cancellazione
scrive `<engagement>/assets/dsar-erasure-log.json` (o un nuovo registro datato se quello vecchio
non è leggibile). La conservazione scrive `<engagement>/retention-destruction-record.json`.

**Tier.** Inventario, ricerca e prova a vuoto della conservazione sono Tier 1 (sola lettura,
locali). Cancellazione e applicazione della conservazione modificano o eliminano dati locali,
quindi le consideri Tier 2: presenti esattamente che cosa cambierà e attenda un "procedi"
esplicito. Nessuna di queste attività tocca la rete o un obiettivo.

**Come verificare il risultato.** Dopo la cancellazione, esegua di nuovo la ricerca: non deve
trovare nulla. Dopo l'applicazione, apra `retention-destruction-record.json` e verifichi che
`purge_failures` sia vuoto.

## Regole

- Solo dati dell'incarico. Non cercare, copiare o cancellare mai dati sui sistemi del cliente
  con questi strumenti.
- In chat stampare conteggi e nomi di file, mai dati personali grezzi.
- Cancellazione e applicazione richiedono una conferma esplicita, dopo una ricerca o una prova
  a vuoto.
- Non descrivere mai l'output come una decisione legale di conformità.
- Modelli per la documentazione: `docs/templates/dpia_template.md`,
  `docs/templates/gdpr_art30_record.md` e
  `docs/templates/nz_privacy_act_breach_procedure.md`.

Maggiori dettagli: [docs/DATA-HANDLING.md](../../../../../docs/DATA-HANDLING.md) (sezioni 2, 4
e 5) e [docs/LEGAL.md](../../../../../docs/LEGAL.md).

---

**Lingua.** Se l'utente scrive in italiano, risponda in italiano, usando la formulazione di
questo file e le etichette esatte dell'interfaccia grafica riportate nella tabella seguente.
Comandi, opzioni, nomi di file e nomi delle skill restano in inglese.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
<!-- labels:end -->