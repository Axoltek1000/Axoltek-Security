<!-- translation: lang=it source=plugins/governance-and-compliance/skills/auditor-evidence-pack/SKILL.md source-sha256=b7fcf1caff08 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Pacchetto di evidenze per l'auditor (Auditor Evidence Pack)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Il pacchetto raccoglie in un unico file zip tutto ciò che un auditor di solito chiede, con
un'impronta (SHA-256) di ogni file, così da poter rilevare qualsiasi modifica successiva. Rende
**evidente ogni manomissione** (tamper-evident); non è "a prova di manomissione",
"forensicamente valido" né "ammissibile in tribunale". Non usi mai queste espressioni.

Il pacchetto aiuta un auditor a pianificare il proprio lavoro. **Non** è un parere di audit,
una certificazione, un'attestazione, un report SOC 2, una scansione ASV, una valutazione QSA né
una Dichiarazione di applicabilità (Statement of Applicability). Lo dica chiaramente all'utente
prima che lo invii.

## Prima di crearlo

1. **Prima il report.** Il pacchetto usa `report/report-model.json`. Se manca, il pacchetto
   costruisce il modello da solo, ma generare prima il report (vedere la skill
   `compliance-framework-mapping`) consente all'utente di rivedere i rilievi prima che qualcosa
   lasci il suo computer.
2. **Framework.** La matrice e le schede di preparazione coprono i framework scelti per il
   report. Se non ne è stato scelto nessuno, il pacchetto ricorre al profilo
   dell'organizzazione, oppure a ISO 27001 + SOC 2 + PCI DSS + NIST CSF.
3. **Dati personali.** Chieda se l'auditor ha davvero bisogno dei file di evidenza. Le
   evidenze possono contenere nomi, indirizzi e nomi di account. Per impostazione predefinita
   sono escluse; il pacchetto ne elenca comunque le impronte. Le includa solo quando l'auditor
   ne ha bisogno e l'utente è autorizzato a condividerle.
4. **Firma (facoltativa).** La firma dimostra quale chiave di operatore ha prodotto il
   pacchetto. Richiede la chiave Ed25519 dell'operatore. La passphrase viene digitata
   dall'utente nell'interfaccia grafica, oppure fornita alla riga di comando tramite la
   variabile d'ambiente `AXOLTEK_KEY_PASSPHRASE` o `--passphrase-stdin`. Non chieda mai
   all'utente di digitare una passphrase o una password in chat e non la inserisca mai in una
   riga di comando.

## Che cosa contiene

| Voce | Che cos'è |
|---|---|
| `README.html` / `README.md` | Che cosa è e che cosa non è il pacchetto; avviso sulla lingua ("English is the reference version") |
| `00-pack-manifest.json` | Ogni file con il suo SHA-256 e la dimensione, versioni di catalogo e mappa, date dei feed, lingua, modalità di mascheramento, `pack_sha256` |
| `00-pack-manifest.json.sig` | Solo se firmato: firma Ed25519 sul manifesto |
| `01-scope-and-authorization/` | Sintesi del registro di autorizzazione, sintesi dell'ambito, finestra di test e tier |
| `02-methodology.html` / `.md` | Come sono stati svolti i controlli, feed e relative date, dichiarazione sull'uso dell'IA |
| `03-limitations.md` | Che cosa una scansione non può valutare, lacune di copertura, avvertenze ASV / QSA / CPA |
| `04-control-evidence-matrix.csv` / `.json` / `.html` | Controllo, stato, base (diretta o ereditata), controlli eseguiti, rilievi, impronta delle evidenze e risultato della verifica |
| `05-readiness/<framework>.csv` / `.html` | Scheda di preparazione nello stile di una Dichiarazione di applicabilità, con colonne vuote che l'organizzazione compila da sé |
| `06-findings.csv`, `06-unmapped-findings.csv` | Rilievi, e rilievi senza mappatura su un controllo |
| `07-evidence-verification.json` | Nuovo calcolo dell'hash di ogni file di evidenza (VERIFIED, MISSING, TAMPERED o REJECTED) e verifica della catena di hash |
| `08-chain-of-custody.md` / `.json` | Chi ha generato il pacchetto e quando, più un registro dei trasferimenti vuoto |
| `09-attributions-and-notices.md` | Attribuzioni di framework e fonti di dati, avviso Apache-2.0 |
| `report-model.json` | I dati del report, mascherati |
| `evidence/` | Solo quando sono stati inclusi i file di evidenza |

Le identità sono mascherate, a meno che `reporting.credentialDisclosure` dell'incarico non sia
`full`. In modalità mascherata il manifesto grezzo delle evidenze viene escluso e al suo posto
vengono inclusi una copia mascherata e il risultato della verifica della catena; il README lo
indica.

## Eseguirlo con Axoltek

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS), scelga l'incarico e vada alla scheda **Deliverable** (chiave
dell'etichetta `gui.card_deliverables`, help id `deliverables`). In **Pacchetto di evidenze per
l'auditor** (`wiz.pack_title`, help id `auditorpack`):

1. Scelga la **Lingua del pacchetto** (`wiz.pack_lang`). Gli ID dei controlli e le righe di
   attribuzione restano in inglese.
2. Selezioni **Includere i file di evidenza** (`wiz.pack_evidence`) solo se l'auditor ne ha
   bisogno. Quando lo seleziona compare un avviso sui dati personali.
3. Facoltativamente selezioni **Firmare il pacchetto con la mia chiave di operatore**
   (`wiz.pack_sign`) e digiti la passphrase della chiave nella casella, se la chiave ne ha una.
4. Prema **Crea il pacchetto di evidenze per l'auditor** (`wiz.pack_build`), poi
   **Scarica il pacchetto** (`wiz.pack_download`).

**CLI.** Eseguire dalla cartella `tools/` (la radice di importazione Python), oppure impostare
`PYTHONPATH=tools` dalla radice del repository.

| Attività | Comando |
|---|---|
| Creare il pacchetto | `python -m axoltek.report.cli auditor-pack <engagement>` |
| Scegliere framework e lingua | aggiungere `--frameworks ISO-27001-2022,SOC2-TSC --lang fr` |
| Scriverlo anche non compresso | aggiungere `--dir <engagement>/report/auditor-pack-review` (cartella nuova o vuota) |
| Includere i file di evidenza | aggiungere `--include-evidence` (vedere l'avviso sui dati personali sopra) |
| Includere il documento di autorizzazione firmato | aggiungere `--include-authorization-doc` |
| Firmarlo | aggiungere `--sign --signing-key <operator key PEM>`; passphrase da `AXOLTEK_KEY_PASSPHRASE` o `--passphrase-stdin` |

`python -m axoltek.report.auditor_pack <engagement>` accetta le stesse opzioni.

**Dove finiscono i risultati.** Per impostazione predefinita
`<engagement>/report/auditor-evidence-pack.zip` (l'interfaccia grafica lo chiama
`auditor-pack-<UTC time>.zip`). All'interno dell'incarico uno zip può trovarsi solo sotto
`report/`, mai sotto `evidence/`. Il comando stampa il `pack_sha256` del pacchetto.

**Tier.** Tier 1. La creazione legge file locali dell'incarico e scrive solo il pacchetto. Non
tocca mai la rete né un obiettivo.

## Verificare un pacchetto (prima dell'invio e dal lato dell'auditor)

Non esiste ancora un comando separato; usi lo strumento Python (da `tools/`):

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1]), indent=2))" <pack.zip or folder>
```

Per verificare anche il firmatario, passi come secondo argomento il file della chiave pubblica
dell'operatore:

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1], public_key=sys.argv[2]), indent=2))" <pack.zip> <operator.pub>
```

Legga il risultato in parole semplici:

- `ok: true` e `pack_sha256_ok: true`: ogni file elencato corrisponde, nulla è stato aggiunto o
  rimosso e le dichiarazioni del manifesto sono invariate.
- `mismatched`, `missing` o `unlisted` non vuoti: il pacchetto è stato modificato dopo la
  creazione. Non ci faccia affidamento; lo ricrei.
- `signature: valid` con `key_trusted: true`: firmato con la chiave da Lei fornita.
- `signature: valid-embedded-key-unverified`: il manifesto corrisponde alla chiave contenuta
  nel file di firma. Questo dimostra l'integrità, **non** chi ha firmato. Confronti il
  `key_fingerprint` con l'operatore tramite un canale separato (telefono, di persona).
- `signature: absent`: il pacchetto è stato creato senza firma (impostazione predefinita). Va
  bene così; l'integrità si basa sul `pack_sha256` che invia all'auditor tramite un canale
  separato.
- `signature: missing` o `invalid`: consideri il pacchetto non attendibile.

## Consegna

1. Consegni all'auditor lo zip e, tramite un **canale diverso**, il suo `pack_sha256` (e
   l'impronta della chiave dell'operatore, se è firmato).
2. Registri la consegna (consegnato da, ricevuto da, data, metodo, SHA-256 del pacchetto)
   usando come modello il registro dei trasferimenti vuoto in `08-chain-of-custody.md`.
   Conservi questo record **fuori** dal pacchetto: modificare qualsiasi file al suo interno ne
   cambia le impronte e il pacchetto non supera più la verifica.
3. Lo zip **non è cifrato**. Se esce dall'organizzazione, lo cifri (ad esempio un archivio
   7-Zip AES-256 o il portale sicuro dell'auditor) e invii la password dell'archivio tramite un
   canale separato.
4. Ricordi all'auditor che le colonne di applicabilità, motivazione e stato di implementazione
   delle schede di preparazione spettano all'organizzazione.

## Regole

- Usare solo "tamper-evident" (rende evidente ogni manomissione). Non dichiarare mai
  certificazione, conformità o un parere.
- I file di evidenza restano esclusi a meno che l'utente non confermi che l'auditor ne ha
  bisogno.
- Non chiedere né gestire mai una passphrase o una password in chat.
- I pacchetti tradotti automaticamente dichiarano che la versione inglese fa fede; mantenere
  questo avviso nelle sintesi.
- Per il significato degli stati nella matrice, usare la skill `compliance-framework-mapping`.

Maggiori dettagli: [docs/COMPLIANCE.md](../../../../../docs/COMPLIANCE.md) (sezione 5) e
[docs/DATA-HANDLING.md](../../../../../docs/DATA-HANDLING.md) (sezione 6.4).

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
| `wiz.pack_title` | Findings pack for an auditor | Pacchetto dei rilievi per l'auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacchetto di evidenze per l'auditor |
| `wiz.pack_lang` | Language of the pack | Lingua del pacchetto |
| `wiz.pack_evidence` | Include the evidence files | Includere i file di evidenza |
| `wiz.pack_sign` | Sign the pack with my operator key | Firmare il pacchetto con la mia chiave di operatore |
| `wiz.pack_build` | Build auditor evidence pack | Crea il pacchetto di evidenze per l'auditor |
| `wiz.pack_download` | Download the pack | Scarica il pacchetto |
<!-- labels:end -->