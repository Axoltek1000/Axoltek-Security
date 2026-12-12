<!-- translation: lang=it source=docs/user/en/auditor-evidence-pack.md source-sha256=11594c482f8e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Il pacchetto di evidenze per l'auditor

[Torna all'indice della guida](index.md)

*Le schermate sono in corso di aggiunta. Fino ad allora, le immagini di questa pagina potrebbero non essere visualizzate.*

<!-- section: what-it-is -->
## Di che cosa si tratta

Il pacchetto di evidenze per l'auditor è un unico file zip che può consegnare a un auditor, a un
cliente o a un assicuratore. Contiene:

- l'ambito e il registro scritto dell'autorizzazione;
- come sono stati eseguiti i controlli e i loro limiti;
- i rilievi, collegati ai framework che ha scelto;
- schede di preparazione da completare a cura Sua;
- un'impronta (SHA-256) di ogni file di evidenza, in modo che qualsiasi modifica successiva possa
  essere rilevata.

Il pacchetto rende evidenti le manomissioni: le modifiche possono essere rilevate, ma il pacchetto
non può impedirle. Non è un parere di audit, una certificazione né una Dichiarazione di
applicabilità (Statement of Applicability).

<!-- section: before-you-build -->
## Prima di crearlo

1. Esegua una valutazione, in modo che ci sia un report da includere.
2. Scelga in **Framework nel report** i framework che interessano al Suo auditor. Veda
   [Framework nel report](compliance-frameworks.md).
3. Se ha usato i controlli con credenziali, si assicuri che il registro scritto dell'autorizzazione
   sia completo.

<!-- section: build -->
## Creare il pacchetto

1. Apra la scheda **04 · Deliverable & hub dirigenziale** e cerchi **Pacchetto di evidenze per
   l'auditor**.
2. Scelga la **Lingua del pacchetto**.
3. Decida se selezionare **Includere i file di evidenza** (veda la sezione successiva). Per
   impostazione predefinita è disattivato.
4. Facoltativo: selezioni **Firmare il pacchetto con la mia chiave di operatore**. Se la Sua chiave
   ha una passphrase, la digiti in **Passphrase della chiave di firma (solo se la Sua chiave ne ha
   una)**.
5. Prema **Crea il pacchetto di evidenze per l'auditor**. La creazione può richiedere un minuto.
6. Quando il pacchetto è pronto, la pagina mostra il nome del file, il numero di file e la sua
   impronta SHA-256. Prema **Scarica il pacchetto**.

Il pacchetto viene salvato anche nella cartella `report` dell'incarico, come
`auditor-evidence-pack.zip`.

![Le opzioni del pacchetto di evidenze per l'auditor nella scheda Deliverable](../../../tools/axoltek/tutorial/img/it/auditor-pack.png)

<!-- section: evidence-files -->
## File di evidenza e dati personali

I file di evidenza grezzi possono contenere dati personali: nomi, indirizzi e nomi di account.
Lasci **Includere i file di evidenza** non selezionato, a meno che il Suo auditor non ne abbia
bisogno e Lei sia autorizzato a condividerli. Se lo seleziona, la pagina Le chiede di confermare.

Anche senza i file di evidenza, il pacchetto elenca ogni file con la sua impronta e il risultato
del controllo di integrità, così l'auditor può vedere che le evidenze esistono e non sono state
modificate.

<!-- section: inside -->
## Che cosa contiene

| Parte | A che cosa serve |
|---|---|
| `README` | Che cosa è e che cosa non è il pacchetto, e quale lingua fa fede. |
| `00-pack-manifest.json` | Ogni file del pacchetto con la sua impronta SHA-256. |
| `01-scope-and-authorization` | L'ambito e il registro scritto dell'autorizzazione. |
| `02-methodology` | Come sono stati eseguiti i controlli e quali fonti di dati sono state usate. |
| `03-limitations.md` | Che cosa la valutazione non ha potuto vedere. |
| `04-control-evidence-matrix` | Ogni controllo, il suo stato e i rilievi e le evidenze alla base. |
| `05-readiness` | Schede di preparazione per framework, con colonne vuote da completare a cura Sua. |
| `06-findings.csv` | Tutti i rilievi, in un foglio di calcolo. |
| `07-evidence-verification.json` | Il risultato della nuova verifica di ogni file di evidenza. |
| `08-chain-of-custody` | Chi ha creato il pacchetto e quando, e una tabella per registrare ogni passaggio di mano. |
| `09-attributions-and-notices.md` | Fonti, licenze e attribuzioni. |

Le schede di preparazione assomigliano a una Dichiarazione di applicabilità, ma non lo sono. Se un
controllo si applica, perché e come viene attuato sono decisioni che spettano alla Sua
organizzazione.

<!-- section: signing -->
## Firma

La firma aggiunge una firma digitale creata con la Sua chiave di operatore. Chiunque abbia la Sua
chiave pubblica può quindi verificare che il pacchetto proviene da Lei e non è stato modificato.
Senza una firma, l'impronta SHA-256 mostrata dopo la creazione permette comunque a Lei e al Suo
auditor di confrontare le copie.

<!-- section: hand-over -->
## Consegnarlo

1. Invii al Suo auditor l'impronta mostrata dopo la creazione per una via diversa da quella del
   pacchetto, per esempio per telefono o in un messaggio separato.
2. Invii il pacchetto tramite un canale sicuro. Descrive i punti deboli della Sua rete.
3. Compili una riga della tabella dei passaggi di mano nel registro della catena di custodia ogni
   volta che il pacchetto passa di mano.

<!-- section: limits -->
## Limiti

- Il pacchetto mostra che cosa Axoltek ha controllato, nelle date in cui lo ha controllato. Non
  mostra nulla che non sia stato controllato.
- I titoli e i nomi delle colonne seguono la lingua scelta. I numeri dei controlli, le attribuzioni
  e l'avviso di licenza restano in inglese. Fa fede la versione inglese.
- Le celle dei fogli di calcolo sono protette contro le formule, quindi i file si aprono in modo
  sicuro in Excel e in programmi simili.
