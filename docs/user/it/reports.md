<!-- translation: lang=it source=docs/user/en/reports.md source-sha256=8c11038bc3da status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Leggere i report

[Torna all'indice della guida](index.md)

*Le schermate sono in corso di aggiunta. Fino ad allora, le immagini di questa pagina potrebbero non essere visualizzate.*

<!-- section: where -->
## Dove trovarli

Al termine di un'esecuzione, apra la scheda **04 · Deliverable & hub dirigenziale**. La data
dell'ultimo report è indicata in alto nella scheda. Ogni pulsante apre un report in una nuova scheda
del browser. I file si trovano anche nella cartella `report` dell'incarico.

![La scheda Deliverable con i pulsanti dei report](../../../tools/axoltek/tutorial/img/it/deliverables-card.png)

<!-- section: dashboard -->
## Dashboard HTML interattiva

Inizi da qui. La dashboard ha una vista **Direzione** per i responsabili e una vista **Tecnico**
per il personale IT. Mostra:

- quanto è matura la Sua sicurezza, area per area, rispetto ai framework più diffusi;
- prima i rilievi più importanti, ciascuno come scheda con la gravità, che cosa significa e come
  correggerlo;
- un grafo di attacco: come un aggressore potrebbe passare da un punto debole al successivo.

<!-- section: technical -->
## Report tecnico in Markdown

Il report scritto completo: ogni rilievo, l'elenco dei dispositivi e dei servizi trovati, i
possibili percorsi di attacco e le regole di rilevamento per il Suo monitoraggio della sicurezza. È
lungo. Lo consegni alla persona che applicherà le correzioni.

<!-- section: remediation -->
## Piano di risoluzione

Il **Piano di risoluzione (Tier 1 e 2)** elenca le correzioni in ordine di priorità. Ogni
correzione ha passaggi in linguaggio semplice. Alcune correzioni offrono anche un comando assistito
che Lei esamina prima che venga eseguito; nulla viene eseguito senza la Sua approvazione.

![Il Piano di risoluzione con le correzioni in ordine di priorità](../../../tools/axoltek/tutorial/img/it/report-remediation.png)

<!-- section: badges -->
## Rilievi confermati, probabili e potenziali

Se ha usato i [controlli con credenziali](credentialed-collection.md), i rilievi di vulnerabilità
riportano un contrassegno:

- **Confermato (con credenziali)**: Axoltek ha letto il software installato e manca una
  correzione. Corregga questi per primi.
- **Probabile (versione con credenziali)**: Axoltek ha letto la versione installata, ma non ha
  potuto averne la certezza.
- **Potenziale (banner di versione)**: un'ipotesi formulata dall'esterno. La verifichi, oppure
  esegua un controllo con credenziali per confermarla.

Il riepilogo **Verificati dall'interno** indica quanti computer sono stati controllati, a quanti
mancano aggiornamenti di sicurezza e quanti avvisi precedenti sono stati esclusi.

![Schede dei rilievi con i contrassegni Confermato e Potenziale](../../../tools/axoltek/tutorial/img/it/report-badges.png)

<!-- section: ruled-out -->
## Esclusi dal controllo con credenziali

Questa parte del report elenca gli avvisi della scansione dall'esterno che un controllo con accesso
ha dimostrato errati: il produttore li ha già corretti su quel computer. Per ciascuno mostra il
computer, il numero della vulnerabilità (CVE), che cosa suggeriva la scansione dall'esterno, la
versione installata, la versione che contiene la correzione e la fonte dei dati con la relativa
data. Nulla viene nascosto; viene solo spostato qui.

![La tabella Esclusi dal controllo con credenziali](../../../tools/axoltek/tutorial/img/it/report-ruled-out.png)

<!-- section: frameworks -->
## Sezioni dei framework

Se ha scelto dei framework, il report contiene una sezione per ciascuno di essi. Veda
[Framework nel report](compliance-frameworks.md). Ricordi: mostra come i rilievi si collegano a
ciascun framework. Non è una certificazione.

![Una sezione di framework del report](../../../tools/axoltek/tutorial/img/it/report-framework.png)

<!-- section: audience -->
## Versioni per altri lettori

La scheda **Difesa dagli avversari che usano l'IA** contiene **Versioni del report per i
destinatari**. Selezioni le versioni che Le servono e prema **Genera le versioni selezionate**:

- **Consiglio di amministrazione**: un riepilogo di una pagina;
- **Autorità di controllo / revisore**: i fatti che un auditor richiede;
- **Assicuratore**: le risposte per un questionario di assicurazione informatica;
- **Amministratore IT**: un elenco di cose da fare per il lunedì mattina.

Vengono create a partire dal report esistente, quindi esegua prima una valutazione. Per un
pacchetto completo per un auditor, veda
[Il pacchetto di evidenze per l'auditor](auditor-evidence-pack.md).

![Le opzioni Versioni del report per i destinatari](../../../tools/axoltek/tutorial/img/it/audience-versions.png)

<!-- section: language -->
## Lingua del report

Il report usa la lingua selezionata in alto nella finestra quando ha avviato l'esecuzione. Titoli,
etichette e spiegazioni sono tradotti. I dettagli dei rilievi (titoli, descrizioni e passaggi per la
correzione) sono mostrati in inglese, tranne per alcuni controlli standard che hanno una traduzione
già preparata, e il report lo indica all'inizio. Il testo tradotto è una traduzione automatica: in
caso di dubbio, fa fede la formulazione inglese. Per ottenere il report in un'altra lingua, scelga
quella lingua ed esegua di nuovo la valutazione.

<!-- section: compare -->
## Confrontare due esecuzioni

Dopo aver applicato le correzioni, esegua di nuovo la valutazione e apra **Diff baseline &
validazione**. Mostra come confrontare le due esecuzioni: che cosa è stato corretto, che cosa è
nuovo e quali porte aperte sono cambiate.

<!-- section: sharing -->
## Condividere i report in modo sicuro

- I report descrivono i punti deboli della Sua rete. Li condivida solo con le persone che ne hanno
  bisogno, tramite un canale sicuro.
- Se ha usato un servizio di IA nel cloud, i rilievi sono stati inviati a quella società.
- I risultati sono un'istantanea del giorno dell'esecuzione. Non costituiscono consulenza legale né
  una certificazione.
