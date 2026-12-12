<!-- translation: lang=it source=docs/user/en/compliance-frameworks.md source-sha256=8cae0a8dfc37 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Framework nel report

[Torna all'indice della guida](index.md)

*Le schermate sono in corso di aggiunta. Fino ad allora, le immagini di questa pagina potrebbero non essere visualizzate.*

<!-- section: what-it-is -->
## A che cosa serve

Molte organizzazioni seguono un framework di sicurezza o di privacy, come ISO 27001, SOC 2,
PCI DSS o una legge sulla privacy. Un framework è un elenco di "controlli": cose che
un'organizzazione dovrebbe fare, come mantenere aggiornato il software.

Axoltek può mostrare come i suoi rilievi si collegano ai controlli dei framework che Lei sceglie.
Per esempio, un aggiornamento di Windows mancante si collega ai controlli sulla gestione delle
vulnerabilità tecniche. Questo La aiuta a spiegare i risultati a un auditor, a un cliente o al
consiglio di amministrazione.

<!-- section: not-certification -->
## Che cosa non significa

Questa corrispondenza **non** è una certificazione, un audit, un'attestazione né un giudizio di
conformità. Una scansione può vedere solo fatti tecnici. Molti controlli riguardano politiche,
formazione, contratti o sicurezza fisica, che una scansione non può vedere. Solo un auditor
accreditato può certificare un'organizzazione.

I nomi dei controlli in Axoltek sono brevi descrizioni scritte con parole nostre, accanto al numero
ufficiale del controllo. Non sono il testo ufficiale della norma. Per leggere il testo ufficiale,
usi la Sua copia della norma.

<!-- section: choose -->
## Scegliere i framework

1. Apra la scheda **04 · Deliverable & hub dirigenziale**.
2. Cerchi **Framework nel report**. In **Framework da includere**, selezioni i framework che Le
   servono. Se ha scelto un profilo di organizzazione, alcuni framework sono già suggeriti.
3. Prema **Salva la scelta dei framework**. La scelta viene salvata nel file di ambito
   dell'incarico.
4. Esegua la valutazione, oppure crei di nuovo i report. Il report contiene ora una sezione per
   ogni framework scelto.

Se l'elenco è vuoto, prema **Ricarica l'elenco**.

![L'elenco dei framework nella scheda Deliverable](../../../tools/axoltek/tutorial/img/it/frameworks-selector.png)

<!-- section: which -->
## Quali framework sono disponibili

L'elenco nella finestra mostra tutti i framework che questa versione conosce. Comprende:

- **ISO/IEC 27001:2022**: tutti i 93 controlli dell'Annex A, più i rimandi alle clausole di
  gestione da 4 a 10;
- **SOC 2 Trust Services Criteria**: tutti i 61 criteri;
- **PCI DSS v4.0.1**: i 12 requisiti e i relativi sotto-requisiti, per le organizzazioni che
  accettano pagamenti con carta;
- **leggi sulla privacy**: per esempio il Privacy Act 2020 della Nuova Zelanda, il GDPR dell'UE e
  la legge messicana sulla protezione dei dati (LFPDPPP);
- altri framework come il NIST Cybersecurity Framework 2.0, i CIS Controls e l'Essential Eight.

<!-- section: read-section -->
## Leggere una sezione di framework

Ogni sezione di framework inizia con **Da leggere prima**, che spiega i limiti della
corrispondenza. Poi, per ogni controllo, mostra:

- il numero del controllo e la nostra breve descrizione;
- se la scansione ha trovato problemi collegati e la gravità più alta;
- i rilievi e i controlli alla base di quel risultato.

Solo le evidenze dirette di un controllo determinano lo stato di un controllo. Quando non è stato
controllato nulla, il report lo dice invece di tirare a indovinare.

<!-- section: outside-scan -->
## Controlli al di fuori della scansione tecnica

La parte **Controlli al di fuori della scansione tecnica** elenca i controlli che una scansione non
può mostrare, come la formazione del personale o i contratti con i fornitori. La Sua organizzazione
li dimostra con documenti, registrazioni o interviste. Non sono carenze: richiedono semplicemente
altre evidenze.

La parte **Punti di questo elenco di riferimento ancora da verificare** segnala i riferimenti che
dobbiamo ancora confermare rispetto all'ultima versione ufficiale, per esempio modifiche recenti a
una legge.

<!-- section: translations -->
## Lingue

I titoli delle sezioni e le spiegazioni seguono la lingua del report. I numeri dei controlli
restano invariati. In questa versione le nostre brevi descrizioni dei controlli sono in inglese in
tutte le lingue; le descrizioni tradotte sono previste. Quando una traduzione e il testo inglese non
concordano, fa fede il testo inglese.
