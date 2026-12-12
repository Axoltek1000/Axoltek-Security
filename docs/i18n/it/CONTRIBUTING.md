<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> **Traduzione assistita da macchina.** Questo riepilogo è fornito per comodità. Fa fede il
> [`CONTRIBUTING.md`](../../../CONTRIBUTING.md) in inglese. I termini di licenza, del CLA e relativi ai marchi valgono
> solo in inglese. Ha notato un errore? Le correzioni da parte di madrelingua sono molto gradite:
> [come proporre una correzione](../TRANSLATING.md).

# Contribuire ad Axoltek (riepilogo)

Questo è un **riepilogo**, non una traduzione completa. Prima di contribuire, legga il testo che fa fede:
[`CONTRIBUTING.md`](../../../CONTRIBUTING.md) (inglese).

## Come vengono accettati i contributi

Il repository ufficiale è curato dai maintainer di Axoltek. Le regole decisionali si trovano in
[`GOVERNANCE.md`](../../../GOVERNANCE.md).

- **Le pull request sono benvenute, e solo i maintainer le uniscono**, a loro discrezione. Possono rifiutare o
  chiudere qualsiasi pull request senza doverne spiegare il motivo.
- **Per le modifiche importanti, ne parli prima.** Per una nuova funzione, una nuova dipendenza, una modifica a un
  controllo di sicurezza o qualsiasi cambiamento rilevante, apra una issue o una discussione prima di scrivere il
  codice. Piccole correzioni, documentazione e traduzioni possono passare direttamente da una pull request.
- **Nessuna unione automatica.** Ogni unione è una decisione di un maintainer, dopo la revisione e con la CI
  superata.
- **Nessuna automazione non presidiata.** Le pull request automatiche o generate da bot vengono chiuse senza
  revisione: sincronizzazioni di mirror o di fork, refactoring di massa, bot per le dipendenze diversi dalla
  configurazione Dependabot del progetto e agenti di IA che aprono pull request senza supervisione. Un lavoro
  assistito dall'IA, riletto da una persona e inviato a suo nome, è accettato.
- **I maintainer possono riscrivere.** Possono modificare, accorpare, dividere o ricreare i commit di un lavoro
  accettato. Il suo merito resta riconosciuto con una riga `Co-authored-by:`.
- **Fork.** Può creare un fork del repository con l'Apache License 2.0 (veda [`LICENSE`](../../../LICENSE)). Se
  distribuisce o pubblica una versione modificata, questa deve usare un proprio nome e rimuovere o sostituire i
  materiali del marchio ([`TRADEMARKS.md`](../../../TRADEMARKS.md)). Nessun fork,
  mirror o sincronizzazione è una fonte ufficiale di Axoltek. Le modifiche di un fork rientrano solo tramite una
  normale pull request revisionata.

## Licenza del suo contributo: Apache-2.0, CLA leggero e firma DCO

Axoltek è distribuito con l'Apache License 2.0 (`Apache-2.0`, veda [`LICENSE`](../../../LICENSE)): chiunque può usarlo,
modificarlo e condividerlo, anche a fini commerciali. Prima di iniziare, legga [`DISCLAIMER.md`](../../../DISCLAIMER.md)
(stato del progetto e limiti noti). Ogni contributo richiede due cose:

1. **Contributor License Agreement (CLA), versione 2.0.** Legga [`CLA.md`](../../../CLA.md) (solo in inglese, unico testo
   vincolante); è breve. Lei mantiene il diritto d'autore sul suo lavoro e concede ad Axoltek un'ampia licenza
   permanente, compreso il diritto di concedere sublicenze e di pubblicare il contributo con altre condizioni nelle
   versioni future. Ciò che è stato pubblicato con Apache-2.0 resta disponibile con Apache-2.0. Lo accetta spuntando
   la casella del CLA nel modello della pull request. Senza l'accettazione del CLA, un contributo non può essere unito.
2. **Firma DCO (Developer Certificate of Origin).** Ogni commit deve contenere una riga `Signed-off-by:`:

   ```
   git commit -s -m "Fix scope guard edge case"
   ```

   Usi un nome e un indirizzo e-mail che accetta di rendere pubblici.

## Regole di sicurezza, in breve

Axoltek è uno strumento di sicurezza: ogni contributo deve rispettare le invarianti di sicurezza e superare i test
automatici. In particolare:

- l'IA non può mai autorizzare, approvare né eseguire un'azione;
- i controlli umani (compresa l'approvazione di due persone) non devono mai essere aggirati;
- in caso di dubbio, il sistema rifiuta;
- i testi non esagerano mai ciò che Axoltek fa: «associa», «supporta» e aiuta nella «preparazione», ma non
  afferma mai che un sistema abbia superato un audit o soddisfi una norma.

Il dettaglio di tutte queste regole si trova in [`CONTRIBUTING.md`](../../../CONTRIBUTING.md) (inglese), che fa
fede.

*Questo riepilogo non costituisce consulenza legale; prevale il file [`LICENSE`](../../../LICENSE).*
