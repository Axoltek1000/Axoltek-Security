<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> **Traduzione assistita da macchina.** Questo riepilogo è fornito per comodità. Fa fede il
> [`SECURITY.md`](../../../SECURITY.md) in inglese. Ha notato un errore? Le correzioni da parte di madrelingua sono
> molto gradite: [come proporre una correzione](../TRANSLATING.md).

# Segnalare una vulnerabilità (riepilogo)

Questo è un **riepilogo**, non una traduzione completa. Il testo che fa fede è
[`SECURITY.md`](../../../SECURITY.md) (inglese).

Se trova un problema di sicurezza in Axoltek (per esempio un modo per aggirare il controllo del perimetro, una
debolezza di autenticazione nell'interfaccia grafica locale o nel servizio di avvisi, un modo per eseguire azioni
non autorizzate, o un modo per aggirare un controllo di livello 2 o 3), lo segnali **in privato**, mai in una issue
pubblica.

## Come segnalare

- **Preferibilmente:** la segnalazione privata delle vulnerabilità di GitHub su questo repository
  (scheda «Security» > «Report a vulnerability»).
- **E-mail:** `security@axoltek.net`.
- Indichi il file interessato, la versione o il commit, i passi per riprodurre il problema e l'impatto. Se
  possibile, proponga una correzione.
- **Non** includa dati reali di incarichi, credenziali o dettagli che permettano di identificare un cliente;
  descriva il problema con esempi fittizi o mascherati.
- Un file di contatto leggibile dalle macchine, nel formato RFC 9116, si trova in
  [`docs/security.txt`](../../security.txt).

## Cosa succede dopo (obiettivi, non garanzie)

| Fase | Obiettivo |
|---|---|
| Conferma di ricezione della segnalazione | entro 5 giorni lavorativi |
| Valutazione e gravità (CVSS v3.1) | entro 10 giorni lavorativi |
| Pubblicazione di una correzione o di una mitigazione | entro 90 giorni, o in una data concordata con lei |
| Avviso pubblico | al rilascio della correzione, tramite un GitHub Security Advisory (GHSA); un CVE viene richiesto tramite la CNA di GitHub quando il problema lo giustifica |

Se rischiamo di mancare un obiettivo, glielo diremo. Nell'avviso citiamo chi ha
effettuato la segnalazione, a meno che non ci chieda di non farlo.

Solo l'ultima versione sul ramo predefinito riceve correzioni di sicurezza. Il firmware del dispositivo non fa
parte di questo repository e non è coperto da questa policy.

## Tutela per la ricerca in buona fede (safe harbour)

Non avvieremo né sosterremo azioni legali nei suoi confronti per una ricerca di sicurezza condotta in buona fede
che:

- viene svolta sulla **sua installazione** di Axoltek (il suo computer, laboratorio o dispositivo);
- rispetta questa policy e ci lascia un tempo ragionevole per correggere il problema prima di qualsiasi
  divulgazione;
- evita violazioni della privacy, distruzione di dati e interruzioni del servizio.

Le condizioni esatte e i loro limiti si trovano in [`SECURITY.md`](../../../SECURITY.md) (inglese), che fa fede.

*Questo riepilogo non costituisce consulenza legale; prevale il file [`LICENSE`](../../../LICENSE).*
