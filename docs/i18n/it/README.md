<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> **Traduzione automatica.** Questa pagina è fornita per comodità e non è ancora stata rivista da madrelingua. Fa
> fede la versione inglese del [README](../../../README.md). I termini di licenza, del CLA e relativi ai marchi valgono
> solo in inglese. Ha notato un errore? Le correzioni sono molto gradite:
> [come proporre una correzione](../TRANSLATING.md).

<p align="center">
  <a href="../../../README.md">English</a> ·
  <a href="../es/README.md">Español</a> ·
  <a href="../fr/README.md">Français</a> ·
  <a href="../de/README.md">Deutsch</a> ·
  <strong>Italiano</strong> ·
  <a href="../pt/README.md">Português</a> ·
  <a href="../ja/README.md">日本語</a> ·
  <a href="../ko/README.md">한국어</a> ·
  <a href="../zh-Hans/README.md">简体中文</a> ·
  <a href="../zh-Hant/README.md">繁體中文</a>
</p>

<p align="center">
  <img src="../../assets/brand/hero-banner.webp" alt="L'emblema axolotl di Axoltek risplende al centro di uno scudo protettivo, collegato da linee di circuito a un server, un portatile, un router, un telefono, un tablet e un altoparlante intelligente, mentre schegge rosse si frantumano sul bordo dello scudo" width="100%">
</p>

# Axoltek

<p align="center">Trovarlo. Contenerlo, con le persone al comando. Annullare ciò che si può annullare.</p>

<p align="center">🌐 <a href="https://www.axoltek.net">www.axoltek.net</a></p>

Axoltek è una piattaforma di sicurezza locale per le reti, i computer e gli account cloud che possiede o che è
autorizzato a valutare. Verifica la sua postura di sicurezza, sorveglia gli schemi di attacco noti e, quando
qualcosa non va, chiede l'approvazione di due persone prima di qualsiasi azione ad alto impatto. Funziona sul suo
computer, si spiega in linguaggio semplice e tiene un registro che rende rilevabili le manomissioni di ciò che è
stato deciso e fatto.

<p align="center">Prima di tutto locale · Persone nel ciclo (HITL) · Approvazione a due persone · 10 lingue · Apache-2.0</p>

> [!IMPORTANT]
> **Stato del progetto: edizione community in versione preliminare.** Axoltek non è ancora stato usato in produzione
> né a fini commerciali, e non ha ancora avuto un audit di sicurezza indipendente né un penetration test. Lo provi
> prima in un laboratorio o in un altro ambiente non critico, e lo usi insieme ai suoi strumenti di sicurezza
> esistenti, non al loro posto. Le azioni reali restano in simulazione finché non le attiva, e approvarne una è una
> sua decisione. Prima di fare affidamento su Axoltek, legga [`DISCLAIMER.md`](../../../DISCLAIMER.md) (in inglese),
> compresi i suoi [limiti noti](../../../DISCLAIMER.md#known-limitations).

<p align="center">
  <a href="../../assets/brand/teaser.mp4"><img src="../../assets/brand/teaser-preview.webp" alt="Anteprima animata del video di presentazione di Axoltek. La selezioni per aprire il video di 10 secondi." width="720"></a>
  <br>
  <sub>Video di presentazione di 10 secondi (senza audio)</sub>
</p>

## Guarda un report di esempio

<p align="center">
  <a href="../../samples/axoltek-sample-posture-report.html"><img src="../../samples/sample-report-preview.webp" alt="Parte iniziale di un report di sicurezza di esempio di Axoltek: dati chiave, come un punteggio di rischio di 81 su 100 e il numero di rilievi alti e medi, e un grafico ad anello dei rilievi per gravità" width="720"></a>
</p>

Ecco come appare un report Axoltek completo. È stato creato a partire da un'organizzazione inventata, quindi tutti i nomi, gli indirizzi e i rilievi sono di fantasia. Mostra dati chiave e grafici per la direzione, una mappa del mondo dei servizi esposti su Internet, come un attaccante potrebbe concatenare i problemi, una tabella di marcia per le correzioni e tutti i dettagli tecnici.

- [Apri il report di esempio (HTML)](../../samples/axoltek-sample-posture-report.html) (in inglese). GitHub mostra i file HTML come codice: scarica il file e aprilo nel browser.
- [Scarica il report di esempio in PDF](../../samples/axoltek-sample-posture-report.pdf) (circa 2 MB, in inglese).

---

## Perché Axoltek

L'axolotl rigenera ciò che perde. Axoltek si basa sulla stessa idea: un problema viene trovato, viene contenuto
solo quando le persone approvano, e la maggior parte delle modifiche si può annullare; la scheda dice quando una non
si può. Il software sorveglia e si occupa delle pratiche. Le persone prendono le decisioni.

Per approfondire ogni funzione, comando e regola di sicurezza, legga la [guida completa](../../GUIDE.md) (in inglese),
[`QUICKSTART.md`](../../../QUICKSTART.md) (in inglese) e le guide utente in [`docs/user/`](../../user/README.md).

## Funzioni principali

<p align="center">
  <img src="../../assets/brand/capabilities-grid.webp" alt="Nove riquadri illustrati, ciascuno con la mascotte axolotl: un cervello di IA luminoso dentro un piccolo computer a forma di casa; due mani che girano due chiavi insieme; un telefono, un altoparlante intelligente e un orologio sotto una cupola su una rete domestica; un radar che individua un punto rosso su una mappa di rete; una minaccia sigillata in un cubo di vetro; l'axolotl che rigenera il proprio braccio; una catena di blocchi di vetro sigillati; una mano che si allunga verso uno scrigno esca; e fumetti in molti colori" width="100%">
</p>

| | | |
|---|---|---|
| **1. IA locale adatta al suo hardware.** L'app legge la memoria e l'hardware grafico di questo computer e suggerisce una dimensione di modello aperto adatta, nel rispetto della sua politica sull'IA. | **2. Le persone approvano.** Le azioni ad alto impatto richiedono due persone diverse e identificate per nome, ciascuna sul proprio dispositivo registrato. | **3. Approvi dal telefono o dal tablet.** Ogni approvatore registra il proprio telefono o tablet tramite un link monouso inviato al proprio canale di allerta. Le azioni reali richiedono anche un codice dall'app di autenticazione di quel telefono. Il telefono usa il suo browser, un'app di autenticazione e un'app di allerta come ntfy: non c'è nessuna app Axoltek da installare. |
| **4. Rilevamento in tempo reale.** Nove controlli di allerta (D1-D9) esaminano i log importati e gli avvisi in arrivo alla ricerca di schemi di attacco noti. | **5. Contenimento.** Piani costruiti dal codice agiscono tramite connettori come Microsoft Entra ID, Microsoft Defender, AWS IAM, Active Directory, OPNsense e i firewall dei computer. Simulazione per impostazione predefinita. Per ora la modalità reale richiede Windows, dove funziona l'archivio dei segreti dei connettori. | **6. Annullare e ripristinare.** I passaggi che si possono annullare hanno il proprio annullamento, e la scheda dice chiaramente quando un passaggio non si può annullare. Ogni blocco ha un'ora di fine. Un ripristino è un nuovo piano che due persone approvano. |
| **7. Registro con rilevamento delle manomissioni.** I thread degli incidenti, le esecuzioni e i log di audit sono concatenati tramite hash e sigillati su questo computer. Quando un record non corrisponde più al suo sigillo, la sala crisi interrompe gli aggiornamenti e lo segnala. Questo rileva le modifiche; non può impedire a chi usa lo stesso account del computer di farle. | **8. Esche e trappole.** Axoltek suggerisce dove un'esca individuerebbe presto un intruso. Due persone la approvano e una persona la colloca. | **9. Linguaggio semplice, 10 lingue.** Le schede hanno un aiuto in parole semplici. L'app, i suoi testi di aiuto e la struttura dei report sono disponibili in 10 lingue. |

## Come funziona la sala crisi

<p align="center">
  <img src="../../assets/brand/war-room-story.webp" alt="Quattro riquadri: l'axolotl nota un avviso rosso su una mappa di rete sul monitor di una scrivania; una persona valuta tre scelte rappresentate da uno scudo, un lucchetto e una freccia di annullamento; una seconda persona approva su un tablet dal divano; entrambe osservano la minaccia sigillata in un esagono accanto a una catena di blocchi di registro sigillati" width="100%">
</p>

1. **Segnale.** Un controllo di allerta trova uno schema di attacco noto nei log o negli avvisi che ha ricevuto.
   Propone un contenimento solo quando due fonti indipendenti concordano; altrimenti sorveglia o dà consigli.
2. **Proposta.** Axoltek apre un incidente e mostra una scheda decisionale in parole semplici: cosa sta succedendo,
   cosa farebbe l'approvazione, il rischio di agire e quello di aspettare, e se si può annullare. Il piano è
   costruito dal codice a partire da una mappa fissa. L'IA locale facoltativa può riformulare la scheda, ma non
   sceglie mai l'azione.
3. **Seconda approvazione.** La prima persona approva sul proprio dispositivo. Non si esegue nulla finché una
   seconda persona, diversa, non approva su un secondo dispositivo, diverso, come il proprio telefono o tablet
   registrato.
4. **Eseguire e verificare.** Ogni passaggio viene verificato prima e dopo l'esecuzione. Se un passaggio fallisce, il
   suo annullamento viene eseguito una volta (se esiste ed è sicuro eseguirlo da solo) e la scheda torna alle
   persone. Tutto viene scritto nel registro concatenato tramite hash.

## Cosa fa bene

- **Analisi della postura e report.** Rilevazione in sola lettura in 12 ambiti, dalla rete e dall'identità al cloud
  e ai servizi di IA, con livelli più rigorosi soggetti ad approvazione umana. Report in HTML (scuro o chiaro),
  stampa in PDF e Markdown.
- **Controlli con credenziali.** Con un account che lei fornisce e un'autorizzazione scritta registrata, legge il
  software installato, gli aggiornamenti e le impostazioni dei computer Windows (WinRM) e Linux (OpenSSH), senza
  modificare nulla.
- **Confronto delle vulnerabilità offline.** Scarichi una volta i dati sulle vulnerabilità (Microsoft, OSV.dev,
  endoflife.date) e li confronti sul suo computer, così un risultato può indicare Confermato invece di Potenziale.
- **Correzione guidata.** Indicazioni di correzione per ogni risultato, un catalogo di comandi firmato ed
  esportazioni da rivedere prima dell'esecuzione. Niente viene applicato da solo: eseguire una correzione resta sul
  percorso approvato dalle persone.
- **Mappatura sui framework e pacchetti di evidenze.** I risultati vengono mappati su framework come ISO/IEC 27001,
  SOC 2, PCI DSS, NIST CSF 2.0 e CIS Controls v8, e un pacchetto di evidenze per l'auditor raccoglie le evidenze.
  Questo supporta il suo lavoro di preparazione; non è un audit.
- **Dati pronti per l'uso offline.** I cataloghi delle minacce e i dati sulle vulnerabilità scaricati continuano a
  funzionare senza connessione a internet.
- **Prima di tutto l'interfaccia grafica.** Dopo l'avvio, l'uso normale non richiede di modificare file, né
  variabili d'ambiente, né console.
- **Privacy.** Nessuna telemetria viene inviata al progetto. L'IA nel cloud è disattivata per impostazione
  predefinita.

## Sicurezza by design

- **L'IA non autorizza mai.** L'IA può suggerire o riformulare. Non può concedere un perimetro, approvare o eseguire
  nulla.
- **Controlli umani.** I controlli intrusivi richiedono l'approvazione di una persona identificata; il livello più
  rigoroso e il contenimento reale richiedono due persone diverse.
- **Chiusura in caso di errore.** Un'impostazione o un record mancante, illeggibile o manomesso significa "no": la
  modalità reale torna alla simulazione, e un record che non corrisponde più al suo sigillo interrompe gli
  aggiornamenti della sala crisi.
- **Una sola azione automatica, molto limitata.** Solo se la attiva: quando qualcuno usa un'esca registrata, Axoltek
  può disattivare quell'esca e bloccare brevemente l'indirizzo esterno che l'ha usata. Ogni altra azione aspetta le
  persone.
- **Nessuna telemetria.** Axoltek non invia nulla al progetto. Oltre ai sistemi che analizza e ai connettori che
  configura, i dati lasciano il suo computer solo attraverso canali che lei attiva: l'IA nel cloud (disattivata per
  impostazione predefinita), i suoi canali di allerta (per esempio ntfy) e i download di threat intelligence, di dati
  sulle vulnerabilità e di modelli di IA.
- **Content Security Policy rigorosa.** L'app e i report non caricano script, font o CDN esterni.
- **Arresto di emergenza.** Un pulsante interrompe un'esecuzione e rifiuta quelle nuove finché una persona non lo
  ripristina.

Come segnalare una vulnerabilità: [`SECURITY.md`](SECURITY.md) (riepilogo in italiano) e
[`SECURITY.md`](../../../SECURITY.md) (versione inglese, che fa fede).

## Avvio rapido

Usi Axoltek solo su sistemi che le appartengono o che ha il permesso scritto di valutare.

Serve Python 3.11 o successivo. Veda [`INSTALL.md`](../../../INSTALL.md) per la configurazione iniziale, da fare una
sola volta.

**Windows:** fare doppio clic su `easy-gui.bat`.

**macOS / Linux:**

```bash
bash easy-gui.sh
```

L'app si apre nel browser tramite un link di accesso privato che funziona una sola volta. Tutto il resto
(perimetro, approvatori, finestra di test, approvazioni) avviene nell'app. Telefoni e tablet raggiungono Axoltek a
un indirizzo che lei configura nell'app. Per impostazione predefinita il servizio di avviso è in ascolto solo su
questo computer; legga i [limiti noti](../../../DISCLAIMER.md#known-limitations) prima di renderlo raggiungibile da un telefono.

L'analisi della postura e i report funzionano su Windows, macOS e Linux. Per ora il contenimento reale richiede
Windows, perché l'archivio dei segreti dei connettori funziona solo su Windows.

- Installare e verificare gli strumenti: [`INSTALL.md`](../../../INSTALL.md)
- La sua prima valutazione, passo dopo passo: [`QUICKSTART.md`](../../../QUICKSTART.md)
- Guide utente in linguaggio semplice: [`docs/user/`](../../user/README.md)
- La guida completa (architettura, modelli di perimetro, modello di sicurezza, uso da console; in inglese): [`docs/GUIDE.md`](../../GUIDE.md)

## Conformità

Axoltek aiuta la sua organizzazione a raccogliere evidenze e a trovare le lacune in vista del proprio audit. Mappa i
risultati sui controlli dei framework e raccoglie le evidenze per un auditor. Non è un giudizio di audit, né
un'attestazione, né una certificazione, e usarlo non fa sì che qualcuno soddisfi una norma. La posizione onesta,
schema per schema (in inglese):
[`docs/COMPLIANCE-AND-CERTIFICATIONS.md`](../../COMPLIANCE-AND-CERTIFICATIONS.md).

## Licenze in breve

Il codice, la documentazione e i dati propri di Axoltek sono distribuiti con l'[Apache License 2.0](../../../LICENSE)
(`Apache-2.0`).

| Argomento | Cosa vale |
|---|---|
| Usare, modificare e condividere il codice | Consentito per qualsiasi scopo, anche commerciale, gratuitamente, con l'[Apache License 2.0](../../../LICENSE) |
| Quando condivide copie o versioni modificate | Includa [`LICENSE`](../../../LICENSE), mantenga gli avvisi di copyright, brevetti, marchi e attribuzione e il file [`NOTICE`](../../../NOTICE), e segnali i file che ha modificato |
| Il nome, il logo e la mascotte di Axoltek | Riservati: sono marchi di Axoltek e tutti i diritti su di essi sono riservati. L'Apache License non concede alcun diritto di usarli (sezione 6), salvo per descrivere l'origine dell'opera e riprodurre il file `NOTICE`. Veda [`TRADEMARKS.md`](../../../TRADEMARKS.md) |
| Materiali del marchio (banner, illustrazioni, video di presentazione, file del logo) | Riservati (tutti i diritti riservati): [`LICENSES/LicenseRef-Axoltek-Brand-Assets.txt`](../../../LICENSES/LicenseRef-Axoltek-Brand-Assets.txt). Può mostrarli senza modifiche in una copia non modificata di questo repository, oppure in notizie, recensioni, didattica o ricerca, e può mostrare e condividere il logo così come Axoltek non modificato lo visualizza nell'app e nei suoi report. Per qualsiasi altro uso scriva a `brand@axoltek.net` |
| Componenti e dati di terze parti | Ognuno mantiene la propria licenza: [`THIRD-PARTY-NOTICES.md`](../../../THIRD-PARTY-NOTICES.md) |
| Firmware del dispositivo portatile Axoltek | Non è in questo repository e non è coperto dall'Apache License 2.0: è proprietario e non pubblicato |

Axoltek è fornito «così com'è» («AS IS»), senza garanzia, ai sensi delle sezioni 7 e 8 della licenza; veda
[`DISCLAIMER.md`](../../../DISCLAIMER.md). Per domande su uso aziendale, supporto o collaborazioni, veda
[`SUPPORT.md`](../../../SUPPORT.md) (`licensing@axoltek.net`).

*Questo riepilogo non è una consulenza legale; prevale il testo inglese di [`LICENSE`](../../../LICENSE).*

## Contribuire

I contributi sono benvenuti, e il repository ufficiale è curato dai maintainer di Axoltek.

- Solo i maintainer uniscono le pull request, a loro discrezione; possono rifiutare o chiudere qualsiasi pull
  request.
- Apra prima una issue per nuove funzioni, nuove dipendenze, modifiche a un controllo di sicurezza o altre modifiche
  importanti. Piccole correzioni, documentazione e traduzioni possono andare direttamente in una pull request.
- I contributi sono accettati con l'Apache License 2.0 e un
  [Contributor License Agreement](../../../CLA.md) (CLA, versione 2.0) breve e leggero: lei mantiene il diritto d'autore
  sul suo lavoro e concede ad Axoltek un'ampia licenza d'uso, anche nelle versioni future. Lo accetta spuntando la
  casella nel modello della pull request. Ogni commit richiede inoltre una riga DCO `Signed-off-by:`.
- Le pull request automatizzate o non presidiate (sincronizzazioni di mirror, refactoring da bot, agenti di IA non
  presidiati) vengono chiuse senza revisione. L'unica eccezione sono gli aggiornamenti Dependabot del progetto
  stesso.
- Può creare un fork del repository con l'Apache License 2.0. Se distribuisce o pubblica
  una versione modificata, questa deve usare un proprio nome e rimuovere o sostituire i materiali del marchio. Nessun fork, mirror o sincronizzazione è una fonte ufficiale di Axoltek, e le modifiche
  rientrano solo tramite una normale pull request revisionata.

L'aiuto sui [limiti noti](../../../DISCLAIMER.md#known-limitations) è particolarmente gradito.

Legga il riepilogo in italiano [`CONTRIBUTING.md`](CONTRIBUTING.md) e, in inglese,
[`CONTRIBUTING.md`](../../../CONTRIBUTING.md), [`GOVERNANCE.md`](../../../GOVERNANCE.md) e il
[`CODE_OF_CONDUCT.md`](../../../CODE_OF_CONDUCT.md). Domande e aiuto: [`SUPPORT.md`](../../../SUPPORT.md).

## Sicurezza

Segnali le vulnerabilità in privato, tramite la segnalazione privata delle vulnerabilità di GitHub o a
`security@axoltek.net`, mai in una issue pubblica. Dettagli e tempi di risposta: [`SECURITY.md`](SECURITY.md)
(riepilogo) e [`SECURITY.md`](../../../SECURITY.md) (inglese).

## Traduzioni

Fa fede il testo inglese. Le altre nove lingue sono traduzioni automatiche non ancora riviste da madrelingua; le
correzioni sono molto gradite. Sono vincolanti solo le versioni inglesi di [`LICENSE`](../../../LICENSE),
[`NOTICE`](../../../NOTICE), [`CLA.md`](../../../CLA.md), [`TRADEMARKS.md`](../../../TRADEMARKS.md), [`DISCLAIMER.md`](../../../DISCLAIMER.md) e dei
testi di licenza in [`LICENSES/`](../../../LICENSES/); i riepiloghi tradotti sono
forniti per comodità e, in caso di differenze, prevale il testo inglese. Come aiutare:
[`TRANSLATING.md`](../TRANSLATING.md).

## Marchi

Axoltek(TM), il logo e la mascotte axolotl sono marchi non registrati di Axoltek. L'Apache License 2.0 non concede
diritti sui marchi. Può creare un fork di questo repository; se distribuisce una versione modificata, segnali i file
modificati, le dia un nome diverso che non crei confusione, rimuova o sostituisca i materiali del marchio e mantenga
il file [`NOTICE`](../../../NOTICE). Gli altri nomi di prodotto sono marchi dei rispettivi titolari, citati solo per
indicare con che cosa funziona Axoltek; non implicano affiliazione né approvazione. Veda
[`TRADEMARKS.md`](../../../TRADEMARKS.md).

---

<p align="center"><sub>© 2026 Axoltek (axoltek.net) e collaboratori · <a href="https://www.axoltek.net">www.axoltek.net</a> · Distribuito con licenza <a href="../../../LICENSE">Apache License 2.0</a>. Fornito «così com'è» («AS IS»), senza garanzia; veda <a href="../../../DISCLAIMER.md">DISCLAIMER.md</a>. Nulla di quanto scritto qui è una consulenza legale.</sub></p>
