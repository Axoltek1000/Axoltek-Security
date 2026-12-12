<!-- translation: lang=it source=docs/user/en/user-guide.md source-sha256=018a9d5d7031 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Usare la finestra di Axoltek

[Torna all'indice della guida](index.md)

*Le schermate sono in corso di aggiunta. Fino ad allora, le immagini di questa pagina potrebbero non essere visualizzate.*

Questa pagina La accompagna dal primo avvio al primo report. I nomi delle schede sono indicati in
**grassetto**, esattamente come compaiono nella finestra.

<!-- section: before-you-start -->
## Prima di iniziare

- Installi Axoltek come descritto nella [guida all'installazione](install.md). La
  [guida rapida](quickstart.md) contiene gli stessi passaggi per chi preferisce la riga di comando.
- Si assicuri di essere autorizzato a controllare la rete. Per la rete di casa Sua, lo è. Per
  un'azienda, ottenga prima l'autorizzazione scritta del proprietario.
- Chiuda gli altri programmi che generano molto traffico di rete. Una scansione può durare da pochi
  minuti a un'ora, a seconda delle dimensioni della rete e del profilo di velocità.

<!-- section: open-gui -->
## Aprire la finestra

Su Windows, faccia doppio clic su `easy-gui.bat` nella cartella di Axoltek. Su macOS o Linux,
esegua `./easy-gui.sh` dalla cartella di Axoltek. Si apre una piccola finestra della console,
quindi il browser web mostra la finestra di Axoltek. Funziona solo sul Suo computer; non è un sito
web su Internet.

`easy-run.bat` (o `./easy-run.sh` su macOS o Linux) apre la stessa finestra. Tutto si inserisce
nella finestra: il nome di chi approva, cosa testare, l'elenco da non toccare, la finestra di test e
le conferme di livello 3. Non serve mai aprire o modificare un file. Prima di un'esecuzione, l'elenco
**Pronto per l'avvio?** mostra ciò che manca ancora e il suo pulsante **Correggi** porta al punto
giusto. L'esecutore da console solo testo è riservato all'uso avanzato (`easy-run.bat --console`).

Il browser apre Axoltek tramite un link di accesso privato. Ogni link funziona una sola volta e
scade dopo 5 minuti; qualsiasi altro browser vede una pagina bloccata. Se Le serve un nuovo link,
prema Invio nella finestra della console e apra il link che viene mostrato. Tenga aperta la
finestra della console mentre usa Axoltek.

Se Axoltek è già in esecuzione per questa cartella, un secondo avvio si interrompe e Le indica
dove si trova l'istanza già in esecuzione.

<!-- section: setup-wizard -->
## La configurazione guidata (primo avvio)

La prima volta che apre Axoltek compare la **Configurazione guidata**. Può riaprirla in qualsiasi
momento con il pulsante **Configurazione guidata** in alto nella finestra.

1. **0. Uso accettabile (obbligatorio).** Legga le brevi regole. Selezioni **Ho letto la politica
   di uso accettabile e accetto di rispettarla.**, quindi prema **Accetta e continua**. Finché non
   accetta, nient'altro funziona.
2. **1. Hardware di sistema & livello locale.** Axoltek esamina la memoria e la scheda grafica del
   Suo computer per suggerire quali modelli di IA locali può eseguire. Non deve modificare nulla.
3. **2. Stato provider verificato.** Mostra quali assistenti di IA sono disponibili. L'IA è
   facoltativa. Se desidera un'IA privata sul Suo computer, la procedura guidata mostra come
   installare Ollama.
4. **3. Giurisdizione & profilo di policy dei modelli IA.** Scelga le regole valide nel luogo in
   cui si trova, in modo che vengano suggeriti solo modelli di IA adatti.
5. **4. Modelli consigliati (per ruolo).** Facoltativo. Scarica un modello di IA locale suggerito
   solo dopo il Suo consenso.
6. Prema **Applica configurazione**, oppure **Chiudi** per saltare le parti facoltative.

![Il primo passaggio della configurazione guidata: le regole di uso accettabile](../../../tools/axoltek/tutorial/img/it/setup-wizard-aup.png)

<!-- section: language -->
## Scegliere la lingua

Usi l'elenco delle lingue in alto nella finestra. La finestra cambia lingua immediatamente. I
report creati in seguito usano la stessa lingua per titoli ed etichette.

![L'elenco delle lingue in alto nella finestra](../../../tools/axoltek/tutorial/img/it/language-select.png)

<!-- section: start-guide -->
## "Da dove comincio?"

Il pannello **Da dove comincio?** in alto elenca gli obiettivi più comuni, per esempio
**Controlla la rete di casa o del piccolo ufficio** oppure **Condividi i risultati con la
direzione, un revisore o un assicuratore**. Ogni obiettivo indica quali schede usare, in ordine, e
quali può ignorare. Le servono solo poche schede.

Il pulsante **Tour guidato** in alto nella finestra mostra lo stesso percorso sotto forma di breve
presentazione.

![Il pannello "Da dove comincio?" con il suo elenco di obiettivi](../../../tools/axoltek/tutorial/img/it/start-guide.png)

<!-- section: scope -->
## Passaggio 1: Ambito e incarico

La scheda **01 · Ambito & incarico** registra che cosa sta controllando e chi lo ha autorizzato.

1. Digiti il **Nome organizzazione / patrimonio valutato**, per esempio il nome della Sua azienda
   oppure "Rete di casa".
2. Digiti il **Nome & qualifica dell'approvatore autorizzato**: la persona che ha autorizzato il
   controllo. Per la Sua casa, è Lei.
3. L'indirizzo e-mail di contatto e l'indirizzo postale sono facoltativi.
4. Selezioni **Confermo di essere autorizzato a valutare l'organizzazione / il patrimonio sopra
   indicato e accetto le regole di ingaggio per questa valutazione.**
5. Prema **Applica autorizzazione**. La scheda ora mostra che l'ambito è autorizzato.

Axoltek individua la Sua rete da solo. Se la rete è grande, può digitare un intervallo di
indirizzi in **Limita la scansione a una sottorete (facoltativo)**. Un intervallo digitato non
viene mai scansionato subito: compare in **Proposte di ambito in sospeso** e deve prima essere
accettato da Lei. Nulla amplia l'ambito automaticamente.

![La scheda Ambito e incarico con la casella di autorizzazione selezionata](../../../tools/axoltek/tutorial/img/it/scope-card.png)

<!-- section: tier -->
## Passaggio 2: Livello di esecuzione

La scheda **02 · Livello di esecuzione & governance** stabilisce fin dove può spingersi il
controllo.

- **Tier 1 (Scansione posture autonoma in sola lettura)** si limita a osservare. Trova dispositivi
  e punti deboli noti senza tentare di forzare l'accesso. Scelga il Tier 1 per la prima esecuzione.
- **Tier 2 (Validazione attiva controllata)** aggiunge test pratici, ma solo per le attività che
  Lei seleziona. È necessario anche per i controlli con accesso descritti in
  [Guardare dentro i propri computer](credentialed-collection.md).
- **Tier 3 (Hardening finale & revisione purple team)** richiede l'approvazione di due persone
  diverse ed è pensato per revisioni formali.

**Solo piano (simulazione)** mostra che cosa verrebbe eseguito senza toccare nulla. Non produce
un report.

![La scheda Livello di esecuzione con il Tier 1 selezionato](../../../tools/axoltek/tutorial/img/it/tier-card.png)

<!-- section: credentialed -->
## Facoltativo: guardare dentro i computer

Una scansione normale osserva i Suoi computer dall'esterno, come farebbe un visitatore. Se
desidera che Axoltek acceda ai computer e legga gli aggiornamenti installati, il software e le
impostazioni di sicurezza, usi la scheda **Guardare dentro i propri computer (controlli con
credenziali)**. Ha una propria guida in cinque passaggi:
[Guardare dentro i propri computer](credentialed-collection.md). Per una rete domestica può
saltarla.

<!-- section: ai -->
## Facoltativo: spiegazioni con l'IA

La scheda **03 · Sintesi IA & sessioni CLI** può aggiungere al report spiegazioni in linguaggio
semplice.

- **Nessuno** non usa l'IA. Il report è comunque completo.
- **Ollama locale** usa un modello di IA privato sul Suo computer. Nulla lascia il Suo computer.
- Le opzioni cloud (Anthropic Claude, Google Gemini, OpenAI ChatGPT) inviano i rilievi, come nomi
  di computer e nomi di account, a quella società. Funzionano solo dopo che Lei ha selezionato la
  casella del consenso e premuto **Approva questo provider per l'incarico**. La Sua chiave API non
  viene mai salvata.

La stessa scheda contiene il **Profilo di velocità della scansione**. **Standard** è quello
consigliato. **Rapido** è più veloce ma salta alcuni controlli. **Approfondito** è il più completo
e il più lento.

<!-- section: run -->
## Passaggio 3: Eseguire la valutazione

Prema **Avvia valutazione sicurezza**. Resti nelle vicinanze durante l'esecuzione: Axoltek
potrebbe chiederLe di approvare un passaggio più rischioso, e una richiesta a cui nessuno risponde
entro 5 minuti viene saltata in modo sicuro.

- **Arresto di emergenza** termina subito l'esecuzione e chiude i programmi di scansione. Lascia
  inoltre un flag STOP che blocca nuove esecuzioni finché Lei non lo cancella nella scheda Ambito e
  incarico.
- **Ricomincia da capo** elimina tutte le esecuzioni precedenti, i rilievi, le evidenze e le
  impostazioni. Lo usi solo quando desidera davvero ricominciare.

![I pulsanti di esecuzione e il profilo di velocità](../../../tools/axoltek/tutorial/img/it/run-controls.png)

<!-- section: watch -->
## Passaggio 4: Seguire l'avanzamento

La scheda **Sequenza di esecuzione & stato in tempo reale** mostra la fase corrente, un timer e un
registro in tempo reale. Al termine dell'esecuzione, un riepilogo mostra quanti rilievi ci sono,
quali azioni sono state bloccate dalla protezione di sicurezza ed eventuali avvisi.

![La scheda dello stato in tempo reale durante un'esecuzione](../../../tools/axoltek/tutorial/img/it/stepper-live.png)

<!-- section: adaptive-defence -->
## Facoltativo: difesa adattiva

Selezioni **Difesa adattiva (livello 1, controlli sicuri automatici)** subito sopra il pulsante di avvio
perché gli aiutanti di Axoltek approfondiscano ciò che la scansione ha trovato. Funzionano con regole
fisse, senza IA, a meno che non scelga un modello di IA controllato di questo computer nella console di
difesa (vedi sotto). Da soli eseguono solo controlli sicuri in sola lettura e
scrivono file di piano; tutto ciò che è più rischioso compare come raccomandazione su cui decide una
persona. L'opzione è disattivata per impostazione predefinita e non viene ricordata per l'esecuzione
successiva.

Apra la scheda **03 · Console di difesa (difesa adattiva)** per seguirli:

- **Cosa sta facendo ora** è un elenco in diretta. Prema **Perché?** su una riga per vedere il motivo e
  le evidenze.
- **Fatto e verificato** elenca i controlli eseguiti e cosa ha mostrato un secondo controllo.
- **Verifica** indica se il registro delle attività è ancora integro.
- **Metti in pausa** lascia finire il passo in corso e non avvia nulla di nuovo; **Riprendi** continua.
  Il pulsante rosso **STOP** termina subito l'intera esecuzione, come l'arresto di emergenza.

Il rapporto contiene una sezione **Difesa adattiva** con gli stessi passi, giro per giro. Le versioni
per il consiglio, l'assicuratore e l'autorità di vigilanza omettono questo dettaglio.

**Facoltativo: un modello di IA locale.** La scheda **Impostazioni IA della difesa** nella stessa scheda è
disattivata per impostazione predefinita. Apra prima **Controllare un modello di IA**, scelga un modello
già installato su questo computer e prema **Controlla questo modello** (usa solo dati di esempio
inventati e non scarica nulla). Solo un modello che ha superato il controllo per un compito può essere
scelto per quel compito. L'IA poi si limita a mettere in ordine i passi sicuri di Axoltek e a scrivere
brevi note in inglese; ogni riga dell'elenco in diretta indica se l'ha scelta l'IA o una regola fissa.
**L'IA scrive i propri script di controllo** resta in grigio con la velocità Delicata e con Normale o
Veloce funziona solo mentre lei è all'app: se la chiude, la nasconde o la lascia inattiva per 10 minuti,
nessuno script scritto dall'IA viene eseguito.

![La console di difesa con l'elenco in diretta](../../../tools/axoltek/tutorial/img/it/defence-console.png)

Perché un modello che supera tutti i compiti attivi la difesa adattiva come impostazione predefinita su questo computer, spunta **Usa questo controllo anche come controllo di rilascio dell'IA su questo computer** prima di premere **Controlla questo modello**. Finché il proprietario non configura le chiavi, questo risultato è protetto da un checksum, non da una firma.

![Impostazioni IA della difesa / Controllare un modello di IA](../../../tools/axoltek/tutorial/img/it/defence-ai-settings.png)

**Serve il suo OK.** I passi più rischiosi (livello 2 e livello 3) non vengono mai eseguiti da soli: ognuno diventa
una scheda nell'elenco **Serve il suo OK** della stessa scheda. Una scheda dice che cosa succederà, perché, che cosa
succede se dice di no, come annullarlo e chi deve approvarlo. Scriva il suo nome completo, poi prema **Approva**,
**Salta** o **Rifiuta**. Una scheda che nessuno decide in tempo viene saltata e non viene eseguito nulla. Alcune
schede in questa versione sono solo raccomandazioni e non hanno il pulsante **Approva**. Un passo di livello 3
richiede due persone diverse: dopo averlo approvato, prema **Invia link al telefono**. Un link monouso arriva al
telefono della seconda persona, che conferma lì con il proprio nome; non viene mai mostrato nell'app. Senza una
seconda persona il passo resta una raccomandazione. I passi approvati vengono eseguiti durante un'esecuzione
presidiata o quando preme **Esegui ora i passi approvati**. In questo modo vengono eseguiti solo i passi di livello 2. I passi di livello 3 vengono registrati come approvati; vengono eseguiti solo i piani di contenimento, come descritto più avanti in **Contenimento reale**.

![Schede di Serve il suo OK](../../../tools/axoltek/tutorial/img/it/defence-approvals.png)

**Policy di livello 2 firmata.** Se approva continuamente lo stesso controllo di livello 2 a basso rischio, la
scheda **Policy di livello 2 firmata** le permette di autorizzarlo in anticipo. Scelga cosa può succedere, su quali
dispositivi, quante volte e per quanti giorni (al massimo 30), prema **Mostra in parole semplici** e legga il
risultato. Poi scriva il suo nome completo e la passphrase della sua chiave dell'operatore e prema **Firma e salva
la policy**. Anche così nulla di livello 2 viene eseguito mentre lei non è all'app, e **Ritira la policy** la
disattiva di nuovo in qualsiasi momento.

![Policy di livello 2 firmata](../../../tools/axoltek/tutorial/img/it/defence-policy-wizard.png)

**Prossime mosse probabili di un attaccante.** Dopo un'esecuzione con la difesa adattiva, la scheda **Prossime
mosse probabili di un attaccante** mostra fino a tre percorsi che un attaccante potrebbe seguire con più probabilità
in base a quanto trovato dalla valutazione. Ogni percorso è contrassegnato come **Previsione**: è ricavato dai
risultati, non è un fatto accaduto. Ognuno mostra le sue fasi di attacco, se è aperto, in chiusura o chiuso, e cosa
fa Axoltek al riguardo. **Punti deboli condivisi da più percorsi** indica i punti in cui una sola correzione chiude
più di un percorso. **Copertura di ogni fase dell'attacco** mostra, per ogni fase di un attacco, quanti rilevamenti,
interventi di rafforzamento ed esche la coprono; una lacuna significa che nulla copre ancora quella fase.

![Prossime mosse probabili di un attaccante e copertura delle fasi dell'attacco](../../../tools/axoltek/tutorial/img/it/defence-routes.png)

**Modalità sorveglianza.** La modalità sorveglianza è spenta per impostazione predefinita. Per usarla, imposti
**Difesa adattiva** su **Per esecuzione e sorveglianza tra le esecuzioni** nella scheda **Modalità sorveglianza**,
poi prema **Avvia la sorveglianza** e confermi. Finché l'app è aperta, dà un'occhiata leggera ogni 15 minuti,
controlla una volta al giorno i dispositivi nel perimetro con controlli sicuri di sola lettura e trasforma tutto il
resto in una scheda in **Serve il suo OK**. Non cambia mai nulla da sola. L'etichetta **Sorveglianza attiva** mostra
il suo ultimo segno di vita; se smette di rispondere, l'etichetta lo indica e l'app la termina. **Ferma la
sorveglianza** la termina in qualsiasi momento, come pure **STOP** e l'arresto di emergenza. In **Continua a
sorvegliare quando l'app è chiusa**, scriva il suo nome completo, prema **Crea l'attività di Windows** e confermi:
l'attività esegue solo controlli leggeri, con il suo account e senza password salvata, e **Rimuovi l'attività di
Windows** la toglie di nuovo. **Cosa ha notato la sorveglianza** elenca segni di attacchi automatizzati. Un file di
rallentamento suggerito per un server web può essere scaricato per la revisione; l'app non lo applica mai.

![La scheda Modalità sorveglianza](../../../tools/axoltek/tutorial/img/it/defence-watch.png)

**Avvisi e seconda persona.** Un passo di Tier 3 richiede una seconda persona che confermi sul proprio telefono.
In **Avvisi e seconda persona**, scriva il suo nome completo e quello della seconda persona, prema **Salva** per
ciascuna e prema **Mostra configurazione del telefono** per ciascuna e inserisca il server e l'argomento privato mostrati nell'app gratuita ntfy sul telefono personale di quella persona. Per sicurezza il codice della seconda persona viene mostrato una sola volta, subito dopo il salvataggio: se il suo telefono va configurato di nuovo, prema **Crea un nuovo codice** mentre la persona è con lei. Devono essere due persone
diverse. Compili l'**Indirizzo che i telefoni usano per raggiungere il servizio avvisi**, poi prema **Avvia il
servizio avvisi**. Si ferma quando l'app si chiude o quando preme **Ferma il servizio avvisi**; l'app non lo avvia
mai da sola.

![Avvisi e seconda persona](../../../tools/axoltek/tutorial/img/it/defence-alert-setup.png)

**Contenimento reale.** Axoltek può eseguire un piccolo insieme fisso di passi di contenimento nei propri sistemi, per esempio
disattivare un account o bloccare un indirizzo per un tempo stabilito. Prepararlo nella stessa scheda:

1. In **Connettori di difesa e cassaforte**, premere **Aggiungi connettore**, compilare il modulo e premere **Salva connettore**. I segreti vengono conservati cifrati
   su questo computer e non vengono mai più mostrati. **Prova connessione** esegue un solo controllo in sola lettura.
2. In **Cosa può fare la difesa attiva (ambito)**, scegliere i tipi di azione e gli indirizzi consentiti e premere **Salva autorizzazioni dell'ambito**.
3. In **Persone approvatrici e loro dispositivi**, premere **Registra un dispositivo** per ogni persona approvatrice. Il link di registrazione va solo all'app del telefono di quella persona; questo computer mostra solo un codice di abbinamento di 6 cifre. Sul proprio telefono la persona apre il link, digita il codice di abbinamento e il proprio nome completo, poi aggiunge la chiave a un'app di autenticazione. Nessuno può farlo per un'altra persona da questo computer. Tenere riservato il codice di configurazione del canale di avviso di ogni persona approvatrice: chi lo ha potrebbe registrare anche il primo telefono di quella persona.
4. In **Modalità reale**, digitare il proprio nome completo e LIVE, poi premere **Attiva la modalità reale**. La modifica viene registrata.
   **Disattiva la modalità reale** ha effetto subito. Fino ad allora ogni piano produce solo un rapporto di simulazione e non cambia nulla.

![Connettori di difesa e cassaforte](../../../tools/axoltek/tutorial/img/it/defence-connectors.png)

![Persone approvatrici e loro dispositivi](../../../tools/axoltek/tutorial/img/it/defence-approver-devices.png)

![Modalità reale](../../../tools/axoltek/tutorial/img/it/defence-live-mode.png)

Quando un avviso corrisponde a una procedura fissa, compare un **Piano di contenimento** con il nome del tipo di avviso. Entrambe le persone approvatrici entrano nella **Sala crisi** con il codice del proprio telefono. La prima preme **Approva con il codice del mio dispositivo** su questo computer; poi **Invia il link al telefono del secondo approvatore** invia un link monouso al telefono della seconda persona, che lì legge il piano e conferma con il proprio codice. Dopo che due persone diverse hanno approvato su due telefoni diversi, premere **Esegui il piano approvato**. **Cosa è successo** mostra ogni passo e il suo controllo, e **Prepara annullamento** crea un nuovo piano che richiede di nuovo due approvazioni. L'IA non approva mai e non esegue mai un passo.

![Sala crisi](../../../tools/axoltek/tutorial/img/it/defence-war-room.png)

![Cosa è successo](../../../tools/axoltek/tutorial/img/it/defence-timeline.png)

**Due cose si chiamano «sala crisi».** La scheda **Sala crisi** sotto **Piano di contenimento** (più
sopra) è la riunione vera e propria: le due persone che approvano vi entrano con il codice del proprio telefono e,
finché è aperta, un piano può essere eseguito. La scheda **Sala crisi** più in basso nella **Console di difesa** è la
**sala crisi dal vivo**: lo schermo condiviso di un incidente in cui si leggono le schede, si parla e si decide. Si
usano entrambe: entrare nella riunione, poi decidere nella sala crisi dal vivo.

**Tre pulsanti inviano qualcosa a un telefono, e ognuno ha un solo compito.**

* **Registra un dispositivo** (Persone approvatrici e loro dispositivi) invia una sola volta il link di registrazione di una persona,
  per associare il suo telefono.
* **Invita la seconda persona approvatrice tramite telefono** / **Invia il link al telefono del secondo approvatore** (la riunione e il piano) invitano la seconda persona a
  entrare e a confermare quel piano.
* **Invia il link della sala crisi a un telefono** (sala crisi dal vivo) permette alla seconda persona di vedere e usare la sala crisi dal
  vivo sul proprio telefono o tablet. Funziona solo sul suo telefono registrato, solo sulla stessa rete, e smette di
  funzionare quando la sala viene chiusa.

**Usare la sala crisi dal vivo.**

1. Aprire la scheda **Console di difesa**. In **Sala crisi**, lasciare selezionato **Aperti** e
   scrivere il proprio nome completo.
2. Premere l'incidente. Si apre il pannello con tutte le schede di quell'incidente.
3. Leggere la scheda dall'alto. La riga dell'orologio conta i minuti **trascorsi** dal primo avviso e ricorda che gli
   aggressori spesso si spostano entro circa 29 minuti. È un promemoria, non un timer: allo scadere non succede nulla
   da solo. Una seconda riga indica per quanto tempo la riunione resta aperta senza attività.
4. Leggere **Cosa sta succedendo**, **In parole di tutti i giorni**, **Cosa fa Approva**,
   **Rischio se agiamo ora**, **Rischio se aspettiamo** e **Si può annullare?**.
5. Per coinvolgere la seconda persona che approva, sceglierla in **Invia il link della sala crisi a un telefono** e premere il pulsante.
6. Ogni persona preme **Approva** o **Rifiuta** sul proprio dispositivo, con il codice della propria app
   di autenticazione. Dopo il primo **Approva** la scheda indica che serve una seconda persona e le altre persone
   che approvano ricevono un breve avviso (senza link né dettagli). Non viene eseguito nulla finché una seconda persona
   diversa, su un secondo dispositivo diverso, non ha approvato. **Rifiuta** ferma il piano e non cambia
   nulla.
7. Alla fine, scrivere il proprio nome completo, spuntare la casella e premere **Chiudi la sala crisi**. I link per il
   telefono smettono di funzionare; la registrazione viene conservata.

![Sala crisi: una scheda in linguaggio semplice](../../../tools/axoltek/tutorial/img/it/warroom-card.png)

![La riga dell'orologio in cima alla scheda](../../../tools/axoltek/tutorial/img/it/warroom-countdown.png)

![In parole di tutti i giorni](../../../tools/axoltek/tutorial/img/it/warroom-analogy.png)

![Sala crisi alla larghezza di un telefono](../../../tools/axoltek/tutorial/img/it/warroom-phone.png)

**I tipi di scheda.**

* **Si propone un passo di protezione**: una scheda con **Approva** e **Rifiuta**. Servono due persone.
* **Da controllare da parte di una persona** (consiglio): un controllo ha trovato qualcosa che nessun passo automatico deve toccare, per
  esempio un varco di rete diventato silenzioso. La scheda mostra **Cosa succede ora** e che cosa
  controllare; non c'è nulla da approvare.
* **In attesa di un secondo segnale**: finora l'ha visto una sola fonte. Axoltek continua a osservare e propone un passo solo
  quando una seconda fonte indipendente concorda.
* **Riformulato dall'IA locale**: l'assistente IA ha riformulato la scheda con parole più semplici. Fatti, passi e
  obiettivi sono gli stessi della scheda originale; **Che cosa ha visto l'IA?** mostra esattamente che cosa ha ricevuto
  l'IA.
* «La cronologia della sala crisi è stata modificata al di fuori di Axoltek. Gli aggiornamenti sono fermi. Le approvazioni vengono comunque verificate separatamente.» La registrazione di questo incidente non corrisponde più al suo sigillo (come un sigillo
  strappato su una busta). Chiudere la sala crisi e chiedere a chi si occupa di questo computer di controllare che
  cosa è cambiato.

**Controlli di avviso.** La scheda **Controlli di avviso** mostra nove controlli con nomi semplici, per esempio
«Accesso copiato usato due volte» o «Strumenti di controllo remoto non approvati», e quanti rilievi ha avuto ciascuno nelle ultime 24 ore. Premere
**Controlla ora** dopo aver importato i log. In **Sensibilità** è possibile cambiare le soglie,
spuntare gli strumenti di controllo remoto che il team usa davvero (questi non vengono segnalati), decidere quando
segnalare i segreti di connessione vecchi e importare il proprio elenco di driver a rischio. Scrivere il proprio nome
completo, confermare e premere **Salva le impostazioni dei controlli**. I controlli cercano schemi noti nei registri forniti: possono
non vedere un attacco e dare falsi allarmi, come un rilevatore di fumo che non sente ogni incendio e a volte suona per
un toast.

**Controllo di sicurezza di Axoltek.** Anche Axoltek può essere un bersaglio, come la serratura di una cassaforte. La scheda
**Controllo di sicurezza di Axoltek** controlla come è configurato Axoltek su questo computer: a chi rispondono il pannello di
controllo e il server dei modelli, l'archivio dei segreti di connessione, l'età dei segreti salvati e se sono pronte
due persone che approvano e una di riserva. Ogni riga mostra **Bene** (OK),
**Da controllare**, **Problema** o **Non verificato**, con che cosa
fare. Premere **Controlla di nuovo** dopo una modifica.

**Assistente IA.** La scheda **Assistente IA** indica quale modello locale è adatto a questo computer (per esempio
«un computer comune (modelli di IA piccoli)») e alla politica sull'IA, e perché. Spuntare **Usa l'assistente IA nella sala crisi**, scegliere
**Riformula le schede con parole più semplici** e **Rispondi alle domande**, scrivere il proprio nome completo e premere **Salva le impostazioni dell'assistente IA**.
L'assistente IA funziona su questo computer, spiega e risponde, e non approva né esegue mai nulla. Una risposta può
essere sbagliata: è indicata come tale e la decisione spetta alle persone. Se una risposta contiene un link, un
indirizzo e-mail, una richiesta di codice o password o un testo che sembra un'istruzione, Axoltek mostra al suo posto
i soli fatti. Senza modello installato, le schede mantengono il testo integrato.

![Assistente IA](../../../tools/axoltek/tutorial/img/it/warroom-ai-helper.png)

**Se qualcosa non funziona.**

* *Il link del telefono non si apre*: il telefono deve essere sulla stessa rete ed essere il telefono registrato di
  quella persona. I link smettono di funzionare anche alla chiusura della sala, quando la persona viene rimossa o
  alla scadenza. Inviare un nuovo link.
* *Approva viene rifiutato*: il codice dell'app di autenticazione potrebbe essere vecchio (attendere il
  successivo), oppure si tratta della stessa persona o dello stesso dispositivo della prima approvazione. Deve
  approvare una seconda persona diversa su un altro dispositivo.
* *La scheda mostra a lungo «In attesa di un secondo segnale»*: l'ha visto una sola fonte. Importare altri log o attendere un
  secondo avviso; se si è sicuri, si può anche agire direttamente fuori da Axoltek.
* *L'assistente IA dice che non c'è alcun modello*: installare il modello suggerito dalla scheda **Assistente IA**,
  oppure continuare senza; tutto funziona con il testo integrato.
* *Il controllo di sicurezza mostra un problema*: seguire la riga sotto, poi premere **Controlla di nuovo**.

**Importa log.** In **Importa log**, scelga un file di log esportato da un firewall, da un server web, da Windows o
da un servizio cloud, lasci **Rileva automaticamente** o ne scelga il tipo, e prema **Importa**. I file fino a 64 MB
vengono letti solo dai lettori fissi di Axoltek: nulla del loro contenuto viene eseguito o passato a un'IA come
istruzione, e un file che non è un log riconosciuto viene rifiutato. La modalità sorveglianza e la prossima
esecuzione esaminano ciò che è stato importato.

![Importa log](../../../tools/axoltek/tutorial/img/it/defence-log-import.png)

**Chiave del catalogo delle correzioni.** Prima che Axoltek esegua una correzione su questo computer, lei, in quanto
proprietario, crea la propria chiave e firma l'elenco delle correzioni che può usare. Fino ad allora la scheda
**Chiave del catalogo delle correzioni** indica che attende la sua cerimonia della chiave, e le correzioni restano
piani, esportazioni e ticket. Prema **Passo 1: leggere l'elenco delle correzioni** e legga ogni correzione con il suo
comando, il controllo prima e dopo e il passo di annullamento. Poi scriva il suo nome completo, digiti due volte una
passphrase di almeno 12 caratteri, confermi di aver letto l'elenco e prema **Creare la chiave e firmare l'elenco**. La
scheda mostra quindi l'impronta della sua chiave. Conservi la passphrase in un luogo sicuro, per esempio un gestore di
password: Axoltek non la salva. Se l'elenco cambia in seguito, lo legga di nuovo e lo firmi di nuovo. **Ritirare la
chiave** ferma subito ogni correzione.

![La scheda Chiave del catalogo delle correzioni](../../../tools/axoltek/tutorial/img/it/defence-ceremony.png)

**Correzioni eseguite.** Una correzione del suo elenco firmato viene eseguita solo su questo computer, solo dopo
l'approvazione in **Serve il suo OK** e solo quando preme **Esegui ora i passi approvati**. **Correzioni eseguite**
mostra poi il controllo prima, la correzione, il controllo dopo e, se qualcosa è andato storto, l'annullamento,
ciascuno con il suo risultato, chi l'ha approvata e se il nuovo controllo ha trovato il problema risolto.
**Annullare questa correzione** non annulla nulla da sé: crea una nuova scheda che deve essere approvata come la
correzione stessa.

![Correzioni eseguite](../../../tools/axoltek/tutorial/img/it/defence-exec.png)

**Bozze di risposta.** Quando due avvisi distinti indicano lo stesso dispositivo, Axoltek prepara un pacchetto di
risposta per le persone che lo gestiscono: una guida al contenimento, un pacchetto per gli investigatori e le scadenze
per segnalare una violazione. Viene consegnato solo quando due persone diverse lo approvano in **Serve il suo OK**.
Axoltek non scollega mai un dispositivo da solo.

![Bozze di risposta](../../../tools/axoltek/tutorial/img/it/defence-response.png)

**Esche.** Axoltek può proporre esche, come un file falso o un account falso, vicino ai percorsi che un attaccante
seguirebbe più probabilmente. Un'esca viene consegnata solo dopo l'approvazione di due persone, e la posiziona una
persona: prema **L'ho posizionata** quando lo ha fatto. Ogni esca ha una data di fine, e **Rimuovi** la toglie
dall'elenco.

![Esche](../../../tools/axoltek/tutorial/img/it/defence-decoys.png)

**Dimostrare che i rilevamenti scattano.** **Eseguire gli attacchi di esempio** fa passare alcuni attacchi inventati
attraverso le regole di rilevamento di Axoltek all'interno dell'app e mostra, per ogni fase dell'attacco, quali sono
stati rilevati, rilevati in parte o mancati. Nulla viene inviato sulla rete.

![Dimostrare che i rilevamenti scattano](../../../tools/axoltek/tutorial/img/it/defence-replay.png)

**Box di sicurezza per gli script.** L'aiuto dell'IA è disattivato per impostazione predefinita. Se lo attiva, gli
script che l'IA scrive per controllare qualcosa vengono eseguiti solo mentre lei usa l'app. In questa versione Axoltek
non può chiudere gli script scritti dall'IA in un box imposto dal sistema operativo, quindi vengono sempre eseguiti
solo mentre lei usa l'app. **Controllare il box di sicurezza** mostra quali di questi limiti questo computer può
imporre; oggi la risposta è «Non disponibile qui», e su questo computer non viene cambiato nulla. **Consentire gli
script di controllo dell'IA quando non ci sono** si può spuntare solo dopo un controllo superato, quindi in questa
versione resta disattivato.

![Box di sicurezza per gli script](../../../tools/axoltek/tutorial/img/it/defence-sandbox.png)

Il rapporto mostra anche il ciclo chiuso: cosa è stato trovato, approvato, fatto, controllato di nuovo e cosa resta
aperto, i pacchetti di risposta, le esche, gli attacchi di esempio rilevati e lo stato di queste protezioni. Ogni
versione del rapporto mostra solo numeri, senza nomi o indirizzi di dispositivi.

Il rapporto mostra anche le prossime mosse probabili di un attaccante (come previsioni), la copertura di ogni
fase dell'attacco, la rapidità con cui la difesa ha risposto e cosa ha notato la sorveglianza. Le versioni per il
consiglio di amministrazione, l'assicuratore e l'autorità di vigilanza nominano solo le fasi di attacco di ogni
percorso, senza nomi né indirizzi dei dispositivi.

**Contenimento dal vivo: cosa aspettarsi e i suoi limiti.** Un piano di contenimento compare solo quando due rilevatori diversi dell'elenco dei rilevatori dell'ambito inviano, entro 24 ore, avvisi firmati dello stesso tipo noto sullo stesso account, indirizzo o dispositivo, oppure quando un passaggio di sorveglianza della difesa adattiva trova due segnali indipendenti. Una persona approva su questo computer con il codice del proprio telefono registrato. Il piano mostra poi "In attesa della seconda persona che approva" finché una seconda persona, diversa, approva sul proprio telefono nella stessa rete. Dopo cinque codici errati, i codici di quella persona sono sospesi per 15 minuti; dopo dieci, solo un codice corretto sul telefono di quella persona li sblocca. La rimozione di un nome di accesso da una persona che approva chiede prima conferma, e il nome rimosso continua a contare per 30 giorni. La scadenza e la rimozione dei blocchi e la sorveglianza delle contromosse funzionano solo mentre il servizio di avvisi è in esecuzione su questo computer. La cassaforte che conserva i segreti dei connettori funziona solo su Windows. Se l'isolamento di un dispositivo non viene confermato in tempo, nulla viene annullato da solo e si può approvare un nuovo piano con l'alternativa di rete.

Limiti da conoscere: due persone che approvano e si mettono d'accordo possono approvare qualsiasi cosa nell'ambito; chi tiene il telefono sbloccato di una persona che approva può approvare al suo posto; un passaggio già inviato a un servizio remoto termina lì anche dopo STOP; le modifiche alla cartella dell'incarico fatte dallo stesso utente Windows vengono rilevate, non impedite; e la sorveglianza vede solo ciò che ogni connettore può leggere.

<!-- section: reports -->
## Passaggio 5: Aprire i report

Al termine dell'esecuzione, apra la scheda **04 · Deliverable & hub dirigenziale**. Inizi dalla
**Dashboard HTML interattiva** e dal **Piano di risoluzione (Tier 1 e 2)**. La pagina
[Leggere i report](reports.md) spiega ogni report.

![La scheda Deliverable dopo un'esecuzione](../../../tools/axoltek/tutorial/img/it/deliverables-card.png)

<!-- section: patch -->
## Controllare gli aggiornamenti di questo computer

La scheda **Stato di aggiornamenti e patch** controlla quanto è aggiornato il computer che sta
usando. Prema **Controlla ora lo stato degli aggiornamenti**. Il controllo si limita a leggere:
nulla viene installato o modificato. Tutto ciò che non è aggiornato viene aggiunto al report.

<!-- section: run-again -->
## Correggere, poi controllare di nuovo

1. Apra il **Piano di risoluzione**. Elenca le correzioni in ordine di priorità, con passaggi in
   linguaggio semplice.
2. Applichi le correzioni, oppure chieda al Suo fornitore IT di applicarle.
3. Prema di nuovo **Avvia valutazione sicurezza**.
4. Apra **Diff baseline & validazione**. Mostra come confrontare la nuova esecuzione con quella
   precedente.

<!-- section: stop -->
## Quando ha finito

Chiuda la scheda del browser. I risultati restano nella cartella dell'incarico sul Suo computer
finché non li elimina. Mantenga riservata quella cartella: descrive la Sua rete.
