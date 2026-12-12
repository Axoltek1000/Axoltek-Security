<!-- translation: lang=it source=QUICKSTART.md source-sha256=436b497b95b5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Guida rapida — la Sua prima valutazione

Da zero a un primo report. Questo è il percorso guidato; la [guida completa](../../GUIDE.md) è il
riferimento completo, e le guide per l'utente in linguaggio semplice si trovano in
[`docs/user/`](../README.md). **Non esegua alcun passaggio attivo senza autorizzazione** — il
passaggio 3 è il controllo che lo impone.

L'uso normale non richiede console, file né comandi. Fare doppio clic su `easy-gui.bat` (Windows) o avviare `./easy-gui.sh` (macOS, Linux): approvazioni, obiettivi, finestra di test e conferme Tier 3 si inseriscono tutti nell'app. L'app si apre tramite un link di accesso privato (`http://127.0.0.1:PORT/?auth=...`) valido una sola volta e che scade dopo 5 minuti; per accedere di nuovo (il browser è stato chiuso, oppure il link è già stato usato o è scaduto), fare di nuovo doppio clic su `easy-gui.bat` (o avviare `./easy-gui.sh`): l'app si apre nel browser con l'accesso già eseguito. Le sezioni numerate contrassegnate come «Avanzato» qui sotto descrivono il percorso da console per chi gestisce Axoltek tramite script.

**Prima di iniziare: dove verranno conservati i dati.** I dati dell'incarico (scansioni, evidenze,
report) vengono scritti nella cartella dell'incarico. Se questo repository si trova all'interno di
OneDrive (compreso lo "Spostamento cartelle note" di Windows per Documenti/Desktop), Dropbox,
iCloud Drive o Google Drive, l'interfaccia grafica usa invece una cartella locale privata
(`%LOCALAPPDATA%\Axoltek\engagements\...` su Windows,
`~/Library/Application Support/Axoltek/engagements/...` su macOS,
`~/.local/share/axoltek/engagements/...` su Linux) e la mostra come *Locale: ...* in
**Cartella incarico di destinazione**. Se un'esecuzione viene bloccata con *La cartella
dell'incarico è sincronizzata nel cloud*, prema **Usa una cartella locale** (un solo clic) oppure,
solo se il contratto consente quel cloud, ignori il blocco indicando una motivazione che viene
registrata. Veda [`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md).

**Installare gli strumenti di scansione dall'interfaccia grafica.** La scheda **Strumenti di
sicurezza** mostra **Installa** solo quando questo computer può davvero installare lo strumento
(per esempio tramite winget oppure, quando lo strumento ne ha una fissata in `tools/tools.json`,
una release ufficiale con checksum verificato, preferita rispetto a Scoop); avanzamento, risultato
e un registro compaiono sotto lo strumento, che viene rilevato di nuovo al termine. Ogni strumento
ha un pulsante **i** con passaggi da copiare e incollare per il Suo sistema operativo, la fonte
ufficiale, la licenza dello strumento e un elenco di controlli di sicurezza della catena di
fornitura. Axoltek non installa mai un gestore di pacchetti al posto Suo. I binari delle release
vanno in `~/.axoltek-tools/bin`, che gli script di Axoltek aggiungono al proprio PATH; lo aggiunga
al Suo PATH se desidera eseguire quegli strumenti in un terminale. Ogni voce winget, pipx/pip,
PowerShell Gallery, Go, git e di download ufficiale è fissata a una versione verificata, quindi
nessuna installazione chiede una conferma aggiuntiva per versioni "non fissate" (apt, snap, brew,
Chocolatey e Scoop installano la versione distribuita dal rispettivo canale). Su Windows, **Nmap**
si installa dal suo programma di installazione ufficiale con firma verificata: la sua finestra
richiede i Suoi clic e l'approvazione dell'amministratore (lasci selezionato Npcap), e anche **ZAP**
(winget) chiede l'approvazione dell'amministratore; l'interfaccia grafica La avvisa prima di
entrambi. I download delle release con un clic sono **solo per Windows**: su macOS e Linux la
scheda lo indica, **Installa** usa Homebrew, apt, snap, pipx o Go, e il pulsante **i** fornisce i
passaggi di download con checksum verificato (veda `INSTALL.md`). Su Linux, Nikto e testssl.sh si
installano prima dal loro tag git fissato (con un programma di avvio in `~/.axoltek-tools/bin`);
apt è solo la soluzione di riserva quando git non è disponibile. Su Linux, Lynis si installa solo
dal pacchetto della distribuzione, perché i suoi controlli vengono eseguiti come root: senza root,
esegua Lei stesso `sudo apt-get install -y lynis` (il pulsante **i** mostra anche un'installazione
manuale facoltativa della release più recente come root in `/opt/lynis`).

---

## Uso normale: nell'app

1. **01 Ambito & incarico**: accettare la politica di uso accettabile, aggiungere le reti o i computer da testare in «Cosa testare» (o accettarli in «Proposte di ambito in sospeso»), aggiungere ciò che non deve mai essere toccato, scegliere e confermare la «Finestra di test», poi digitare il nome dell'approvatore, spuntare la casella e premere **Applica autorizzazione**.
2. **Pronto per l'avvio?** elenca ciò che manca ancora. Ogni voce ha un pulsante che porta al punto giusto, e il pulsante di avvio resta disattivato finché l'elenco non è completo.
3. **02 Livello di esecuzione**: per una prima esecuzione mantenere il Tier 1. Per il Tier 2 spuntare ogni attività approvata; il Tier 3 richiede tre conferme nominative nell'app.
4. Premere **Esegui valutazione di sicurezza**. Se la valutazione chiede prima di un passo più rischioso, decidere in **Approvazioni in attesa** con il proprio nome.
5. **04 Deliverable**: aprire i report. **Confronta due esecuzioni** mostra cosa è cambiato rispetto a un'esecuzione precedente.

I comandi per altri computer, ad esempio per preparare un computer Windows ai controlli con credenziali, vengono creati dall'app con i vostri valori già compilati, pronti da copiare.

## Avanzato: 0. Controllare il computer <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```
Riporta la versione di PowerShell, i gestori di pacchetti, quali strumenti sono installati e se i
pacchetti Python necessari al motore dei report (jinja2, jsonschema, cryptography) si importano
correttamente. Installi un gestore di pacchetti (scoop o chocolatey) se non ne ha nessuno, e
installi una volta i pacchetti Python (un ambiente virtuale è facoltativo ma consigliato):

```powershell
python -m pip install --require-hashes -r tools/axoltek/requirements.txt
```

> **"l'esecuzione di script è disabilitata nel sistema"?** Per impostazione predefinita Windows
> blocca gli script locali non firmati. Può consentirli solo per il Suo utente:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, oppure eseguire un singolo script
> senza modificare i criteri: `powershell -ExecutionPolicy Bypass -File tools\check-prereqs.ps1`.
> Se i file provengono da un archivio ZIP scaricato, esegua anche una volta
> `Get-ChildItem -Recurse -Filter *.ps1 | Unblock-File` in questa cartella.

## Avanzato: 1. Installare gli strumenti necessari <!-- advanced -->

```powershell
tools\install.ps1 -List                     # see the catalogue
tools\install.ps1 -Category core -DryRun     # preview (changes nothing)
tools\install.ps1 -Category core             # nmap + baseline
```
Aggiunga categorie in base alle esigenze del Suo ambito (`recon`, `cloud`, `identity`, …). Solo
gli strumenti gratuiti/open source si installano automaticamente. *(Linux/macOS:
`tools/install.sh --list`.)*

## Avanzato: 2. Ottenere l'autorizzazione e preparare l'incarico <!-- advanced -->

Si assicuri di avere un'autorizzazione firmata (veda la skill `scope-and-authorization`), poi:

```powershell
tools\new-engagement.ps1 -Name "Q3 internal posture assessment"
```
Questo crea `engagement/` con `scope.json`, `scope.md`, `state.md`, le cartelle e un modello vuoto
di rilievo. **Ora modifichi `engagement\scope.json`** — sostituisca ogni valore di esempio con i
Suoi intervalli reali e autorizzati dentro/fuori ambito, la finestra temporale, il limite di
velocità e la politica di divulgazione.

> `engagement/` è ignorato da git di proposito — i suoi dati non devono mai essere inclusi in un commit.
> Compili anche il blocco "Data handling, retention & AI processing" di `scope.md`.

## Avanzato: 3. Validare l'ambito (il controllo di sicurezza) <!-- advanced -->

```powershell
tools\Test-Scope.ps1 -ScopePath engagement\scope.json
```
Corregga ogni **FAIL** prima di procedere (CIDR non validi, una finestra temporale nel passato,
oppure una modalità di divulgazione `values`/`full` senza un approvatore indicato per nome). Gli
avvisi sono solo indicativi.

**I target pubblici richiedono una prova di proprietà** (gli intervalli privati / domestici mai):

```powershell
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -NewToken   # adds ownership.token to scope.json
# publish ONE DNS TXT record:  axoltek-verify=<token>  at your domain (or _axoltek-verify.<domain>)
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -Verify     # checks only names listed in scope
```
La prova resta valida in cache per 30 giorni. Per i controlli out-of-band di nuclei, esegua un
Suo server interactsh (`tools\runner\Start-Interactsh.ps1 -Domain oast.example.org -PublicIp <ip>`
mostra il piano) e aggiunga `"oast": {"server": "https://oast.example.org"}` a `scope.json`;
senza di esso il controllo aggiunge `-ni`, così non viene mai usato un server di callback di terzi.

## Avanzato: 4. Pianificare, poi eseguire la ricognizione in sola lettura <!-- advanced -->

```powershell
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement            # PLAN (dry-run)
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement -Execute    # RUN Tier 1
```
Ogni comando passa attraverso il controllo dell'ambito, che rifiuta target fuori ambito, opzioni
distruttive, una finestra temporale scaduta o un file `STOP`. I risultati finiscono in
`engagement\assets\`; ogni azione viene registrata in `engagement\activity-log.md`.

> **Freno di emergenza:** metta un file chiamato `STOP` in `engagement\` (oppure prema
> **Arresto di emergenza** nell'interfaccia grafica) per fermare tutto. Il flag resta finché una
> persona non lo rimuove; finché esiste, le nuove esecuzioni vengono rifiutate. Verifichi che nulla
> sia ancora in esecuzione, poi lo elimini (oppure usi **Cancella flag STOP** nell'interfaccia grafica).

### Scorciatoia: il programma di avvio guidato (`tools\easy-run.ps1`)

`easy-run.ps1` riunisce i passaggi 2–7. Crea un `scope.json` *proposto* solo quando non ne esiste
uno (non sovrascrive mai il Suo). Ogni volta che crea o sostituisce `scope.json` (con la proposta
automatica o con `-ScopeTemplate`) si ferma prima di eseguire qualsiasi cosa, così può esaminarlo e
compilare `authorizedBy`; poi lo esegua di nuovo senza `-ScopeTemplate`. Se esiste già un
`scope.json`, la proposta automatica scrive invece il suo suggerimento in `scope.proposed.json`;
confronti i file e copi a mano ciò che desidera. La sintesi con l'IA è **disattivata per
impostazione predefinita** (`-AiProvider none`; `auto` = solo Ollama locale; un provider cloud
richiede anche il consenso `scope.reporting.aiProcessing` e `-IAcknowledgeThirdPartyTransfer`).

Fare doppio clic su `easy-run.bat` (o eseguire `./easy-run.sh`) senza argomenti apre l'app Axoltek, non questo launcher da console: approvazioni, obiettivi, l'elenco da non toccare, la finestra di test e le conferme di livello 3 si inseriscono lì, e il suo elenco **Pronto per l'avvio?** mostra ciò che manca ancora con un pulsante **Correggi**. Per usare il launcher da console descritto qui, aggiungere `--console` (ad esempio `easy-run.bat --console -Tier 1`) o qualsiasi parametro del launcher, come `-Tier 2` (`tools\easy-run.bat` si comporta allo stesso modo ed è mantenuto per i collegamenti più vecchi). Se un'esecuzione da console si interrompe per un problema, la finestra resta aperta così può leggere il messaggio; ogni rifiuto stampa anche una riga `AXOLTEK-BLOCK: <rule-id>`, lo stesso identificativo usato dall'elenco dell'app.

Che cosa significano il codice di uscita del programma di avvio (e lo stato nell'interfaccia grafica):

| Codice di uscita | Stato nell'interfaccia grafica | Significato / passaggio successivo |
|---|---|---|
| `0` | `COMPLETED` | Esecuzione terminata. Legga il riepilogo: le attività negate e le aree non testate sono elencate, non nascoste. |
| `2` | `FAILED` | Rifiutato dalle regole prima di eseguire qualsiasi cosa, per esempio perché l'incarico ha superato la data di distruzione indicata in `retention.json`. Chiuda l'incarico con `tools\new-engagement.ps1 -EngagementDir <dir> -Archive -ArchiveDestination <non-synced folder>`; solo una persona può spostare `destroyBy`, e solo se il contratto lo consente. |
| `3` | `STOPPED` | Un flag `STOP` ha fermato l'esecuzione; la sintesi con l'IA e la creazione dei report sono state saltate. Cancelli il flag solo dopo aver verificato che nulla sia ancora in esecuzione. |
| `4` | `NEEDS_REVIEW` (*REVISIONE DELL'AMBITO NECESSARIA*) | `scope.json` è stato creato o sostituito (proposta automatica o preimpostazione). Esamini target, esclusioni e finestra temporale, imposti `authorizedBy`, poi esegua di nuovo. |
| `5` | `FAILED` | La cartella dell'incarico si trova in una cartella sincronizzata nel cloud (DOM-15). Usi una cartella dell'incarico locale (interfaccia grafica: **Usa una cartella locale**; riga di comando: `-EngagementDir` nella cartella per utente indicata in `docs/DATA-HANDLING.md`) oppure passi `-AllowCloudSync "<reason, 10+ characters>"` se il contratto consente quel cloud. Un repository sincronizzato, da solo, non blocca l'esecuzione. |
| altro valore diverso da zero | `FAILED` | Un controllo o un passaggio non è riuscito; il messaggio indica quale (per esempio un approvatore segnaposto o flag del Tier 3 mancanti). |

Durante un'esecuzione, un'attività rifiutata dal controllo dell'ambito viene elencata come `DENIED`
(uscita del controllo `2`); uno strumento che è uscito esso stesso con 2 viene elencato come
`FAILED (tool exit 2)` (uscita del controllo `10`), così un errore di utilizzo non viene mai
segnalato come un rifiuto delle regole.

I Tier 2 e 3 approvano **solo attività indicate per nome**. Prima pianifichi, poi passi gli ID delle
attività confermate dall'approvatore come un'unica stringa separata da virgole (`ALL` viene
rifiutato; un ID sconosciuto ferma l'esecuzione; la modalità interattiva elenca gli ID noti e
chiede):

```powershell
# Plan: executes and approves nothing, needs no -AdminName, writes the bannered
# report\posture-report.dryrun.html and keeps the last real report (not for Tier 3)
tools\easy-run.ps1 -Tier 2 -NonInteractive -PlanOnly

# Tier 2 with two approved tasks
tools\easy-run.ps1 -Tier 2 -NonInteractive -AdminName "Jane Smith" `
  -ApproveTasks "T2-VLAN-ISOLATION-01,T2-CRYPTO-CIPHERS-01"
```

Senza ID di attività, non viene approvato nulla di nuovo e vengono eseguite solo le attività già
approvate e non ancora scadute in `approvals.json` (Tier 2: 24 h, Tier 3: 4 h).

Il Tier 3 non ha valori predefiniti. Passi ogni approvazione in modo esplicito — l'amministratore e
il CISO devono essere persone diverse — e indichi per nome le attività del Tier 3:

```powershell
tools\easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "CHG-2026-4410" `
  -AdminName "Jane Smith" -CisoName "Alex Chen" `
  -RollbackPlan "Create engagement\STOP and revert the temporary canary allow-list" `
  -ApproveTier3Tasks "T3-HARDENING-FINAL-01"
```
Prima di ciò, una persona deve modificare `engagement\scope.json` e impostare
`tier3Governance.enabled`, `socNotified` e `isolatedOrHardenedTargetConfirmed` a
`true` — il programma di avvio si limita a verificarli e in caso contrario si blocca. Il registro
stampabile che scrive è un registro di approvazione *dichiarato dall'operatore*, non una firma
verificata né un certificato di conformità, e viene scritto solo dopo che il runner ha accettato
l'approvazione del Tier 3 (un'approvazione rifiutata non lascia alcun registro).

### Facoltativo: scaricare i dati sulle vulnerabilità (meglio prima di un'esecuzione; poi funziona senza connessione)

Per dirLe con certezza se a un computer manca una correzione, Axoltek usa i dati dei produttori di
Microsoft (MSRC), OSV.dev (distribuzioni Linux) ed endoflife.date. Non sono inclusi in Axoltek; li
scarica Lei quando lo decide. Nell'interfaccia grafica, prema il pulsante per scaricare i dati
sulle vulnerabilità (la riga di stato mostra l'età di ogni fonte). Dalla riga di comando:

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```
I file vengono conservati in `data\intel-cache\msrc\`, `osv\` ed `eol\` su questo computer e non
vengono mai inclusi in un commit né esportati. Vengono scaricati solo file completi, quindi non
viene inviato alcun elenco dei Suoi computer o del Suo software. Dopodiché il confronto avviene
**senza connessione**. Per ricontrollare una scansione precedente con dati più recenti senza
contattare alcun computer, usi il ricontrollo dell'interfaccia grafica oppure
`tools\runner\run-engagement.ps1 ... -RematchOnly`.

### Facoltativo: guardare dentro i propri computer (controlli con credenziali, Tier 2+)

Una scansione dall'esterno può solo fare ipotesi a partire dai banner di versione. Con un account
fornito da Lei, Axoltek può accedere e **leggere** il software installato, gli aggiornamenti e le
impostazioni di sicurezza. Non modifica nulla, e ogni comando è elencato nel registro delle
evidenze. Nell'interfaccia grafica, segua i passaggi dei controlli con credenziali
(autorizzazione, account, identità del server, sudo facoltativo, verifica). Le servono:

1. **Un'autorizzazione scritta** registrata come registro di autorizzazione dell'incarico (chi ha
   autorizzato, il riferimento e lo SHA-256 del documento firmato, le date di validità, quali
   computer). Modello:
   [`docs/templates/authorization-credentialed-access.md`](../../templates/authorization-credentialed-access.md).
   Senza un registro valido, nessun computer viene contattato.
2. **Computer Windows:** WinRM attivato, idealmente tramite **HTTPS** o per nome con
   **Kerberos**, e un **account di scansione dedicato** con diritti di amministratore locale solo
   su quei computer (non Domain Admin). Axoltek non modifica mai TrustedHosts né le impostazioni
   di WinRM.
3. **Server Linux:** il **client OpenSSH** su questo computer (Windows: *Impostazioni > Sistema >
   Funzionalità facoltative > Client OpenSSH*) e una **chiave** (il Suo agente SSH, un file di
   chiave o una chiave di scansione creata per Lei dall'interfaccia grafica). Le password non
   vengono usate. Approvi una volta l'impronta dell'identità di ogni server; se in seguito cambia,
   quel server resta bloccato finché Lei non la sostituisce intenzionalmente.
   **sudo è disattivato per impostazione predefinita**; se lo attiva, vengono usati solo cinque
   comandi fissi di sola lettura.

Le password e le chiavi non vengono mai salvate. Dettagli: sezione della guida completa
[Credentialed checks, vulnerability data and framework evidence](../../GUIDE.md#credentialed-checks-vulnerability-data-and-framework-evidence).

## 5. Approfondire (skill)

Chieda a Claude di caricare le skill pertinenti per il lavoro più approfondito, basato sul
giudizio — per esempio *"usa il security playbook per esaminare il nostro Active Directory"* — che
copre identità, cloud, sicurezza delle applicazioni, WiFi, rilevamento e così via. Qualsiasi
attività invasiva (sfruttamento di vulnerabilità, test delle credenziali, radiofrequenze WiFi) si
ferma in attesa della Sua approvazione (Tier 2).

## 6. Registrare i rilievi

Copi `engagement\findings\_TEMPLATE.md` in un nuovo file per ogni rilievo (per esempio
`F-0001-...md`) e lo compili. Assegni un punteggio a ciascuno con la skill `risk-scoring`.

## Avanzato: 7. Creare il report <!-- advanced -->

```powershell
tools\build-report.ps1 -EngagementDir engagement
```
Genera `engagement\report\posture-report.md` con i conteggi per gravità e il registro dei rischi
ordinato già compilati. Aggiunga `-Variant board,itadmin` (oppure `regulator`, `insurer`, `all`)
per versioni destinate a lettori diversi create dagli stessi dati (`report\variant-*.html`).
Completi le sezioni descrittive (sintesi per la direzione, percorsi di attacco, benchmark di
maturità, roadmap) con le skill `posture-report-generator` e `maturity-benchmark`.

**Confermato o potenziale?** Ogni rilievo di vulnerabilità riporta un contrassegno. *Confermato
(con credenziali)* significa che Axoltek ha letto il software installato e i dati del produttore
mostrano che manca una correzione. *Potenziale (banner di versione)* è solo un'ipotesi formulata
dall'esterno. Quando un controllo con credenziali dimostra che la correzione è installata, il
rilievo potenziale viene spostato nell'appendice **"Esclusi dal controllo con credenziali"**
invece di scomparire.

**Framework e pacchetto di evidenze per l'auditor.** Scelga i framework (per esempio ISO 27001,
SOC 2, PCI DSS, NZ Privacy Act) nell'interfaccia grafica oppure in `scope.json`
`reporting.frameworks`. Il report mostra allora una vista delle lacune per ogni framework, e può
creare un file zip per il Suo auditor:

```powershell
$env:PYTHONPATH = 'tools'
python -m axoltek.report.cli auditor-pack engagement --frameworks ISO-27001-2022,SOC2-TSC
```
Si tratta di evidenze di allineamento, **non** di una certificazione, di un parere di audit né di
una Dichiarazione di applicabilità (Statement of Applicability).

I profili di organizzazione (`data/org-profiles.json`: home, small-office, smb, msp, enterprise,
regulated) suggeriscono la profondità della scansione e le versioni del report; ne scelga uno
nell'interfaccia grafica oppure esegua `python -m axoltek.profiles recommend --help`. (Esegua i
moduli Python dalla radice del repository dopo aver impostato `$env:PYTHONPATH='tools'`
(PowerShell) o `PYTHONPATH=tools` (bash).) Il plugin **ai-adversary-defense** aggiunge un
controllo di preparazione contro gli avversari che usano l'IA, un pacchetto per l'amministratore
(`docs\templates\ADMIN-PACK.md`) e il rafforzamento dei Suoi strumenti di IA.

## Avanzato: 8. Benchmark e conclusione <!-- advanced -->

Usi `maturity-benchmark` per assegnare un punteggio ai domini rispetto a NZISM / NZ PSR / CIS v8 /
Essential Eight / NIST CSF, e dichiari onestamente che cosa è stato testato e che cosa no.
Mantenga il report al suo livello di classificazione; se la divulgazione è superiore a `masked`, il
report è sensibile — ne limiti l'accesso e non lo includa mai in un commit.

### Facoltativo: avvisi sul telefono

```powershell
$env:PYTHONPATH = 'tools'                                      # from the repository root
python -m axoltek.alerting status --engagement engagement       # what is configured
python -m axoltek.alerting test-notify --engagement engagement  # send a test to each approver
python -m axoltek.alerting serve --engagement engagement        # listen on 127.0.0.1:8711
```
Il servizio di avvisi resta su questo computer, a meno che Lei non scelga un indirizzo LAN. Il
contenimento richiede sempre l'approvazione di **due persone diverse**, ciascuna dal proprio link
sul telefono, ed è una simulazione finché `alerting.json` non imposta `execution.live: true`.
L'unica azione automatica è la risposta **facoltativa (da attivare)** alle esche: quando viene usata
un'esca registrata, quell'esca viene disattivata e l'IP di origine esterno viene bloccato per 1 ora.
Gli account reali, gli host e gli indirizzi interni non vengono mai toccati automaticamente. I
dettagli sono nella guida completa: [Alert service and phone approvals](../../GUIDE.md#alert-service-and-phone-approvals).

### Facoltativo: la sala crisi (decidere insieme quando qualcosa non va)

Nell'app, aprire la scheda **Console di difesa**:

1. **Controlli di avviso**: lasciare attivi i nove controlli e premere **Controlla ora** dopo aver importato i log.
   Un rilievo apre un incidente nella scheda **Sala crisi**.
2. **Sala crisi**: scegliere l'incidente, leggere la scheda (che cosa succede, il paragone quotidiano, che cosa
   farebbe l'approvazione, i rischi) e scrivere il proprio nome completo. Per coinvolgere la seconda persona che
   approva, sceglierla in **Invia il link della sala crisi a un telefono**; il link arriva solo al suo canale di avviso e funziona solo sul
   suo telefono registrato.
3. Ogni persona preme **Approva** o **Rifiuta** sul proprio dispositivo. Non viene eseguito nulla finché
   due persone diverse su due dispositivi diversi non hanno approvato.
4. **Controllo di sicurezza di Axoltek**: premere **Controlla di nuovo** e correggere tutto ciò che è segnato come problema o da
   controllare.
5. **Assistente IA** (facoltativo): spuntare **Usa l'assistente IA nella sala crisi** se è installato un modello locale. Spiega e
   risponde alle domande; non approva e non esegue mai nulla.

La guida in linguaggio semplice si trova in [`docs/user/en/user-guide.md`](user-guide.md) («Sala crisi»).

### Facoltativo: il dispositivo portatile Axoltek

LAN Tripwire, New-Device Watch, diagnostica di rete, WireGuard, router da viaggio, voce senza
connessione, spettro Sub-GHz, telecomandi a infrarossi e modalità USB sono spiegati passo per
passo, in 10 lingue, nel tutorial del dispositivo:
[`docs/axoltek-tutorial`](../../axoltek-tutorial/README.md). Tutto ciò che modifica lo stato del
dispositivo funziona solo tramite il cavo USB. Il dispositivo e il suo firmware sono proprietari e
non fanno parte di questo repository; il firmware non è pubblicato e non è coperto dalla
Apache License 2.0.

Ogni scheda dell'interfaccia grafica ha un pulsante **?** con un aiuto in linguaggio semplice, e le
etichette, l'aiuto e i messaggi dell'interfaccia grafica sono tradotti in tutte le 10 lingue
supportate. Alcuni testi compaiono ancora in inglese: i nomi degli strumenti e il loro output, i
prompt della chat con l'IA, le schermate della guida e il testo del corpo del report nelle lingue
che il modello locale non traduce.

---

### L'intero flusso in sintesi

```
check-prereqs → install → new-engagement → (edit scope) → Test-Scope
    → [download vulnerability data] → [credentialed checks, Tier 2+]
    → run-engagement (plan → execute) → [skills for deeper work]
    → record findings → build-report → [frameworks + auditor pack]
    → maturity-benchmark → close out
```

Veda [`examples/sample-engagement/`](../../../examples/sample-engagement/) per un esempio
completo (fittizio) di come appare il risultato finale. È di sola lettura: l'interfaccia grafica
ne apre solo il report, e i suoi registri illustrativi vengono accettati dagli strumenti solo con
un `-DemoMode` esplicito. Non indirizzi mai un'esecuzione reale verso `examples/`.

## 9. Chiusura

Quando il report è stato consegnato, segua la procedura di chiusura descritta in
[`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md): raccolga la cartella dell'incarico in un
archivio e ne calcoli l'hash, la consegni, distrugga la copia di lavoro (prima il materiale delle
credenziali) e conservi un breve registro della distruzione.
