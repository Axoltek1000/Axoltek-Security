<!-- translation: lang=it source=docs/user/en/troubleshooting.md source-sha256=d727dd9d2bce status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Risoluzione dei problemi

[Torna all'indice della guida](index.md)

Cerchi il problema che vede, poi segua i passaggi. Se una scheda mostra un messaggio che non
capisce, prema prima il suo pulsante **(i)**.

<!-- section: gui-wont-open -->
## La finestra non si apre

1. Verifichi che Python sia installato: veda la [guida all'installazione](install.md).
2. Avvii di nuovo `easy-gui.bat` (Windows) o `./easy-gui.sh` (macOS e Linux) e legga il messaggio
   nella finestra della console che si apre insieme.
3. Se il browser mostra una pagina bloccata, il link di accesso è già stato usato oppure ha più di
   5 minuti. Prema Invio nella finestra della console e apra il nuovo link che viene mostrato.
4. Se Windows indica che l'esecuzione di script è disabilitata, segua la nota sui permessi degli
   script nella guida all'installazione.
5. Se la console indica che Axoltek è già in esecuzione per questa cartella, usi la finestra già
   aperta invece di avviare una seconda copia.

### Avanzato: dalla riga di comando <!-- advanced -->

Per vedere quali programmi di supporto mancano, esegua questo comando dalla cartella di Axoltek:

```powershell
tools\check-prereqs.ps1
```

<!-- section: cloud-synced -->
## "La cartella dell'incarico è sincronizzata nel cloud"

La cartella dei risultati si trova all'interno di una cartella che un servizio cloud come OneDrive
copia su Internet. I risultati descrivono la Sua rete, quindi Axoltek si ferma prima
dell'esecuzione. Prema **Usa una cartella locale (consigliato)**. Usi **Avanzate: ignora il blocco
con una motivazione** solo se la Sua organizzazione ha approvato l'archiviazione dei risultati in
quel servizio cloud.

<!-- section: stop-flag -->
## Un'esecuzione non parte: flag STOP presente

Dopo un **Arresto di emergenza**, un flag STOP blocca le nuove esecuzioni. Si assicuri che
l'esecuzione precedente sia davvero terminata, poi prema **Cancella flag STOP** nella scheda
**01 · Ambito & incarico**.

<!-- section: not-authorized -->
## Un'esecuzione non parte: l'ambito non è autorizzato

Compili i nomi dell'organizzazione e dell'approvatore in **01 · Ambito & incarico**, selezioni la
casella di conferma e prema **Applica autorizzazione**. Se invece si apre la **Configurazione
guidata**, accetti prima le regole di uso accettabile.

<!-- section: tools-missing -->
## Manca uno strumento

Il registro dell'esecuzione o la scheda **Pre-verifica ambiente sottoposto ad audit** indica che
manca un programma come nmap o nuclei. Apra la scheda **Strumenti di sicurezza** e prema
**Installa** accanto al programma, se il pulsante è visibile. Ogni strumento ha un pulsante (i) con
i passaggi manuali per il Suo sistema operativo.

<!-- section: cred-tier -->
## I controlli con credenziali indicano "Disponibile al Tier 2"

Scelga **Tier 2** in **02 · Livello di esecuzione & governance**. I controlli con credenziali non
sono disponibili al Tier 1.

<!-- section: cred-permission -->
## "Corregga prima questi punti" quando salva il registro di autorizzazione

La pagina elenca ogni elemento mancante, per esempio il nome della persona che ha dato
l'autorizzazione, le date, il riferimento al documento firmato o almeno un indirizzo coperto. Li
compili e prema di nuovo **Salva il registro di autorizzazione**. La data di fine deve essere
successiva alla data di inizio.

<!-- section: windows-signin -->
## Non è stato possibile controllare un computer Windows

Il pannello **Risultati con credenziali** mostra un messaggio per ogni computer e che cosa fare.
Guardi l'inizio del messaggio:

- "Non è stato possibile raggiungere il computer tramite Gestione remota Windows (WinRM)...":
  verifichi che il computer sia acceso, che Gestione remota Windows sia attivata (il Suo
  amministratore può abilitarla con un criterio di gruppo) e che il firewall del computer la
  consenta.
- "Il computer non ha accettato il nome o la password dell'account di scansione": verifichi il nome
  e la password dell'account di servizio. L'account deve avere diritti di amministratore locale su
  quel computer.
- "Il metodo di accesso non è consentito...": scelga HTTPS, Kerberos o Negotiate come **Metodo di
  accesso** Windows nel registro di autorizzazione (veda il passaggio 1 della guida ai controlli con
  credenziali). Axoltek non usa mai connessioni non cifrate.
- "Windows ha rifiutato la connessione perché questo computer dovrebbe prima essere aggiunto al suo
  elenco di host attendibili...": scelga il **Metodo di accesso** HTTPS o Kerberos nel registro di
  autorizzazione. Axoltek non modifica mai l'elenco degli host attendibili di Windows.
- "PowerShell non è stato trovato su questo computer di scansione...": installi PowerShell 7 sul
  computer che esegue Axoltek, poi riprovi. Windows include normalmente già Windows PowerShell,
  quindi su Windows questo di solito significa che è stato rimosso o bloccato.
- "Il computer ha impiegato troppo tempo a rispondere...": il computer potrebbe essere occupato.
  Riprovi più tardi, oppure usi **Testa su un computer**.

<!-- section: linux-signin -->
## Non è stato possibile controllare un server Linux

Il pannello **Risultati con credenziali** mostra un messaggio per ogni server. Guardi l'inizio del
messaggio:

- "Non è stato possibile raggiungere il server sulla porta SSH": verifichi che il server sia acceso
  e che SSH (porta 22) sia raggiungibile dal Suo computer.
- "Il server non ha accettato la chiave...": chieda al Suo amministratore di aggiungere la chiave
  pubblica del passaggio 2 al file `authorized_keys` dell'account di scansione, e verifichi il nome
  utente.
- Se ha scelto l'agente SSH, verifichi che la chiave vi sia stata aggiunta:

  ```
  ssh-add -l
  ```

- "Il client OpenSSH non è presente su questo computer": installi il client OpenSSH sul Suo
  computer (Windows: Impostazioni, Sistema, Funzionalità facoltative).
- "L'identità di questo server non è ancora stata approvata...": consideri attendibile il server
  nel passaggio 3 dei controlli con credenziali, poi esegua di nuovo.
- "Il server ha impiegato troppo tempo a rispondere": il server potrebbe essere occupato o lento.
  Riprovi più tardi.

<!-- section: identity-changed -->
## L'identità di un server è CAMBIATA

Non sostituisca l'identità a meno che il Suo amministratore non confermi che il server è stato
ricostruito o che le sue chiavi sono state rigenerate. Un'identità cambiata può anche significare
che qualcuno si sta spacciando per il Suo server. Quando il Suo amministratore lo conferma, usi
**Sostituisci l'identità attendibile** nel passaggio 3.

<!-- section: sudo -->
## I controlli da amministratore indicano "non valutate"

È normale quando i controlli da amministratore del passaggio 4 sono disattivati. Se sono attivati e
falliscono comunque, chieda al Suo amministratore di aggiungere esattamente la riga mostrata nel
passaggio 4, oppure disattivi i controlli da amministratore.

<!-- section: vulndata -->
## I dati sulle vulnerabilità mancano o sono obsoleti

Prema **Scarica i dati più recenti sulle vulnerabilità** nel passaggio 5 dei controlli con
credenziali. Se il download non riesce, verifichi la connessione a Internet, oppure chieda al Suo
amministratore IT di consentire le fonti di download elencate nella [guida
all'installazione](install.md). Finché i dati non vengono scaricati, gli aggiornamenti mancanti non
possono essere confermati, e il report lo indica.

<!-- section: frameworks-empty -->
## L'elenco dei framework è vuoto

Prema **Ricarica l'elenco** in **Framework nel report**. Se resta vuoto, riavvii la finestra di
Axoltek.

<!-- section: pack -->
## Il pacchetto di evidenze non può essere creato

- Esegua prima una valutazione. Il pacchetto viene creato a partire da un report esistente.
- Se ha selezionato **Firmare il pacchetto con la mia chiave di operatore**, verifichi la
  passphrase.
- Il pacchetto viene scritto nella cartella `report` dell'incarico. Verifichi che ci sia abbastanza
  spazio libero su disco.

<!-- section: language -->
## Una parte del testo è ancora in inglese

Le traduzioni sono traduzioni automatiche in attesa di revisione da parte di madrelingua, e le nuove
funzioni possono mostrare testo in inglese finché non viene aggiunta la loro traduzione. I dettagli
dei rilievi nei report (titoli, descrizioni e passaggi per la correzione) sono mostrati in inglese
di proposito, così ogni report e ogni versione per destinatario usano la stessa formulazione. Fa
fede il testo inglese.

<!-- section: getting-help -->
## Ottenere altro aiuto

- Legga il pulsante (i) della scheda che sta usando.
- La [guida rapida](quickstart.md) spiega gli stessi passaggi per la riga di comando.
- Per segnalare un problema di sicurezza in Axoltek stesso, segua la [politica di
  sicurezza](../../../SECURITY.md).
