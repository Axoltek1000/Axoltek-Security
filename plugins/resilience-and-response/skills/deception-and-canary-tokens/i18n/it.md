<!-- translation: lang=it source=plugins/resilience-and-response/skills/deception-and-canary-tokens/SKILL.md source-sha256=ab34fa08c965 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Inganno e canary token (Deception and Canary Tokens)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Un'esca che nessun utente legittimo usa mai è uno degli allarmi più economici e affidabili che
esistano: se viene toccata, qualcosa non va. Le esche però si dimenticano facilmente, e un
falso account amministratore dimenticato è un rischio reale. Questa skill tiene ogni esca sotto
stretto controllo: pianificata con un responsabile, approvata, verificata nell'invio di avvisi
e rimossa per tempo con una prova.

**Prerequisiti:** il controllo del perimetro è superato; le posizioni delle esche sono indicate
in `engagement/scope.md`; si opera nel rispetto di `safety-ruleset`. Pianificare, leggere il
registro e controllare le scadenze è Tier 1 (solo file). Distribuire un'esca in una directory,
un account cloud, un database o una condivisione file reali modifica l'ambiente, quindi è
Tier 3: `scope.tier3Governance` attivato e un'approvazione a doppia firma (due persone diverse
indicate per nome) per l'attività.

## Tipi di token

| Tipo | Che cos'è | Avviso atteso |
|---|---|---|
| `canary_cloud_key` | una chiave di accesso con un limite che nega tutto (AWS o Azure) | qualsiasi uso della chiave nei log CloudTrail / di accesso |
| `honey_spn` | un account di servizio con uno SPN che nessuno usa | una richiesta di ticket Kerberos per esso (evento 4769) |
| `decoy_tier0_account` | un falso account dall'aspetto privilegiato a cui è negato ogni tipo di accesso | qualsiasi ricerca o tentativo di accesso |
| `canary_file` | un file allettante che contiene solo un marcatore | un evento di audit di lettura (4663 su Windows) |
| `canary_db_row` | un record falso in una tabella reale | qualsiasi query che lo restituisca |
| `decoy_url` | un percorso a cui nessun link rimanda | qualsiasi richiesta verso di esso |

I parametri vengono confrontati con schemi rigorosi prima di entrare in un piano, così un valore
ostile non può introdurre comandi aggiuntivi. Le posizioni su hosting pubblici (repository
pubblici, siti di paste, indici di pacchetti) vengono rifiutate.

## Ciclo di vita

1. **Pianificare:** tipo, parametri, responsabile, approvatore, percorso dell'avviso, durata
   (predefinita 90 giorni, limite massimo 180 giorni). Axoltek scrive un piano con i passaggi di
   distribuzione, monitoraggio, verifica, ritiro e verifica del ritiro, che una persona deve
   esaminare.
2. **Distribuire (Tier 3):** una persona esegue i passaggi di distribuzione, poi li registra.
   La registrazione viene rifiutata senza la governance Tier-3 e un'approvazione a doppia firma
   valida.
3. **Verificare:** attivare l'esca in sicurezza, come descritto nel piano, e registrare l'avviso
   come evidenza. Un'esca che non ha generato un avviso è un rilievo sul rilevamento, non un
   successo.
4. **Controllare le scadenze:** tutto ciò che ha superato la scadenza viene contrassegnato
   `expired` con avvisi ben visibili. La scadenza non può mai essere prorogata sul posto; le
   esche scadute non possono essere distribuite né verificate di nuovo.
5. **Ritirare:** una persona esegue i passaggi di ritiro, poi conferma con un'evidenza che
   l'oggetto non esiste più.

I segreti (materiale delle chiavi canary, password degli honey SPN) vengono creati sul computer
dell'operatore quando esegue il piano e non vengono mai scritti nel piano o nel registro. Non
chieda mai all'utente di incollarli in chat.

## Registrare i rilievi

Registrare in `engagement/findings/` (schema di `risk-scoring`): esche che non hanno generato
avvisi (lacuna di rilevamento), esche scadute ancora presenti ed esche senza responsabile.
Riferimenti ai framework: tecniche di esca MITRE D3FEND, NIST CSF 2.0 DE.CM, CIS Control 13. Un
avviso che ha visto scattare è confermato; "il SIEM dovrebbe rilevarlo" è `candidate`.

## Tutele

- Non distribuire mai un'esca senza l'approvazione Tier-3, e mai in una posizione non coperta
  dal perimetro. Non usare mai l'account di una persona reale come esca.
- Ogni esca ha una scadenza, un responsabile e un passaggio di ritiro. Eseguire il controllo
  delle scadenze a ogni verifica periodica.
- Le esche non devono concedere un accesso reale. Una chiave canary riceve un limite che nega
  tutto; a un account esca viene negato ogni tipo di accesso tramite la group policy Tier-0.
- La risposta automatica quando un'esca viene toccata è disattivata, a meno che una persona
  indicata per nome non l'abbia attivata (vedere `alerting-and-approved-auto-response`).
- Abbinare a `detection-and-logging-coverage` (l'avviso raggiunge una persona?) e a
  `incident-response-readiness`.

## Eseguirlo con Axoltek

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS).

- Le attività canary Tier 3 (ad esempio i canary di identità, cloud, database e web) si
  scelgono in **02 · Livello di esecuzione & governance** (`gui.card_tier`, help id
  `tier.tier3`), che richiede l'approvazione di due persone. Quando una di queste attività viene
  eseguita, Axoltek si limita a pianificare l'honeytoken corrispondente; non lo distribuisce
  mai.
- Il pannello **LAN Tripwire (canarino di rete)** (`dev28.trip_title`, help id `rf.tripwire`)
  nella scheda **Strumenti Wi-Fi, di rete e radio** (`dev28.card_title`, help id `rf.v28`)
  attiva porte esca sul dispositivo portatile Axoltek associato. Si limita ad ascoltare e a
  registrare chi si connette.
- **Risposta automatica quando viene toccata un'esca** è mostrata in sola lettura nel pannello
  **Avvisi e approvazioni** (`dev28.alert_title`, help id `rf.alerting`).

Non esiste ancora una scheda per il registro; usi la CLI.

**CLI.** Eseguire dalla cartella `tools`. Attenzione: `--engagement` va **prima** del comando:

| Attività | Comando |
|---|---|
| Pianificare un token | `python -m axoltek.deception --engagement ../engagement plan --type canary_file --params "{\"os\": \"linux\", \"path\": \"/srv/finance/old-credentials.txt\"}" --owner "<owner full name>" --approver "<approver full name>" --alert-route "siem:soc" --days 60` |
| Registrare che una persona lo ha distribuito (Tier 3) | `python -m axoltek.deception --engagement ../engagement deployed --id DC-XXXXXXXX --by "<name>" --task T3-IAM-CANARY-01` |
| Registrare che l'avviso è scattato | `python -m axoltek.deception --engagement ../engagement verify --id DC-XXXXXXXX --evidence alert-evidence.json --by "<name>"` |
| Trovare i token scaduti | `python -m axoltek.deception --engagement ../engagement sweep` |
| Avviare il ritiro, poi confermare che non c'è più | `... retire --id DC-XXXXXXXX --by "<name>"`, poi `... confirm-retired --id DC-XXXXXXXX --evidence gone-evidence.json --by "<name>"` |
| Mostrare il registro | `python -m axoltek.deception --engagement ../engagement status` |
| Riepilogare il token dietro un'attività Tier 3 | `python -m axoltek.deception --engagement ../engagement task-hook --task T3-CLOUD-CANARY-01` |

Tipi: `canary_cloud_key`, `honey_spn`, `decoy_tier0_account`, `canary_file`, `canary_db_row`,
`decoy_url`. In `--params`, i percorsi Windows richiedono barre rovesciate raddoppiate
all'interno del JSON. I file di evidenza sono piccoli oggetti JSON che scrive Lei (che cosa ha
fatto, quando, che cosa ha visto). Il codice di uscita 3 significa che un passaggio del ciclo di
vita è stato rifiutato; il motivo è nell'output.

**Dove finiscono i risultati.** `engagement/deception/deception-register.json` (ogni token e
la sua cronologia), `engagement/deception/plans/<id>.md` e `.json` (i passaggi esaminati) e
`engagement/deception/engagement-canary.json` (il valore canary proprio dell'incarico).

**Tier.** Tier 1 per pianificare, controllare le scadenze e leggere. Tier 3, con
un'approvazione a doppia firma, per distribuire.

**Come verificare.** `status` mostra ogni token come `planned`, `deployed`, `verified`,
`verification_failed`, `expired`, `retire_pending` o `retired`. Alla fine dell'incarico ogni
token deve essere `retired` e `sweep` non deve riportare avvisi.

---

**Lingua.** Se l'utente scrive in italiano, risponda in italiano, usando la formulazione di
questo file e le etichette esatte dell'interfaccia grafica riportate nella tabella seguente.
Comandi, opzioni, nomi di file e nomi delle skill restano in inglese.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Livello di esecuzione & governance |
| `help.tier.tier3.title` | Tier 3 dual approval | Doppia approvazione Tier 3 |
| `dev28.trip_title` | LAN Tripwire (network canary) | LAN Tripwire (canarino di rete) |
| `help.rf.tripwire.title` | Network tripwire | Tripwire di rete |
| `dev28.card_title` | Wi-Fi, network & radio tools | Strumenti Wi-Fi, di rete e radio |
| `help.rf.v28.title` | Wi-Fi, network and radio tools | Strumenti Wi-Fi, di rete e radio |
| `dev28.alert_title` | Alerts and approvals | Avvisi e approvazioni |
| `help.rf.alerting.title` | Alerts and approvals | Avvisi e approvazioni |
<!-- labels:end -->