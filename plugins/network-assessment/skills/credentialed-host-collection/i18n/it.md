<!-- translation: lang=it source=plugins/network-assessment/skills/credentialed-host-collection/SKILL.md source-sha256=39be4bd30fc7 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Raccolta con credenziali sugli host

La scansione dall'esterno deduce le versioni dai banner. Accedere a un host permette di
leggere cosa è davvero installato, quali patch sono presenti e come è configurato. Questo
trasforma i rilievi "potenziali" in rilievi confermati, esclude i falsi allarmi e rende
possibili i controlli di hardening. È anche l'attività più delicata che Axoltek svolge,
quindi ogni passaggio è controllato, in sola lettura e registrato.

**Prerequisiti:** ambito superato, gli host sono in `engagement/scope.json`, l'esecuzione è
**Tier 2**, un registro di autorizzazione scritto copre ogni host e l'attività si svolge
secondo `safety-ruleset`. Su un obiettivo non viene mai modificato nulla: ogni comando è in
sola lettura ed elencato nel registro delle evidenze.

## Regole d'oro per la conversazione

- **Non chieda mai una password, una chiave privata o una passphrase nella chat** e non la
  metta mai su una riga di comando, in un file o in un rilievo. L'utente digita i dati di
  accesso Windows solo nella procedura guidata dell'interfaccia grafica. Vengono usati per
  una sola esecuzione e non vengono mai salvati.
- **Linux usa solo chiavi.** Un agente SSH (consigliato) o un file di chiave. Per Linux non
  esiste un'opzione con password, per scelta progettuale.
- **Dica all'utente cosa verrà letto.** La procedura guidata elenca ogni sonda e ogni
  comando. Nulla al di fuori di quell'elenco viene eseguito.
- **Spieghi i rifiuti con parole semplici.** Se il controllo rifiuta (nessun registro di
  autorizzazione, finestra scaduta, host non coperto, metodo di accesso errato, identità del
  server non attendibile, flag STOP), non è stato contattato nulla. Aiuti a risolvere la
  causa; non cerchi un modo per aggirarla.

## Pianificare la raccolta

1. **Ottenere prima l'autorizzazione scritta.** Compili il registro di autorizzazione: chi ha dato
   il permesso, come titolare o delegato (con il riferimento della delega), riferimento,
   data e impronta SHA-256 del documento firmato, date di inizio e fine, gli intervalli di
   host Windows e Linux coperti, il nome dell'account di scansione (mai la sua password) e il
   metodo di accesso. I sistemi gestiti da altri (un fornitore IT, un'azienda cloud, il
   dispositivo personale di un dipendente) richiedono anche il consenso di quella parte.
2. **Usare un account dedicato con privilegi minimi.** Un account di scansione in sola
   lettura per piattaforma, non un account personale o di amministratore di dominio.
3. **Windows (WinRM).** Scelga HTTPS crittografato (consigliato), Kerberos o Negotiate. Axoltek non
   usa mai Basic, WinRM non crittografato, CredSSP o modifiche a TrustedHosts. Per ogni host
   vengono eseguite tre sonde in sola lettura: livello di patch, software installato (chiavi
   di registro di disinstallazione, id degli hotfix) e impostazioni di sicurezza (antivirus,
   crittografia del disco, firewall, desktop remoto, registrazione di PowerShell, amministratori
   locali). La password raggiunge il processo PowerShell locale tramite lo standard input,
   mai sulla sua riga di comando.
4. **Linux/Unix (SSH).** Axoltek usa il client OpenSSH di sistema con esattamente una chiave:
   la chiave dell'agente scelta o un file di chiave. La procedura guidata può creare una
   chiave di scansione e fornisce la riga `authorized_keys` (limitata a questo computer) per
   l'amministratore del server. Vengono eseguiti solo comandi in sola lettura presenti
   nell'elenco consentiti (allow-list).
5. **Approvare l'identità di ogni server.** Prima di qualsiasi accesso Linux, controlli i
   server e confronti ogni impronta di identità con quella che l'amministratore vede sul
   server. Vengono contattati solo i server attendibili. Un server la cui identità è cambiata
   viene fermato immediatamente e non può tornare attendibile senza una sostituzione
   esplicita.
6. **I controlli da amministratore sono facoltativi.** Alcune impostazioni Linux
   (impostazioni SSH effettive, regole del firewall, regole di audit) richiedono sudo.
   Vengono eseguite solo quando l'ambito consente sudo **e** l'esecuzione lo attiva, e solo
   per i comandi in sola lettura elencati tramite `sudo -n`. Lasciarlo disattivato è sicuro:
   quelle impostazioni risultano "non valutate".

## Leggere i risultati

- **Per host:** ogni computer mostra come è stato raggiunto (WinRM, SSH, SSH+sudo) e un
  risultato: `ok`, `auth_failed`, `hostkey_mismatch`, `timeout`, `error` o `not_attempted`,
  con un semplice suggerimento "Cosa fare".
- **Cosa alimentano i dati:** `vulnerability-content-and-correlation` confronta l'inventario
  del software con i dati dei fornitori; `patch-and-eol-review` usa livello di patch e fine
  vita; le regole di hardening valutano le impostazioni raccolte. I collettori non scrivono
  rilievi propri.
- **I dati mancanti non sono esiti positivi.** Un'impostazione che non è stato possibile
  leggere è "non valutata", mai "conforme". Riporti la copertura in modo onesto, compresi gli
  host su cui l'accesso non è riuscito.

## Registrare i rilievi

I rilievi provengono dai confronti, nello schema di `risk-scoring`: `f-vuln-cred-*`
(correzioni mancanti), `f-eol-*` (fine del supporto), `f-patch-remote-*` (età delle patch
Windows e aggiornamenti in attesa) e `f-harden-*` (uno per regola di hardening non superata),
ciascuno con `confidence: confirmed (credentialed)` o `likely (credentialed version)`. I
riferimenti ai framework includono CIS Control 4 "Secure Configuration" e Control 7
"Continuous Vulnerability Management", il patching di Essential Eight, NZISM e i framework
scelti per il report. Assegni i punteggi tramite `risk-scoring`; la sequenza tramite
`engagement-orchestrator`.

## Salvaguardie

- Solo Tier 2. Il tier, il registro di autorizzazione, l'appartenenza all'ambito, la finestra
  di test, la conservazione, le esclusioni, il flag STOP e (per SSH) le identità dei server
  attendibili vengono ricontrollati prima di ogni host e di ogni comando. Qualsiasi errore
  ferma tutto prima del contatto.
- Sempre in sola lettura. Nessuna installazione, nessuna modifica ai servizi, nessun riavvio,
  nessuna scrittura su alcun obiettivo.
- I segreti restano fuori dal registro: se un output registrato ne contiene uno, quel file di
  evidenza viene sostituito con `[redacted: secret detected]`.
- I sistemi fuori ambito e da non toccare mai restano intatti. Registri l'esecuzione in
  `activity-log.md`.

## Eseguirlo con Axoltek

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS).

1. In **02 · Livello di esecuzione & governance** (chiave dell'etichetta `gui.card_tier`,
   help id `tier`) scelga Tier 2.
2. Apra **Guardare dentro i propri computer (controlli con credenziali)** (`wiz.cw_title`,
   help id `cred.wizard`) e segua i cinque passaggi:
   - **Passaggio 1 di 5: Autorizzazione** (`wiz.cw_s1_title`, help id `cred.permission`):
     spunti i tipi di computer consentiti, poi completi **Autorizzazione scritta (registro di
     autorizzazione)** (`wiz.cw_auth_legend`, help id `cred.authrecord`) e prema **Salva il registro di autorizzazione** (`wiz.cw_auth_save`).
   - **Passaggio 2 di 5: Dati di accesso** (`wiz.cw_s2_title`): **Computer Windows**
     (`wiz.cw_2a_title`, help id `cred.windows_depth`; help id del dominio `cloud.domain`) e
     **Server Linux / Unix** (`wiz.cw_2b_title`, help id `cred.linux`). Usi prima **Testa su un computer** (`wiz.cw_test_btn`). Per sicurezza la casella della password Windows
     viene svuotata dopo un test.
   - **Passaggio 3 di 5: Confermare l'identità dei server** (`wiz.cw_s3_title`, help id
     `cred.hostkeys`): **Verifica i server** (`wiz.cw_ks_btn`), confronti le impronte, poi
     **Salva i server attendibili** (`wiz.cw_pins_save`).
   - **Passaggio 4 di 5: Controlli da amministratore (facoltativo)** (`wiz.cw_s4_title`, help id `cred.sudo`).
   - **Passaggio 5 di 5: Verifica ed esecuzione** (`wiz.cw_s5_title`, help id
     `cred.review`): controlli i dati sulle vulnerabilità (help id `vulndata`), poi prema
     **Avvia valutazione sicurezza** (`gui.btn_run`, help id `run.controls`).
3. Legga **Risultati con credenziali** (`wiz.cw_res_title`, help id `cred.results`).

**CLI.** Il percorso consigliato è l'interfaccia grafica. Un'esecuzione da riga di comando è
`./tools/easy-run.ps1 -Tier 2`. Avvia i collettori solo in un'esecuzione Tier 2 o 3 che
esegue davvero, e solo quando sono impostate le variabili di accesso per una sola esecuzione
descritte in `docs/CONFIGURATION.md`. L'utente imposta queste variabili nel proprio
terminale; non le imposti, legga o ripeta mai al posto dell'utente. Linux richiede
`AXOLTEK_SSH_USER` più `AXOLTEK_SSH_KEY` (il percorso di un file di chiave) oppure
`AXOLTEK_SSH_AGENT=1` con `AXOLTEK_SSH_AGENT_PUB`; non esiste una variabile per la password
Linux. I singoli passaggi si eseguono dalla cartella `tools`:

| Attività | Comando |
|---|---|
| Solo raccolta Linux | `python -m axoltek.patch.linux_ssh ../engagement --tier 2` |
| Solo raccolta Windows (accesso impostato dal percorso di esecuzione dell'interfaccia grafica) | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| Valutare le regole di hardening sulle impostazioni raccolte (offline) | `python -m axoltek.patch.hardening_rules ../engagement` |
| Controllare solo i file delle regole di hardening | `python -m axoltek.patch.hardening_rules --validate-only` |

**Dove finiscono i risultati (cartella dell'incarico).**

- `assets/software-inventory.json` e `assets/host-config.json` (uniti per indirizzo IP tra
  WinRM e SSH) e `assets/remote-patch-results.json` (Windows).
- `credentialed/ssh-host-keys.json` (identità dei server attendibili), con istantanee in
  `evidence/credentialed/pins/`.
- `evidence/credentialed/<run_id>/commands.jsonl`: ogni comando eseguito, per host.
- `evidence/check-results.jsonl`: evidenze positive per i controlli superati.
- `scope.json`: il registro di autorizzazione e le piattaforme consentite.

**Tier.** Tier 2 per qualsiasi accesso. La valutazione offline dell'hardening è Tier 1.

**Come verificare.** In **Risultati con credenziali**, ogni host in ambito deve mostrare `ok`
oppure un motivo. Apra `evidence/credentialed/<run_id>/commands.jsonl` e confermi che sono
stati eseguiti solo i comandi in sola lettura elencati. Controlli che nessun file
dell'incarico contenga la password.

---

**Lingua.** Risponda nella lingua dell'utente. Comandi, opzioni, nomi di file e nomi delle
skill restano in inglese. Il file `SKILL.md` in inglese fa fede.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Livello di esecuzione & governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Livello di esecuzione |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Guardare dentro i propri computer (controlli con credenziali) |
| `help.cred.wizard.title` | Look inside your computers | Guardare dentro i propri computer |
| `wiz.cw_s1_title` | Step 1 of 5: Permission | Passaggio 1 di 5: Autorizzazione |
| `help.cred.permission.title` | Permission | Autorizzazione |
| `wiz.cw_auth_legend` | Written permission (authorization record) | Autorizzazione scritta (registro di autorizzazione) |
| `help.cred.authrecord.title` | Written permission record | Registro dell'autorizzazione scritta |
| `wiz.cw_auth_save` | Save the permission record | Salva il registro di autorizzazione |
| `wiz.cw_s2_title` | Step 2 of 5: Sign-in details | Passaggio 2 di 5: Dati di accesso |
| `wiz.cw_2a_title` | Windows computers | Computer Windows |
| `help.cred.windows_depth.title` | Windows sign-in | Accesso Windows |
| `help.cloud.domain.title` | Windows domain login | Accesso al dominio Windows |
| `wiz.cw_2b_title` | Linux / Unix servers | Server Linux / Unix |
| `help.cred.linux.title` | Linux sign-in | Accesso Linux |
| `wiz.cw_test_btn` | Test on one computer | Testa su un computer |
| `wiz.cw_s3_title` | Step 3 of 5: Confirm your servers' identity | Passaggio 3 di 5: Confermare l'identità dei server |
| `help.cred.hostkeys.title` | Server identity | Identità del server |
| `wiz.cw_ks_btn` | Check servers | Verifica i server |
| `wiz.cw_pins_save` | Save trusted servers | Salva i server attendibili |
| `wiz.cw_s4_title` | Step 4 of 5: Administrator checks (optional) | Passaggio 4 di 5: Controlli da amministratore (facoltativo) |
| `help.cred.sudo.title` | Administrator checks (sudo) | Controlli da amministratore (sudo) |
| `wiz.cw_s5_title` | Step 5 of 5: Review & run | Passaggio 5 di 5: Verifica ed esecuzione |
| `help.cred.review.title` | Review before you run | Verifica prima dell'esecuzione |
| `help.vulndata.title` | Vulnerability data | Dati sulle vulnerabilità |
| `gui.btn_run` | Run Security Assessment | Avvia valutazione sicurezza |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Avvia, Arresto di emergenza e Ricomincia da capo |
| `wiz.cw_res_title` | Credentialed results | Risultati con credenziali |
| `help.cred.results.title` | Credentialed results | Risultati con credenziali |
<!-- labels:end -->
