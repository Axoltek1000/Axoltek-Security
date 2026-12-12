<!-- translation: lang=it source=plugins/identity-assessment/skills/active-directory-review/SKILL.md source-sha256=453035bd4400 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisione di Active Directory

Active Directory è il bene più prezioso: autentica gli utenti e concede i diritti di cui si
fida tutto il resto. Un solo account con privilegi eccessivi o una ACL configurata male
possono consegnare a un attaccante l'intero dominio. Questa revisione individua quei percorsi
in ottica difensiva e associa a ciascuno la correzione, prima che li trovi qualcuno ostile.

**Prerequisiti:** ambito superato, domini/foreste obiettivo in `engagement/scope.md` e
attività svolta secondo `safety-ruleset`. L'enumerazione in sola lettura con un account a
privilegi minimi è Tier 1 (autonoma). Qualsiasi test delle credenziali, password spraying o
validazione effettiva di un'escalation di privilegi è Tier 2 (approvazione umana esplicita,
senza rischio di blocco degli account, prove in sola lettura preferite). Azioni distruttive,
DoS o esfiltrazione di dati sono Vietate a ogni tier. Si coordini con
`internal-network-pentest` per il contesto a livello di host.

## Igiene dei gruppi privilegiati e dei livelli amministrativi

- Enumeri i membri di Domain Admins, Enterprise Admins, Schema Admins, Administrators e
  Account/Backup Operators. Segnali gli account in eccesso, inattivi e quelli personali a cui
  si potrebbero togliere i privilegi. Correzione: mantenere i gruppi tier-0 quasi vuoti e
  just-in-time.
- Segua i gruppi annidati: un gruppo innocuo annidato in Domain Admins è un percorso nascosto.
- Controlli la separazione dei livelli amministrativi: gli amministratori tier-0 (controllo
  del dominio/DC) devono usare account dedicati e una **sorgente pulita** (postazioni di
  accesso privilegiato), senza mai accedere a host tier-1/2 dove le credenziali possono essere
  raccolte. Correzione: imporre restrizioni di accesso e silos di criteri di autenticazione.

## Account, account di servizio ed esposizione Kerberos

- Individui account obsoleti/inattivi (nessun accesso da oltre 90 giorni), disattivati ma
  privilegiati e orfani (senza titolare o di persone uscite). Correzione: disattivare, poi
  rimuovere.
- Esamini gli account di servizio: quelli con SPN sono soggetti a Kerberoasting e gli
  account con "do not require pre-auth" ad AS-REP roasting. Il rischio reale sono password
  deboli o vecchie su questi account. Correzione: usare group Managed Service Accounts
  (gMSA), password lunghe e casuali e rimuovere SPN ed esenzioni dalla pre-autenticazione
  non necessari.
- Delega: segnali la delega **non vincolata** (rischio massimo), esamini la delega vincolata
  e quella vincolata basata sulle risorse (RBCD) alla ricerca di destinazioni troppo ampie.
  Correzione: rimuovere la delega non vincolata; contrassegnare gli account tier-0 come
  sensibili/non delegabili.

## ACL, GPO e amministratori locali

- Cerchi ACL pericolose sugli oggetti (GenericAll/WriteDACL/WriteOwner) su utenti, gruppi e
  OU privilegiati che permettono a un account con pochi privilegi di riscrivere i diritti: un
  percorso di escalation comune e silenzioso. Correzione: ripristinare i privilegi minimi,
  verificare AdminSDHolder.
- Esamini la sicurezza delle GPO: chi può modificare le GPO collegate e GPO che impongono
  impostazioni deboli o password. Correzione: limitare i diritti di modifica, rimuovere i
  segreti incorporati.
- Confermi che LAPS (o Windows LAPS) renda casuali le password dell'amministratore locale per
  ogni host e che l'accesso in lettura sia limitato. Correzione: distribuire LAPS; eliminare
  le password di amministratore locale condivise.

Descriva i percorsi di escalation a livello di configurazione errata e rimedio, non come
strumenti trasformati in armi. Gli strumenti in sola lettura di grafo/configurazione che il
team esegue con autorizzazione sono indicati a titolo illustrativo: BloodHound/SharpHound per
il grafo dei percorsi di attacco, PingCastle e Purple Knight per controlli di postura con
punteggio. Registri strumento e versione. Validare un percorso eseguendo davvero
un'escalation è Tier 2.

## Registrare i rilievi

Scriva ciascuno in `engagement/findings/` nello schema di `risk-scoring`: cosa, dove
(conteggi mascherati di account/host), evidenze (output dell'enumerazione o ID dello
strumento più la Sua nota), impatto sul business, rimedio (modifica di configurazione
specifica) e riferimenti ai framework (Essential Eight "Restrict administrative privileges"
e "Multi-factor authentication", CIS Controls 5 e 6, controllo degli accessi NZISM, NZ PSR,
NIST CSF 2.0 Protect). Gestisca qualsiasi credenziale scoperta secondo `safety-ruleset`:
mascherarla, non incollarla mai.

## Eseguirlo con Axoltek

Axoltek automatizza parte di questa revisione. Dica chiaramente all'utente cosa è coperto e
cosa no.

**Cosa viene eseguito automaticamente (Tier 1, sola lettura).** La fase 3b di ogni
esecuzione completa (`tools/Invoke-ExpandedDiscovery.ps1`, modulo 2) legge la directory
tramite LDAP: account inattivi, password che non scadono mai, account "password not
required", account utente con SPN (soggetti a Kerberoasting), delega non vincolata, account
`adminCount=1` obsoleti, computer senza LAPS, template AD CS ESC1, diritti DCSync non
predefiniti, account tier-0 fuori da Protected Users e uso di gMSA. Viene eseguita **come
l'utente Windows che ha effettuato l'accesso sul PC della valutazione**, e solo quando:

- il PC della valutazione è aggiunto al dominio, e
- quel dominio è elencato in `engagement/scope.json` sotto `identityScope.adDomains` (ad
  esempio `"identityScope": { "adDomains": ["corp.example.test"] }`). Oggi l'interfaccia
  grafica non compila questo elenco, quindi lo aggiunga a mano a `scope.json`. Un dominio non
  elencato viene saltato e il log dell'esecuzione indica "not in scope".

Le letture del registro dei domain controller (firma LDAP, channel binding, audit NTLM)
richiedono anche `identityScope.readDcRegistry: true` in `scope.json`, perché i domain
controller non vengono mai toccati senza un consenso esplicito.

**Cosa richiede il Tier 2.** Leggere le impostazioni dei computer membri (LAPS in uso,
membri degli amministratori locali, WDigest, protezione LSA, LM/NTLMv1, firma SMB, Print
Spooler su un DC) è un controllo Windows con credenziali tramite WinRM. È Tier 2: l'operatore
lo attiva nell'interfaccia grafica e digita i dati dell'account di servizio solo
nell'interfaccia grafica. **Non chieda mai all'utente di digitare una password, un segreto o
un hash nella chat.** Se inizia a farlo, lo fermi e lo indirizzi alla casella
dell'interfaccia grafica. Usi un account di servizio dedicato con diritti di amministratore
locale sulla OU in ambito (non Domain Admin) e lo disattivi al termine della scansione.

**Percorso nell'interfaccia grafica** (`python tools/gui_server.py`, oppure `easy-gui.bat` /
`easy-gui.sh`):

1. Scheda `gui.card_scope` ("01 · Ambito & incarico", help `scope`): configuri e autorizzi
   l'incarico (`gui.btn_apply_auth`, help `scope.authorize`).
2. Scheda `wiz.cw_title` ("Guardare dentro i propri computer (controlli con credenziali)",
   help `cred.wizard`): spunti `wiz.cw_domain_label` ("Dominio Windows", help
   `cloud.domain`), compili `wiz.cw_2a_title` ("Computer Windows", help
   `cred.windows_depth`), poi usi "Testa su un computer" prima dell'esecuzione completa.
3. Scheda `gui.card_tier` ("02 · Livello di esecuzione & governance", help `tier`): scelga il
   Tier 2 per i controlli con credenziali sugli host. In `gui.legend_t2` (help `tier.tasks`)
   spunti `T2-CRED-AUDIT-01` solo se l'approvatore ha acconsentito al controllo locale della
   postura delle credenziali. Il canary ITDR Tier-3 `T3-IAM-CANARY-01` (in
   `gui.tier3_heading`, help `tier.tier3`) è solo un piano: non viene inviato nulla;
   l'operatore attiva il canary e registra il risultato del SIEM.
4. Prema `gui.btn_run` ("Avvia valutazione sicurezza").
5. Legga i risultati nella scheda `gui.card_deliverables` (help `deliverables`) e in
   `wiz.cw_res_title` ("Risultati con credenziali", help `cred.results`).

**CLI** (dalla radice del repository):

```
# Tier 1 run (directory reads happen in Phase 3b)
tools/easy-run.ps1 -Tier 1

# Tier 2 run with the approved local credential-posture task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-CRED-AUDIT-01"

# Directory reads on their own (same scope rules)
tools/Invoke-ExpandedDiscovery.ps1 -EngagementDir ./engagement -ScopePath ./engagement/scope.json
```

I moduli Python si eseguono dalla cartella `tools` (non sono installati come pacchetto),
quindi la cartella dell'incarico è un livello più in alto:

```
cd tools

# Re-check the Windows hardening rules against host settings already collected (offline)
python -m axoltek.patch.hardening_rules ../engagement

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

La raccolta con credenziali sugli host (WinRM) viene eseguita solo tramite l'interfaccia
grafica o il runner, perché la password non deve mai essere passata su una riga di comando.

**Dove finiscono i risultati** (nella cartella dell'incarico):

| File | Cosa contiene |
|---|---|
| `assets/ad-identity-posture.json` | Conteggi della directory e campioni mascherati; `queryErrors` e `skippedReason` indicano cosa non è stato valutato |
| `assets/host-config.json` | Impostazioni per host lette tramite WinRM (Tier 2) |
| `assets/tier23-validation-results.json` | Esiti delle attività Tier-2/3 (`GAP_CONFIRMED`, `CONTROL_VERIFIED`, `NOT_EXECUTED`) |
| `findings/F-*.md` | Rilievi AD (esposizione al Kerberoasting, account inattivi, password che non scadono, delega non vincolata, ESC1, DCSync, Protected Users, firma LDAP) e regole host `F-HARDEN-*` come `AXH-WIN-009` (LAPS), `AXH-WIN-013` (amministratori locali aggiuntivi), `AXH-WIN-014` (WDigest), `AXH-WIN-015` (protezione LSA), `AXH-WIN-016` (LM/NTLMv1) |
| `report/posture-report.html` | Il report, con le viste delle lacune rispetto ai framework |

**Confermato o potenziale.** Un conteggio letto direttamente dalla directory (ad esempio "12
account con delega non vincolata") è un fatto confermato. "Soggetto a Kerberoasting"
significa che l'account *potrebbe* essere attaccato offline; Axoltek non cracca nulla, quindi
non affermi che una password è debole a meno che un test Tier-2 approvato non lo abbia
dimostrato. Un conteggio `null` o una voce in `queryErrors` significa "non valutato", mai
"pulito".

**Framework ed evidenze.** Scelga i framework in `wiz.fw_title` ("Framework nel report", help
`frameworks`). Per consegnare i risultati a un auditor, costruisca il pacchetto in
`wiz.pack_title` ("Pacchetto di evidenze per l'auditor", help `auditorpack`) oppure esegua,
dalla cartella `tools`,
`python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022`.

**Come verificare il risultato.** Apra `assets/ad-identity-posture.json` e confermi che
`domainJoined` sia `true` e `skippedReason` sia vuoto. Se il dominio è stato saltato,
corregga `identityScope.adDomains` ed esegua di nuovo. Ogni rilievo indica il proprio file di
evidenza; prima di riportarlo, verifichi a campione un conteggio con Active Directory Users
and Computers o PingCastle.

## Salvaguardie

- Usi per impostazione predefinita l'enumerazione in sola lettura con un account a privilegi
  minimi; non modifichi mai oggetti AD, GPO o appartenenze ai gruppi durante la revisione.
- Nessun password spraying né test delle credenziali senza approvazione Tier 2 e un piano
  che eviti il blocco degli account (rispettare le soglie di blocco; limitare fortemente la
  velocità).
- Non esfiltri mai il database della directory o materiale relativo alle credenziali.
  Registri ogni azione in `activity-log.md`; segnali i passaggi incerti tramite
  `engagement-orchestrator`.

**Lingua.** Risponda nella lingua dell'utente. Comandi, opzioni, nomi di file e nomi delle
skill restano in inglese. Il file `SKILL.md` in inglese fa fede.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Ambito & incarico |
| `gui.btn_apply_auth` | Apply Authorization | Applica autorizzazione |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Guardare dentro i propri computer (controlli con credenziali) |
| `wiz.cw_domain_label` | Windows domain | Dominio Windows |
| `wiz.cw_2a_title` | Windows computers | Computer Windows |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Livello di esecuzione & governance |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Attività Tier-2 che approvi (nessuna è approvata per impostazione predefinita) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Governance a doppia approvazione Tier-3 & registro di audit |
| `gui.btn_run` | Run Security Assessment | Avvia valutazione sicurezza |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `wiz.cw_res_title` | Credentialed results | Risultati con credenziali |
| `wiz.fw_title` | Frameworks in the report | Framework nel report |
| `wiz.pack_title` | Findings pack for an auditor | Pacchetto dei rilievi per l'auditor |
<!-- labels:end -->
