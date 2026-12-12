<!-- translation: lang=it source=plugins/identity-assessment/skills/entra-m365-review/SKILL.md source-sha256=e196fae17374 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisione di Entra ID / M365

L'identità cloud è il bene più prezioso di un tenant moderno: Entra ID gestisce l'accesso a
caselle di posta, file e ogni app SaaS dietro il single sign-on. Un solo Global Admin
permanente, un percorso di autenticazione legacy non protetto o una concessione OAuth
illecita possono prendere il controllo del tenant in silenzio. Questa revisione individua
queste lacune in ottica difensiva e associa a ciascuna la correzione.

**Prerequisiti:** ambito superato, tenant obiettivo in `engagement/scope.md` e attività svolta
secondo `safety-ruleset`. La revisione in sola lettura tramite Microsoft Graph e i portali di
amministrazione con un ruolo di lettore a privilegi minimi è Tier 1 (autonoma). Qualsiasi
modifica di policy, attivazione di ruolo o test di credenziali/MFA è Tier 2 (approvazione
umana esplicita, senza rischio di blocco degli account, prove in sola lettura preferite).
Azioni distruttive, DoS o esfiltrazione di dati sono Vietate a ogni tier. I tenant ibridi
interagiscono con l'ambiente locale: abbini `active-directory-review`.

## Ruoli privilegiati e Accesso condizionale

- Esamini le assegnazioni dei ruoli privilegiati: conti i Global Admin (obiettivo: un gruppo
  piccolo e nominato) e verifichi se i ruoli sono **permanenti** o **idonei** tramite PIM con
  limiti di approvazione e attivazione. Correzione: trasformare gli amministratori permanenti
  in idonei/JIT, richiedere l'MFA all'attivazione, mantenere da due a quattro Global Admin.
- Valuti le lacune di copertura dell'Accesso condizionale: MFA richiesta ovunque (non solo
  per alcune app), autenticazione legacy bloccata, requisiti di conformità del dispositivo /
  dispositivo gestito, policy di accesso basate sul rischio e nessuna esclusione accidentale
  di "tutti gli utenti". Correzione: chiudere le policy solo in modalità report o non
  assegnate; verificare che non ci siano buchi di copertura.
- Confermi impostazioni predefinite di sicurezza oppure Accesso condizionale personalizzato:
  un tenant senza nessuno dei due è esposto. Correzione: se non si usa un Accesso
  condizionale personalizzato, attivare le impostazioni predefinite di sicurezza.

## Metodi di autenticazione, account di emergenza e autenticazione legacy

- Esamini i metodi MFA/senza password registrati; spinga verso quelli resistenti al phishing
  (FIDO2/passkey, Windows Hello, basati su certificato) e lontano da SMS/voce. Correzione:
  impostare la policy dei metodi di autenticazione per preferire fattori resistenti al
  phishing.
- Verifichi che esistano account di emergenza (break-glass), esclusi dall'Accesso
  condizionale che potrebbe bloccarli, con credenziali lunghe e uniche e monitorati.
  Correzione: due account di emergenza solo cloud, con un allarme sul loro uso.
- Rilevi i protocolli di autenticazione legacy (IMAP/POP/SMTP AUTH, versioni di Office più
  vecchie). Aggirano l'MFA. Correzione: bloccare l'autenticazione legacy tramite Accesso
  condizionale e disattivare i protocolli.

## Ospiti, app, consenso e sincronizzazione ibrida

- Esamini l'accesso ospite/esterno (B2B) e le impostazioni tra tenant: diritti di invito
  degli ospiti troppo ampi e ospiti inattivi. Correzione: limitare chi può invitare,
  rivedere le impostazioni di collaborazione esterna, far scadere gli ospiti inattivi.
- Esamini registrazioni di app e service principal, e le concessioni di consenso OAuth per il
  rischio di consenso illecito (app con troppi permessi o non verificate, con permessi
  delegati/applicativi). Correzione: richiedere il consenso dell'amministratore per gli
  ambiti rischiosi, limitare il consenso degli utenti.
- Esamini l'esposizione di Entra Connect / cloud sync: il server di sincronizzazione è un
  asset tier-0; verifichi password hash sync o pass-through e che un amministratore locale non
  possa passare al cloud. Correzione: irrobustire e proteggere come tier-0 l'host di
  sincronizzazione.

Strumenti illustrativi in sola lettura che il team esegue con autorizzazione: Microsoft Secure
Score, Maester, ScubaGear (baseline CISA SCuBA) e interrogazioni Graph in sola lettura.
Registri strumento e versione. Attivare davvero un ruolo o testare una credenziale è Tier 2.

## Registrare i rilievi

Scriva ciascuno in `engagement/findings/` nello schema di `risk-scoring`: cosa, dove
(identificativi mascherati di account/app), evidenze (output del portale/Graph o ID dello
strumento più la Sua nota), impatto sul business, rimedio (impostazione specifica) e
riferimenti ai framework (Essential Eight "Multi-factor authentication" e "Restrict
administrative privileges", CIS Controls 5 e 6, NZISM, NZ PSR, NIST CSF 2.0 Protect/Detect).
Gli enti neozelandesi dovrebbero inoltre allinearsi alle baseline di hardening M365
pertinenti. Gestisca qualsiasi credenziale scoperta secondo `safety-ruleset`: mascherarla,
non incollarla mai.

## Eseguirlo con Axoltek

Sia onesto con l'utente sulla copertura: **oggi la maggior parte di questa revisione è solo
metodologia.** Axoltek non legge ancora Accesso condizionale, PIM, metodi di autenticazione,
ospiti, concessioni di consenso OAuth, accessi con autenticazione legacy, account di
emergenza o impostazioni di Entra Connect. Esegua questi controlli a mano con gli strumenti in
sola lettura indicati sopra e li registri Lei stesso come rilievi.

**Cosa automatizza Axoltek (Tier 2, sola lettura).** Il collettore cloud
(`axoltek.cloud.cloud_posture`) viene eseguito nella fase 5 di un'esecuzione Tier-2 quando
Microsoft Entra / Azure è autorizzato nell'ambito dell'incarico e i dati del lettore sono
forniti. Il collettore:

- esegue una sonda in sola lettura per confermare che l'accesso del lettore funzioni e applica
  due regole iniziali (nessuna impostazione predefinita di sicurezza e nessuna MFA tramite
  Accesso condizionale; più di cinque Global Administrator) solo quando quei segnali sono
  disponibili;
- legge le risorse della sottoscrizione Azure tramite Resource Graph e Defender for Cloud (ad
  esempio accesso con chiave condivisa allo storage, credenziali di pubblicazione di base
  delle app web, porte di amministrazione aperte);
- registra "log di accesso e di audit di Entra ID esportati da un'impostazione di
  diagnostica" (`D0-ENTRA-DIAG-SETTINGS`) come **non valutato**, perché l'elenco consentiti in
  sola lettura non può leggerlo. Lo verifichi nell'interfaccia di amministrazione di Entra.

Il collettore usa la Azure CLI (`az`). Si assicuri che `az` sia installata e che l'operatore,
nel proprio terminale, abbia effettuato l'accesso al tenant autorizzato con un ruolo di sola
lettura.

**Le credenziali restano fuori dalla chat.** Il client secret della registrazione dell'app
viene digitato solo nell'interfaccia grafica. Viene passato all'esecuzione per quella sola
esecuzione e non viene mai salvato. **Non chieda mai all'utente di digitare un segreto, una
password o un token nella chat** e non ne metta mai uno su una riga di comando. Se l'utente
inizia a condividerne uno, lo fermi e lo indirizzi al campo dell'interfaccia grafica.

**Percorso nell'interfaccia grafica** (`python tools/gui_server.py`, oppure `easy-gui.bat` /
`easy-gui.sh`):

1. Scheda `gui.card_scope` ("01 · Ambito & incarico", help `scope`): configuri e autorizzi
   l'incarico (`gui.btn_apply_auth`, help `scope.authorize`).
2. Scheda `wiz.cw_title` ("Guardare dentro i propri computer (controlli con credenziali)",
   help `cred.wizard`): se `gui.env_cloud_detected` ("Ambiente cloud / ibrido rilevato",
   help `cloud.cloud`) non compare, apra `gui.env_more_summary` (help `cloud.manual`) e
   spunti `gui.env_opt_entra` ("Microsoft Entra / Azure"). Spunti "Autorizza il rilevamento in
   sola lettura di Microsoft Entra / Azure" e compili Azure Client ID, Azure Tenant ID e Azure
   Client Secret per una registrazione di app **di sola lettura**.
3. Scheda `gui.card_tier` ("02 · Livello di esecuzione & governance", help `tier`): scelga il
   Tier 2.
4. Prema `gui.btn_run` ("Avvia valutazione sicurezza") e legga la scheda
   `gui.card_deliverables` (help `deliverables`).

Per i tenant ibridi, esegua anche `active-directory-review`; il server Entra Connect è un
asset tier-0.

**CLI** (dalla cartella `tools`, perché i moduli Python non sono installati come pacchetto,
quindi la cartella dell'incarico è un livello più in alto; viene eseguita solo con Tier 2+,
con il tenant autorizzato in `scope.json` sotto `credentialedScope.cloudTenants` e con i dati
del lettore presenti nell'ambiente del processo, che l'interfaccia grafica imposta per una
sola esecuzione):

```
cd tools

python -m axoltek.cloud.cloud_posture ../engagement --tier 2

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

Se i dati del lettore non sono presenti, il modulo stampa una nota "skipped" e non scrive
nulla. È sicuro e previsto.

**Dove finiscono i risultati** (nella cartella dell'incarico):

| File | Cosa contiene |
|---|---|
| `assets/cloud-tenant-posture.json` | Risultati normalizzati del piano di controllo, con indicazione della provenienza |
| `findings/F-CLOUD-*.md` | Regole iniziali sulle identità (MFA di base, numero di Global Admin) quando i segnali esistono |
| `findings/F-CPOST-*.md` | Rilievi sul piano di controllo Azure |
| `findings/telemetry-prereqs.json` | Prerequisiti di logging, compresa l'impostazione di diagnostica Entra non valutata |
| `report/posture-report.html` | Il report, con le viste delle lacune rispetto ai framework |

**Confermato o potenziale.** Un'impostazione letta dal tenant è un fatto confermato. Un
controllo che il collettore non ha potuto leggere è "non valutato", mai "superato". I rilievi
manuali aggiunti devono indicare quale strumento e quale versione hanno prodotto l'evidenza.

**Framework ed evidenze.** Scelga i framework in `wiz.fw_title` ("Framework nel report", help
`frameworks`). Costruisca il pacchetto da consegnare all'auditor in `wiz.pack_title`
("Pacchetto di evidenze per l'auditor", help `auditorpack`) oppure, dalla cartella `tools`,
con `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022`.

**Come verificare il risultato.** Apra `assets/cloud-tenant-posture.json` e confermi che il
tenant Entra/Azure compaia senza una nota di errore. Se il log dell'esecuzione indica "no
authorized cloud tenants in scope" o "no credentials in environment", corregga
l'autorizzazione o i dati del lettore ed esegua di nuovo.

## Salvaguardie

- Usi per impostazione predefinita la revisione in sola lettura con un lettore a privilegi
  minimi; non modifichi mai policy di Accesso condizionale, ruoli o impostazioni del tenant
  durante la revisione.
- Nessun test di credenziali o MFA e nessun password spraying senza approvazione Tier 2 e un
  piano che eviti il blocco degli account (rispettare Smart Lockout; limitare la velocità).
- Non esfiltri mai dati o token del tenant. Registri ogni azione in `activity-log.md`;
  segnali i passaggi incerti tramite `engagement-orchestrator`.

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
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | Ambiente cloud / ibrido rilevato |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | Il mio ambiente include anche… (mostra manualmente se non rilevato automaticamente) |
| `gui.env_opt_entra` | Microsoft Entra / Azure | Microsoft Entra / Azure |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Livello di esecuzione & governance |
| `gui.btn_run` | Run Security Assessment | Avvia valutazione sicurezza |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `wiz.fw_title` | Frameworks in the report | Framework nel report |
| `wiz.pack_title` | Findings pack for an auditor | Pacchetto dei rilievi per l'auditor |
<!-- labels:end -->
