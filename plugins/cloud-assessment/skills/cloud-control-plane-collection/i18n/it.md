<!-- translation: lang=it source=plugins/cloud-assessment/skills/cloud-control-plane-collection/SKILL.md source-sha256=d420f20f504e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Raccolta dal piano di controllo cloud

Gli indirizzi cloud cambiano continuamente e stanno dietro NAT, quindi scansionare gli
intervalli IP cloud è lento e perde gran parte del quadro. Axoltek chiede invece all'API di
gestione del provider cloud stesso, con un'identità **in sola lettura**, cosa è configurato.
Questa skill guida quei collettori. `cloud-posture-review` è il metodo più ampio (cosa
cercare e come giudicarlo); questa skill è il complemento su "come eseguire lo strumento
e leggerne l'output".

**Prerequisiti:** ambito superato, account o sottoscrizioni cloud elencati in
`engagement/scope.md` e attività svolta secondo `safety-ruleset`. La raccolta è un controllo
con credenziali **Tier 2**: legge soltanto, ma accede al cloud del cliente, quindi la approva
una persona. Non crea, modifica né elimina mai nulla. Sfruttare un rilievo o modificare una
risorsa è fuori dall'ambito di questa skill.

## Cosa leggono i collettori

Ogni comando passa da un elenco consentiti in sola lettura prima di essere eseguito (solo i
verbi `get`, `list`, `describe`, `show`, `query`); tutto ciò che sembra una scrittura viene
rifiutato.

| Provider | Fonti in sola lettura | Diventa |
|---|---|---|
| AWS | `sts get-caller-identity`, rilievi attivi di Security Hub, rilievi attivi di Inspector2, regole Config non conformi, istanze EC2 e security group, dettagli di autorizzazione IAM, l'ultimo IAM credential report (mai generato dallo strumento), trail CloudTrail e selettori di eventi | `findings/F-CPOST-NN.md`, asset cloud, controlli di telemetria |
| AWS | `iam get-account-summary` | `findings/F-CLOUD-NN.md` (MFA dell'account root, chiavi di accesso root, utenti IAM senza MFA) |
| Azure (spuntare "Microsoft Entra / Azure") | `account show`, valutazioni di Defender for Cloud, Resource Graph (risorse, NSG, app web, account di archiviazione), impostazioni di diagnostica della sottoscrizione | `findings/F-CPOST-NN.md`, asset cloud, controlli di telemetria |
| Entra ID, Google Cloud | una sonda di accesso ciascuno | conferma solo l'accesso; nessun rilievo dalla sola sonda |

Regole del piano di controllo applicate a quei dati:

- Azure App Service con credenziali di pubblicazione di base SCM/Kudu o FTP consentite.
- Azure Storage con l'accesso tramite chiave condivisa non disattivato.
- Policy AWS IAM che consentono `iam:PassRole` senza una condizione `iam:PassedToService`.
- Chiavi di accesso AWS più vecchie di 90 giorni e qualsiasi chiave di accesso root.
- Security group / NSG aperti a `0.0.0.0/0` su porte di gestione o di database (SSH, RDP,
  SMB, SQL e simili), mostrati sia come rilievo sia sull'asset.

Prerequisiti di telemetria (scritti come controlli, `pass` / `fail` / `not_assessed`):
`D0-AWS-CLOUDTRAIL-MULTIREGION`, `D0-AWS-CLOUDTRAIL-DATA-EVENTS`,
`D0-AZ-ACTIVITY-LOG-DIAG` e `D0-ENTRA-DIAG-SETTINGS` (sempre `not_assessed`, perché i verbi
di lettura consentiti non possono leggerlo).

## Credenziali: gestione sicura

- **Non chieda mai all'utente di digitare o incollare in questa chat una chiave, un client
  secret o una password.** Non ne metta mai uno su una riga di comando, in uno script, in
  `scope.json` o in qualsiasi file del repository. Se l'utente ne offre uno nella chat, gli
  dica di non farlo e gli suggerisca di sostituirlo.
- Chieda un'identità dedicata in sola lettura: AWS `SecurityAudit` + `ViewOnlyAccess`; Azure
  `Reader` + `Security Reader`, Entra `Global Reader`; GCP `Security Reviewer` + `Cloud Asset
  Viewer`. Mai un'identità di proprietario o amministratore.
- Nell'interfaccia grafica i campi delle credenziali vengono compilati al momento
  dell'esecuzione, passati all'esecuzione come variabili d'ambiente standard del provider,
  mai salvati e cancellati al termine dell'esecuzione.
- `scope.json` memorizza solo *quali* provider sono autorizzati
  (`credentialedScope.cloudTenants`), mai un segreto.

## Eseguirlo con Axoltek

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS).

1. **01 · Ambito & incarico** (`gui.card_scope`, help id `scope`): scelga l'incarico.
2. **02 · Livello di esecuzione & governance** (`gui.card_tier`, help id `tier`): scelga il
   Tier 2. Sotto il Tier 2 i collettori si saltano da soli.
3. **Guardare dentro i propri computer (controlli con credenziali)** (`wiz.cw_title`, help id
   `cred.wizard`): il pannello **Ambiente cloud / ibrido rilevato**
   (`gui.env_cloud_detected`, help id `cloud.cloud`) elenca i cloud rilevati. Se il Suo manca,
   apra **Il mio ambiente include anche…** (`gui.env_more_summary`, help id `cloud.manual`)
   e spunti **AWS**, **Microsoft Entra / Azure** o **Google Cloud**.
4. Spunti **Autorizza il rilevamento in sola lettura di {provider}** (`js.cloud_authorize`).
   Questo registra l'autorizzazione in `scope.json`. Compili i campi delle credenziali in sola
   lettura che compaiono (ID e segreto della chiave AWS e regione facoltativa; client ID,
   tenant ID e segreto Azure; oppure il percorso di un file di chiave di un service account
   GCP).
5. Prema **Avvia valutazione sicurezza** (`gui.btn_run`).
6. Esamini in **04 · Deliverable & hub dirigenziale** (`gui.card_deliverables`, help id
   `deliverables`); associ i rilievi ai framework con **Framework nel report**
   (`wiz.fw_title`, help id `frameworks`) e consegni le evidenze con **Pacchetto di evidenze
   per l'auditor** (`wiz.pack_title`, help id `auditorpack`).

**CLI.** Eseguire dalla cartella `tools`. Prima aggiunga l'autorizzazione a `scope.json`, ad
esempio `"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}` (provider: `aws`;
`azure` o `entra`, che eseguono entrambi il collettore Azure Defender/Resource Graph, mentre
`entra` esegue anche la sonda di accesso Entra; `gcp`. La spunta "Microsoft Entra / Azure"
dell'interfaccia grafica scrive `entra`). Imposti le variabili d'ambiente standard del
provider nella propria sessione di terminale (non in un file e non nella chat). Per Azure,
effettui anche l'accesso della CLI `az` con l'identità in sola lettura, perché i comandi
Azure usano la sessione della CLI stessa.

| Attività | Comando |
|---|---|
| Esecuzione guidata completa | `./easy-run.ps1 -Tier 2` |
| Solo collettori, incarico esistente | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| Marcatura demo (uso per sviluppatori; accede comunque al cloud reale con credenziali reali, e i risultati F-CPOST marcati vengono esclusi dai report reali) | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| Registrare che l'account cloud è Suo | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| Ricostruire il report | `python -m axoltek.report.cli render <engagement>` |
| Piste su portali dimenticati da un'esportazione di Certificate Transparency salvata da lei (offline; solo domini verificati) | `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>` |

Non esiste una modalità offline con dati di esempio per i collettori cloud; `--demo-mode` non
ferma le chiamate API reali. Per il registro di proprietà, la cartella dell'incarico viene
presa da `--scope`; il prefisso del provider in `--cloud-target` deve essere `aws`, `azure` o
`gcp` (usi `azure` con il tenant ID per un tenant Entra), `--recorded-by` non deve essere
vuoto e il comando dovrebbe stampare `PASS`.

Il runner richiama lo stesso modulo nella sua fase di correlazione, solo in un'esecuzione
reale Tier 2+ e solo quando è presente una variabile di credenziali cloud.

**Dove finiscono i risultati** (nella cartella dell'incarico):

- `findings/F-CLOUD-NN.md` e `findings/F-CPOST-NN.md`: rilievi nello schema del report, con
  identificativi di account e risorse mascherati.
- `assets/cloud-tenant-posture.json`: per provider, l'account (mascherato), i conteggi e gli
  `errors`.
- `assets/inventory.json`: risorse cloud unite all'elenco degli asset.
- `findings/telemetry-prereqs.json`: i controlli di telemetria D-0, uniti ai controlli sugli
  host scritti dalle altre fasi (ogni produttore sostituisce solo i propri ID di controllo).
- `assets/cloud-posture.json`: un controllo Tier 1 separato e più vecchio, che esamina solo le
  sessioni CLI cloud già aperte su questo computer per gli ID elencati in `cloudScope` di
  `scope.json`. Non confonda i due.

**Come verificare.**

1. L'esecuzione stampa `cloud IAM posture: ...` e
   `cloud control-plane posture: N finding(s), M asset(s) (...)`. Una nota come
   `needs Tier 2+; skipped`, `no authorized AWS/Azure tenants in scope; skipped` o
   `skipped (no creds)` indica esattamente quale condizione non è stata soddisfatta.
2. Apra `assets/cloud-tenant-posture.json`. Qualsiasi voce in `errors` (CLI non installata,
   accesso non riuscito, timeout, output non interpretabile) significa che quella fonte
   **non è stata valutata**. La riporti come lacuna di copertura, mai come "nessun rilievo".
3. I rilievi cloud vengono scritti con stato `candidate` e confidenza `confirmed
   (credentialed read-only)`: l'API del provider ha riportato la condizione, ma una persona la
   conferma comunque nella selezione prima che conti come rilievo confermato. Anche tutto ciò
   che Lei deduce oltre i dati resta `candidate` finché una persona non lo conferma.
4. I rilievi o gli asset marcati `synthetic` provengono da `--demo-mode` e non devono mai
   comparire in un report reale. Nota: `--demo-mode` marca solo rilievi F-CPOST, asset e
   controlli di telemetria; i rilievi F-CLOUD non vengono marcati da `--demo-mode`, e ogni
   esecuzione (demo o no) interroga l'account cloud reale.

## Individuazione dei portali tramite Certificate Transparency (stub controllato)

`axoltek.cloud.ct_portals` trasforma i record di Certificate Transparency in un elenco di piste su portali dimenticati. Non contatta mai da solo un log CT: non ha un client di rete né un pulsante nell'interfaccia grafica. Lo esegua con `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>`; il file è un elenco JSON di record CT salvato da lei in precedenza (per esempio un'esportazione da un sito di ricerca CT, salvata a mano), ciascuno con `hostname`, `common_name`, `name_value` e, facoltativamente, `first_seen` e `issuer`. Funziona solo per domini con una prova di proprietà valida (di meno di 30 giorni, creata con il token dell'incarico attuale), scarta qualsiasi nome host al di fuori del dominio verificato e scrive `assets/ct-portal-candidates.json` con stato `assessed` o `not_assessed`. Senza `--ct-export` o senza prova ogni dominio è `not_assessed`. I candidati sono piste che una persona esamina e aggiunge all'ambito deliberatamente; nulla li scansiona. Ottenere l'esportazione è l'individuazione CT manuale descritta in `external-exposure-and-ddos-resilience`.

## Limiti dichiarati

- Gli esecutori CLI predefiniti non sono stati validati su un account cloud reale. Le regole
  sono testate con risposte registrate dei provider.
- AWS richiede le variabili d'ambiente delle chiavi; un profilo o un accesso SSO da soli non
  superano il controllo delle credenziali.
- Google Cloud ed Entra ricevono solo una sonda di accesso. Per l'approfondimento usi i
  servizi di postura nativi (Security Command Center, Entra ID Protection) e
  `entra-m365-review`.
- I risultati hanno un limite massimo (200 rilievi di Security Hub, 100 rilievi di Inspector,
  500 risorse, 40 app web, 10 trail). I parchi di grandi dimensioni richiedono anche la
  console nativa.

## Salvaguardie

- Sempre in sola lettura. Non suggerisca mai un comando di scrittura per "dimostrare" un
  rilievo.
- Credenziali solo tramite i campi dell'interfaccia grafica o la sessione di terminale
  dell'utente, mai tramite questa chat; registri gli account toccati in `activity-log.md`.
- Rispetti la policy sui penetration test di ogni provider.
- Passi le regole aperte su Internet a `external-exposure-and-ddos-resilience`,
  l'approfondimento sulle identità a `entra-m365-review` e
  `non-human-identity-and-oauth-review`, assegni i punteggi con `risk-scoring` e riferisca
  l'avanzamento a `engagement-orchestrator`.

---

**Lingua.** Risponda nella lingua dell'utente. Comandi, opzioni, nomi di file e nomi delle
skill restano in inglese. Il file `SKILL.md` in inglese fa fede.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Ambito & incarico |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Ambito & incarico |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Livello di esecuzione & governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Livello di esecuzione |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Guardare dentro i propri computer (controlli con credenziali) |
| `help.cred.wizard.title` | Look inside your computers | Guardare dentro i propri computer |
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | Ambiente cloud / ibrido rilevato |
| `help.cloud.cloud.title` | Cloud accounts | Account cloud |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | Il mio ambiente include anche… (mostra manualmente se non rilevato automaticamente) |
| `help.cloud.manual.title` | My environment also includes... | Il mio ambiente include anche... |
| `js.cloud_authorize` | Authorize read-only discovery of {provider} | Autorizza il rilevamento in sola lettura di {provider} |
| `gui.btn_run` | Run Security Assessment | Avvia valutazione sicurezza |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
| `wiz.fw_title` | Frameworks in the report | Framework nel report |
| `help.frameworks.title` | Frameworks in the report | Framework nel report |
| `wiz.pack_title` | Findings pack for an auditor | Pacchetto dei rilievi per l'auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacchetto di evidenze per l'auditor |
<!-- labels:end -->
