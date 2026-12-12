<!-- translation: lang=it source=plugins/cloud-assessment/skills/cloud-posture-review/SKILL.md source-sha256=abddcf3f1576 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisione della postura cloud

La maggior parte delle violazioni cloud deriva dalla configurazione, non da un exploit
ingegnoso: un bucket aperto, un ruolo troppo permissivo, un database pubblico, i log
disattivati. Questa skill esamina il *piano di controllo e la configurazione* delle
sottoscrizioni/account/progetti dell'ente per trovare queste lacune prima che lo faccia
qualcun altro. È una revisione di benchmark in sola lettura, non un attacco.

**Prerequisiti:** ambito superato, account/sottoscrizioni/progetti in ambito elencati in
`engagement/scope.md` e attività svolta secondo `safety-ruleset`. La revisione in sola
lettura di configurazione/API tramite un ruolo di audit a privilegi minimi (ad es. AWS
`SecurityAudit`/`ViewOnlyAccess`, Azure `Reader`/`Security Reader`, GCP `roles/viewer` +
`securityReviewer`) è Tier 1 e autonoma. Qualsiasi modifica a una risorsa, o lo sfruttamento
di un rilievo, è Tier 2 (approvazione umana). DoS, azioni distruttive ed esfiltrazione di
dati sono Vietati a ogni tier. Segua la policy sui penetration test del provider: AWS, Azure
e GCP pubblicano ciascuno regole per i test e alcuni test richiedono una notifica preventiva;
la revisione passiva della configurazione in genere no, ma verifichi prima di qualsiasi
passaggio attivo.

## Esaminare il piano di controllo

1. **Identità e accessi (privilegio minimo).** Enumeri IAM/RBAC: ruoli troppo permissivi,
   azioni/risorse con carattere jolly (`*`), chiavi di accesso inutilizzate o di lunga
   durata, principal obsoleti, fiducia tra account e percorsi di escalation dei privilegi.
   Confermi l'MFA su root/account di emergenza e su tutte le identità privilegiate; segnali
   gli amministratori permanenti che dovrebbero essere just-in-time.
2. **Esposizione pubblica.** Archiviazione aperta (bucket S3 pubblici / container blob Azure
   / bucket GCS), snapshot di dischi/AMI/immagini pubblici, security group / NSG / regole di
   firewall aperti a `0.0.0.0/0` e database o porte di gestione raggiungibili da Internet.
3. **Cifratura e gestione delle chiavi.** Cifratura a riposo di archiviazione/volumi/database
   e in transito; chiavi gestite dal cliente o dal provider, rotazione delle chiavi e policy di
   accesso al vault (KMS / Key Vault / Cloud KMS).
4. **Logging e monitoraggio.** CloudTrail / Azure Monitor + Activity Log / Cloud Logging
   attivi su tutti gli account e le regioni, integrità/conservazione dei log e che i rilievi
   compaiano nel servizio di postura nativo.
5. **Segmentazione di rete.** Progettazione di VPC/VNet, isolamento di subnet/livelli,
   peering e percorsi in uscita, e se i carichi di lavoro sensibili sono segmentati in modo
   adeguato.
6. **Segreti e metadati.** Segreti incorporati in user-data/metadati delle istanze, launch
   template, configurazione dell'ambiente o IaC; postura del servizio di metadati delle
   istanze (ad es. IMDSv2 imposto).

## Strumenti (eseguiti dal team, in sola lettura, a titolo illustrativo)

Strumenti di audit multi-cloud come ScoutSuite o Prowler, e servizi di postura nativi del
cloud (AWS Security Hub, Microsoft Defender for Cloud, GCP Security Command Center),
eseguiti con il ruolo di audit. Associ i risultati al benchmark CIS cloud pertinente
(AWS/Azure/GCP Foundations) per misurare gli scostamenti. Registri strumento + versione +
versione del benchmark per il report. Tutto questo è in sola lettura (Tier 1).

## Registrare i rilievi

Scriva ciascuno in `engagement/findings/` nello schema di `risk-scoring`: cosa, dove
(identificativi mascherati di account/risorse), evidenze (chiamata API o percorso nella
console + quale controllo del benchmark non è stato superato), impatto sul business, rimedio
(modifica di configurazione specifica) e riferimenti ai framework: ID dei controlli del
benchmark CIS cloud più CIS Controls v8 3 (Data Protection), 4 (Secure Configuration), 5
(Account Management), 6 (Access Control); indicazioni NZISM sulla sicurezza cloud; NZ PSR;
NIST CSF 2.0. Elimini i duplicati per causa principale (una sola protezione configurata male
su 40 risorse è un unico rilievo con un numero di risorse interessate). Segni i risultati non
verificati come `candidate` (plausibili) finché non sono confermati.

## Salvaguardie

- Sola lettura come impostazione predefinita. Non modifichi, disattivi o elimini mai una
  risorsa per dimostrare un rilievo: si fermi per l'approvazione Tier 2 e preferisca prove in
  sola lettura.
- Rispetti la policy sui penetration test del provider e invii le notifiche dove richiesto;
  una revisione passiva non è una scusa per saltarle.
- Non estragga né copi mai dati reali da archiviazione/database per dimostrare
  un'esposizione (Vietato); descriva invece l'esposizione a partire dalla configurazione.
- Tratti le credenziali del ruolo di audit secondo `safety-ruleset` e non le incolli mai da
  nessuna parte. Registri ogni account/progetto toccato in `activity-log.md`.
- Passi le esposizioni su Internet a `external-exposure-and-ddos-resilience`, prenda
  l'approfondimento sulle identità da `identity-assessment`, ricavi l'ambito da
  `asset-discovery`, assegni i punteggi tramite `risk-scoring` e riferisca l'avanzamento a
  `engagement-orchestrator`.

## Eseguirlo con Axoltek

Axoltek automatizza la parte di raccolta in sola lettura di questa revisione per **AWS** e
**Microsoft Azure**, più una sonda di accesso di base per **Entra ID** e **Google Cloud**.
La descrizione dettagliata dei collettori (cosa legge ciascuno, i suoi limiti e come
risolvere i problemi) si trova nella skill `cloud-control-plane-collection`. I passaggi
di giudizio descritti sopra (progettazione del privilegio minimo, segmentazione, mappatura sul
benchmark, eliminazione dei duplicati per causa principale) restano a Lei.

**Tier.** La raccolta cloud è un controllo con credenziali **Tier 2**, anche se legge
soltanto. Viene eseguita solo quando sono vere tutte queste condizioni: l'esecuzione è Tier
2 o superiore, il provider è spuntato come autorizzato in `scope.json`
(`credentialedScope.cloudTenants`) ed è presente una credenziale in sola lettura per quel
provider per questa esecuzione. Se ne manca anche una sola, quel provider viene saltato e il
motivo viene registrato. Non modifica mai una risorsa cloud.

**Credenziali.** Non chieda mai all'utente di digitare o incollare in questa chat una chiave
cloud, un client secret o una password e non ne metta mai uno su una riga di comando, in uno
script o in un file del repository. L'utente lo inserisce nei campi dell'interfaccia grafica
(o nella propria sessione di terminale come variabili d'ambiente standard del provider).
Viene usato solo per quell'esecuzione e poi cancellato. Chieda all'utente di creare
un'identità dedicata in sola lettura: AWS `SecurityAudit` + `ViewOnlyAccess`; Azure `Reader`
+ `Security Reader` ed Entra `Global Reader`; GCP `Security Reviewer` + `Cloud Asset Viewer`.

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS).

1. In **01 · Ambito & incarico** (`gui.card_scope`, help id `scope`) scelga o crei
   l'incarico.
2. In **02 · Livello di esecuzione & governance** (`gui.card_tier`, help id `tier`) scelga il
   Tier 2.
3. In **Guardare dentro i propri computer (controlli con credenziali)** (`wiz.cw_title`, help
   id `cred.wizard`) trovi **Ambiente cloud / ibrido rilevato** (`gui.env_cloud_detected`,
   help id `cloud.cloud`). Se il Suo cloud non è stato rilevato, apra **Il mio ambiente
   include anche…** (`gui.env_more_summary`, help id `cloud.manual`) e spunti **AWS**,
   **Microsoft Entra / Azure** o **Google Cloud**.
4. Spunti **Autorizza il rilevamento in sola lettura di {provider}** (`js.cloud_authorize`) e
   compili i campi delle credenziali in sola lettura che compaiono.
5. Prema **Avvia valutazione sicurezza** (`gui.btn_run`).
6. Legga i risultati in **04 · Deliverable & hub dirigenziale** (`gui.card_deliverables`,
   help id `deliverables`). Usi **Framework nel report** (`wiz.fw_title`, help id
   `frameworks`) per associare i rilievi cloud a ISO 27001:2022, SOC 2, PCI DSS v4.0.1, NIST
   CSF 2.0 o NZISM, e **Pacchetto di evidenze per l'auditor** (`wiz.pack_title`, help id
   `auditorpack`) per consegnare le evidenze a un auditor.

**CLI.** Eseguire dalla cartella `tools` del repository.

| Attività | Comando |
|---|---|
| Esecuzione guidata completa con raccolta cloud | `./easy-run.ps1 -Tier 2` (credenziali come variabili d'ambiente nella propria sessione) |
| Solo raccolta cloud, su un incarico esistente | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| Marcatura demo (uso per sviluppatori; accede comunque al cloud reale con credenziali reali, e i risultati F-CPOST marcati vengono esclusi dai report reali) | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| Registrare che un account cloud è Suo | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| Ricostruire il report | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` |
| Costruire il pacchetto di evidenze per l'auditor | `python -m axoltek.report.cli auditor-pack <engagement>` |

Per la CLI, aggiunga prima il tenant a `scope.json`, ad esempio
`"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}`.

Non esiste una modalità offline con dati di esempio per i collettori cloud; `--demo-mode` non
ferma le chiamate API reali. Per il registro di proprietà, la cartella dell'incarico viene
presa da `--scope`; il prefisso del provider in `--cloud-target` deve essere `aws`, `azure` o
`gcp` (usi `azure` con il tenant ID per un tenant Entra), `--recorded-by` non deve essere
vuoto e il comando dovrebbe stampare `PASS`.

**Dove finiscono i risultati** (nella cartella dell'incarico):

- `findings/F-CLOUD-NN.md`: elementi di base sulle identità AWS dal riepilogo dell'account
  (MFA dell'account root, chiavi di accesso root, utenti IAM senza MFA). Per Entra e Google
  Cloud la sonda predefinita conferma solo che l'accesso in sola lettura funziona; da sola non
  produce rilievi (per l'approfondimento su Entra usi `entra-m365-review`).
- `findings/F-CPOST-NN.md`: postura del piano di controllo (Security Hub, Inspector, Config,
  Defender for Cloud, Resource Graph, security group / NSG aperti su Internet, credenziali di
  pubblicazione Kudu/FTP, accesso con chiave condivisa allo storage, `iam:PassRole` senza
  condizione sul servizio, chiavi di accesso vecchie).
- `assets/cloud-tenant-posture.json`: conteggi per provider ed eventuali errori di raccolta.
- `assets/inventory.json`: risorse cloud unite all'elenco degli asset.
- `findings/telemetry-prereqs.json`: se CloudTrail e le impostazioni di diagnostica Azure
  sono attivi (superato, non superato o non valutato).
- `report/`: il report generato e, se costruito, `report/auditor-evidence-pack.zip`.

**Come verificare.** Il log dell'esecuzione stampa una riga per fase, ad esempio
`cloud control-plane posture: N finding(s), M asset(s) (...)`. Apra
`assets/cloud-tenant-posture.json`: una voce `errors` per un provider significa che quella
parte non è stata valutata (CLI mancante, accesso non riuscito o timeout), il che non equivale
a "nessun problema". Lo dica nel report. I rilievi cloud vengono scritti con stato
`candidate` e confidenza `confirmed (credentialed read-only)`: l'API del provider ha riportato
la condizione, ma una persona la conferma comunque nella selezione prima che conti come
rilievo confermato. Anche tutto ciò che viene dedotto resta `candidate`. I risultati marcati
come sintetici da `--demo-mode` (solo rilievi F-CPOST e asset, non F-CLOUD) vengono esclusi
dai report reali, anche se provengono dall'account cloud reale.

**Limiti dichiarati.** Gli esecutori CLI predefiniti non sono stati testati su un account
cloud reale; le regole sono testate con risposte registrate dei provider. Il controllo AWS
richiede le variabili d'ambiente delle chiavi (un profilo o un accesso SSO da soli non
superano il controllo delle credenziali). I comandi Azure usano la sessione già aperta della
CLI `az`, quindi effettui prima l'accesso di `az` con l'identità in sola lettura. Google Cloud
riceve solo una sonda di base sul progetto (ancora nessun collettore approfondito), quindi
esamini GCP con il suo Security Command Center nativo. I risultati hanno un limite massimo
(ad esempio 200 rilievi di Security Hub, 500 risorse), quindi i parchi molto grandi
richiedono anche il servizio di postura nativo.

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
