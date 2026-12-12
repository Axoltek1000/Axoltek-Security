<!-- translation: lang=it source=plugins/identity-assessment/skills/non-human-identity-and-oauth-review/SKILL.md source-sha256=8912c7cdb344 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisione della postura delle identità non umane (NHI) e del consenso OAuth

Nelle grandi aziende e in quelle di medie dimensioni, le identità non umane (account di
servizio, registrazioni di app Entra, ruoli AWS IAM, service account Kubernetes, token CI/CD e
integrazioni OAuth) superano i dipendenti umani da 10 a 50 volte. Poiché le NHI non possono
usare l'MFA interattiva e cambiano raramente le credenziali, sono il principale vettore di
persistenza ed escalation dei privilegi nelle violazioni cloud e ibride (come le campagne
Midnight Blizzard e Scattered Spider).

**Prerequisiti:** `scope-and-authorization` superato e attività svolta secondo
`safety-ruleset`.

## Tier 1: inventario autonomo in sola lettura di NHI e OAuth

1. **Concessioni di consenso alle app OAuth in Entra ID / M365 e Google Workspace:**
   - Enumeri tutte le applicazioni aziendali (`ServicePrincipal`) e le
     `OAuth2PermissionGrants`.
   - Segnali i permessi delegati o applicativi ad alto rischio concessi a editori non
     verificati o di terze parti: `Mail.ReadWrite`, `Mail.Send`, `Files.ReadWrite.All`,
     `Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory` e
     `AppRoleAssignment.ReadWrite.All`.
   - Confermi se il **consenso degli utenti** è disattivato o limitato agli editori verificati
     con un flusso di approvazione dell'amministratore (`CIS M365 5.1.5`).
2. **Igiene delle credenziali di service principal e registrazioni di app:**
   - Individui registrazioni di app e service principal con credenziali password attive
     (client secret) o certificati con scadenza oltre 365 giorni, oppure più segreti
     sovrapposti che non vengono mai cambiati.
   - Segnali qualsiasi service principal a cui sono assegnati ruoli di directory Tier-0
     (`Global Administrator`, `Application Administrator`, `Cloud Application
     Administrator`, `Privileged Role Administrator`).
3. **Account di servizio di AD locale:**
   - Individui gli account utente interattivi usati come account di servizio
     (`servicePrincipalName` compilato + `DONT_EXPIRE_PASSWORD`). Raccomandi la migrazione a
     **Group Managed Service Accounts (gMSA)** o **Delegated Managed Service Accounts
     (dMSA)**.
4. **Federazione delle identità dei carichi di lavoro cloud (AWS / Azure / GCP):**
   - Verifichi le chiavi di accesso statiche degli utenti IAM (`AKIA...`), le chiavi JSON dei
     service account GCP e le chiavi degli account di archiviazione Azure. Raccomandi di
     sostituire i segreti statici con la **OIDC Workload Identity Federation** a breve durata
     per GitHub Actions, GitLab CI e pod AKS/EKS/GKE.

## Tier 2: validazione di token e ambiti approvata dall'operatore

Richiede l'approvazione esplicita dell'operatore in `approvals.json`:
1. **Verifica delle NHI inattive e con privilegi eccessivi:**
   - Correli i log di accesso e attività (accessi dei service principal Entra, AWS IAM Access
     Advisor, GCP Policy Analyzer) con i permessi concessi per individuare concessioni ad alto
     privilegio inutilizzate e pronte per la revoca.

## Tier 3: verifica del rilevamento delle minacce alle identità (ITDR), fortemente limitata

Richiede l'approvazione congiunta di amministratore + CISO, la notifica al SOC e una finestra
di modifica:
1. **Verifica degli allarmi su consenso OAuth e riutilizzo di token:**
   - Registrare un'applicazione di test innocua in un tenant non di produzione/canary oppure
     simulare una richiesta di token anomala di un service principal da un ASN inatteso, per
     verificare che Microsoft Defender for Cloud Apps / il SIEM generi subito un allarme di
     gravità elevata (`MITRE T1528`, `T1098.001`).

## Riferimenti ai framework

- **MITRE ATT&CK:** `T1528` (Steal Application Access Token), `T1550.001` (Use Alternate
  Authentication Material: Application Access Token), `T1098.001` (Additional Cloud
  Credentials)
- **OWASP Non-Human Identities Top 10 (2025):** NHI1 (Improper Offboarding), NHI2 (Secret
  Leakage), NHI3 (Vulnerable Third-Party NHI), NHI5 (Overprivileged NHI)
- **CIS Controls v8 e CISA SCuBA:** Control 5.2, 5.3, 6.8; CISA MS.AAD.5.1v1

## Eseguirlo con Axoltek

Sia onesto con l'utente sulla copertura. Oggi Axoltek automatizza solo la parte locale di
questa revisione. **Service principal, registrazioni di app, client secret, concessioni di
consenso OAuth, Google Workspace, chiavi di accesso cloud e federazione dei carichi di
lavoro sono solo metodologia**: li esamini a mano con strumenti in sola lettura e registri
Lei stesso i rilievi.

**Cosa è automatizzato.**

- **Tier 1, sola lettura:** la fase 3b di ogni esecuzione completa
  (`tools/Invoke-ExpandedDiscovery.ps1`, modulo 2) conta gli account utente con SPN (account
  di servizio che dovrebbero diventare gMSA o dMSA) e conta i gMSA. Richiede che il PC della
  valutazione sia aggiunto al dominio e che il dominio sia elencato in
  `engagement/scope.json` sotto `identityScope.adDomains`. Vedere `active-directory-review`.
- **Tier 2, `T2-NHI-OAUTH-01`:** riutilizza quelle evidenze della directory. Non invia nulla
  di nuovo. `GAP_CONFIRMED` significa che esistono account utente con SPN;
  `CONTROL_VERIFIED` significa che non ne sono stati trovati **solo per quel controllo**. Il
  suo riepilogo dichiara che service principal e concessioni di consenso OAuth non sono stati
  valutati; lo ripeta nel report.
- **Tier 3, `T3-NHI-CANARY-01`:** solo un piano, registrato come `NOT_EXECUTED`; non viene
  inviato nulla. L'operatore esegue l'accesso canary con l'identità del carico di lavoro in
  una finestra di modifica approvata, poi registra cosa ha fatto il SIEM (vedere la CLI qui
  sotto).
- **Segreti nel codice e nella configurazione:** vedere `secrets-and-exposure-scanning` per
  chiavi e client secret trapelati nei repository.

**I segreti restano fuori dalla chat.** Non chieda mai all'utente di digitare nella chat un
client secret, una chiave di accesso, un token o una password e non ne metta mai uno su una
riga di comando. Registri solo l'ID, il titolare e la data di scadenza di un segreto,
mascherati secondo `safety-ruleset`.

**Percorso nell'interfaccia grafica** (`python tools/gui_server.py`, oppure `easy-gui.bat` /
`easy-gui.sh`):

1. Scheda `gui.card_scope` ("01 · Ambito & incarico", help `scope`): configuri e autorizzi
   l'incarico (`gui.btn_apply_auth`, help `scope.authorize`).
2. Scheda `gui.card_tier` ("02 · Livello di esecuzione & governance", help `tier`): scelga il
   Tier 2 e, in `gui.legend_t2` (help `tier.tasks`), spunti `T2-NHI-OAUTH-01`. Per il Tier 3,
   la doppia approvazione si trova in `gui.tier3_heading` (help `tier.tier3`), dove si può
   spuntare `T3-NHI-CANARY-01`.
3. Prema `gui.btn_run` ("Avvia valutazione sicurezza") e legga la scheda
   `gui.card_deliverables` (help `deliverables`).

**CLI** (dalla radice del repository):

```
# Tier 2 run with the approved NHI task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-NHI-OAUTH-01"

# After the operator ran the Tier-3 canary by hand: record the SIEM result
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemAlertId "<SIEM case ID>" -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
#   ...or, if no alert fired:
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemNoAlert -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
```

I moduli Python si eseguono dalla cartella `tools` (non sono installati come pacchetto),
quindi la cartella dell'incarico è un livello più in alto:

```
cd tools

# Re-render the report with framework views
python -m axoltek.report.cli render ../engagement --frameworks CIS-Controls-v8,ISO-27001-2022
```

L'attestazione viene rifiutata se l'attività Tier-3 non è stata eseguita prima, e
un'attestazione esistente non viene mai sovrascritta in silenzio.

**Dove finiscono i risultati** (nella cartella dell'incarico):

| File | Cosa contiene |
|---|---|
| `assets/ad-identity-posture.json` | Account utente con SPN e numero di gMSA |
| `assets/tier23-validation-results.json` | Esiti e attestazioni di `T2-NHI-OAUTH-01` e `T3-NHI-CANARY-01` |
| `findings/F-*.md` | "Gli account di servizio usano account utente con SPN invece di gMSA" e rilievi correlati sulle identità |
| `report/posture-report.html` | Il report |

**Confermato o potenziale.** Un SPN su un account utente è un fatto confermato; se la sua
password sia debole non è noto, a meno che un test approvato non lo abbia dimostrato.
`TELEMETRY_VERIFIED` deriva solo da un'attestazione dell'operatore, mai da una sonda da sola.

**Framework ed evidenze.** Scelga i framework in `wiz.fw_title` ("Framework nel report", help
`frameworks`) e costruisca il pacchetto da consegnare all'auditor in `wiz.pack_title`
("Pacchetto di evidenze per l'auditor", help `auditorpack`) oppure, dalla cartella `tools`,
con `python -m axoltek.report.cli auditor-pack ../engagement`.

**Come verificare il risultato.** In `assets/tier23-validation-results.json`, cerchi
`T2-NHI-OAUTH-01`. Se l'esito è `NOT_EXECUTED`, la directory non è stata letta: corregga
`identityScope.adDomains` ed esegua di nuovo. Si assicuri che il report dica chiaramente
quali aree NHI sono state esaminate a mano e quali non sono state esaminate affatto.

---

**Lingua.** Risponda nella lingua dell'utente. Comandi, opzioni, nomi di file e nomi delle
skill restano in inglese. Il file `SKILL.md` in inglese fa fede.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Ambito & incarico |
| `gui.btn_apply_auth` | Apply Authorization | Applica autorizzazione |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Livello di esecuzione & governance |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Attività Tier-2 che approvi (nessuna è approvata per impostazione predefinita) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Governance a doppia approvazione Tier-3 & registro di audit |
| `gui.btn_run` | Run Security Assessment | Avvia valutazione sicurezza |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `wiz.fw_title` | Frameworks in the report | Framework nel report |
| `wiz.pack_title` | Findings pack for an auditor | Pacchetto dei rilievi per l'auditor |
<!-- labels:end -->
