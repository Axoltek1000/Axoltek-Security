<!-- translation: lang=it source=plugins/application-security/skills/cicd-and-iac-security-review/SKILL.md source-sha256=129b9f7eea06 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisione della sicurezza di pipeline CI/CD, IaC e ambienti di sviluppo

Gli attaccanti moderni prendono di mira le pipeline di ingegneria e le postazioni degli
sviluppatori perché una sola GitHub Action compromessa, l'avvelenamento di un file di stato
Terraform o un token `.kube/config` rubato concedono il pieno controllo amministrativo
dell'infrastruttura cloud di produzione.

**Prerequisiti:** `scope-and-authorization` superato e attività svolta secondo
`safety-ruleset`.

## Tier 1: audit autonomo in sola lettura di pipeline, IaC e postazioni

1. **Postura di workflow e pipeline CI/CD (OWASP CI/CD Top 10):**
   - Esamini le definizioni `.github/workflows/*.yml`, `.gitlab-ci.yml`,
     `azure-pipelines.yml` e `Jenkinsfile`.
   - Segnali i workflow `pull_request_target` che fanno il checkout di codice non attendibile
     da fork (`actions/checkout` con il ref head della PR) o passano input non attendibili
     direttamente nei blocchi shell `run:` (command injection).
   - Segnali le GitHub Actions di terze parti fissate a tag modificabili (`@main`, `@v3`)
     invece che a SHA di commit completi e immutabili di 40 caratteri.
   - Verifichi che i blocchi `permissions:` nei workflow impongano il privilegio minimo
     (`contents: read` per impostazione predefinita, invece di un `GITHUB_TOKEN` con
     scrittura su tutto).
   - Verifichi i runner self-hosted: segnali quelli persistenti condivisi tra repository
     pubblici e privati.
2. **Postura statica dell'Infrastructure-as-Code (IaC) (`trivy config` / `checkov` /
   `semgrep`):**
   - Scansioni manifest Terraform (`.tf`), Bicep, ARM, CloudFormation, Dockerfile e YAML di
     Kubernetes alla ricerca di bucket di archiviazione pubblici, policy IAM con carattere
     jolly, dischi non cifrati, network policy mancanti e container eseguiti come `root`
     (`privileged: true`).
   - Verifichi che i backend di stato Terraform (`terraform.tfstate`) siano conservati in un
     archivio remoto cifrato con blocco dello stato, mai inseriti in Git né leggibili dagli
     sviluppatori in generale.
3. **Igiene delle credenziali sugli endpoint degli sviluppatori:**
   - Verifichi la postura dell'ambiente di sviluppo locale (controllo dei metadati in sola
     lettura): individui credenziali in chiaro in `~/.aws/credentials`, `~/.azure/`,
     `~/.config/gcloud/`, `~/.kube/config`, `~/.npmrc`, `~/.pypirc`, file `.env` o chiavi
     private SSH non cifrate (`id_rsa`, `id_ed25519` senza passphrase).

## Tier 2: validazione delle pipeline approvata dall'operatore

Richiede l'approvazione esplicita dell'operatore in `approvals.json`:
1. **Verifica della protezione dei branch e del mascheramento dei segreti:**
   - Interrogare le impostazioni API del repository (token in sola lettura) per verificare
     revisioni obbligatorie delle pull request, commit firmati, controlli di stato e
     approvazioni di ambiente sui branch di distribuzione in produzione.

## Tier 3: verifica di telemetria e canary delle pipeline, fortemente limitata

Richiede l'approvazione congiunta di amministratore + CISO, la notifica al SOC e una finestra
di modifica:
1. **Verifica di segreti canary e honeytoken CI/CD:**
   - Attivare una lettura innocua di un token canary in un workflow di test isolato per
     verificare che gli allarmi SIEM/GitGuardian/Defender scattino entro lo SLA.

## Riferimenti ai framework

- **OWASP Top 10 CI/CD Security Risks:** CICD-SEC-1 (Insufficient Flow Control), CICD-SEC-2
  (Inadequate Identity & Access Management), CICD-SEC-4 (Poisoned Pipeline Execution - PPE),
  CICD-SEC-6 (Insufficient Credential Hygiene), CICD-SEC-8 (Ungoverned Usage of 3rd Party
  Services)
- **SLSA (Supply-chain Levels for Software Artifacts) v1.0 e NIST SSDF (SP 800-218)**
- **CIS Software Supply Chain Security Guide v1.0**

## Eseguirlo con Axoltek

**Tier:** Tier 1 per la lettura statica. Due parti sono automatizzate:
1. Lo scanner delle configurazioni degli agenti IA legge i repository alla ricerca di
   impostazioni rischiose di agenti ed editor (ad esempio `.claude/settings*.json`,
   configurazioni MCP, `.vscode/tasks.json`, `.github/copilot*`, file devcontainer e
   compose). Analizza solo i file e non esegue mai ciò che legge.
2. La modalità `config` di Trivy controlla Terraform, CloudFormation, Dockerfile, YAML di
   Kubernetes e Helm attraverso la protezione.

La revisione dei workflow (`pull_request_target`, azioni non fissate, `permissions:`),
Checkov, Semgrep e i controlli di protezione dei branch sono **solo metodologia**.
`T2-APPSEC-SCAN-01` riporta i risultati web di nuclei; non esamina le pipeline.
`T3-APPSEC-CANARY-01` pianifica solo un honeytoken in `deception/`. Resta `NOT_EXECUTED`
finché l'operatore non lo colloca e registra il risultato del SOC.

**Percorso nell'interfaccia grafica:** non esiste ancora una scheda per le scansioni dei
repository. La scansione delle configurazioni degli agenti viene eseguita durante una normale
valutazione ("Avvia valutazione sicurezza", `gui.btn_run`, help id `run.controls`) quando
`scope.json` elenca cartelle sotto `aiConfigScan.paths` o questo computer è in ambito. La
scansione legge le cartelle elencate in `aiConfigScan.paths`. Legge anche le configurazioni
degli agenti per utente di questo computer quando `aiConfigScan.userProfile` è `true` oppure,
se l'impostazione è omessa, ogni volta che questo computer è esso stesso in ambito. Imposti
`aiConfigScan.userProfile` a `false` per escluderle. Altrimenti usi la CLI.

**CLI** (eseguire Python dalla cartella `tools`):
- `python -m axoltek.aiconfig.scanner --engagement <engagement> --path <repo folder>`
  (ripetere `--path` per ogni repository; aggiungere `--user-profile` per leggere anche le
  configurazioni degli agenti per utente di questo computer).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <repo folder> -ToolArgs config -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (cartella elencata in `inScopePaths`).

**Dove finiscono i risultati:** `findings/ai-config-scan.json` per la scansione delle
configurazioni degli agenti (le credenziali in chiaro compaiono solo come nome della chiave e
una breve impronta); il JSON di Trivy in `evidence/defensive/trivy/`; il report in
`report/posture-report.html`. Dopo aver aggiunto evidenze, ricostruisca rilievi e report:
`tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` poi
`tools/build-report.ps1 -EngagementDir <engagement>`.

**Risultati degli strumenti eseguiti tramite la protezione (lacuna nota).** La protezione
salva il JSON di ogni strumento in `evidence/defensive/<tool>/`, ma
`tools/ConvertTo-Findings.ps1` attualmente legge il JSON degli strumenti solo dal livello
principale di `evidence/`, e solo quando il nome del file contiene il nome dello strumento
(ad esempio `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`,
`evidence/osv-scanner.json`, `evidence/testssl-host.json`). Finché non viene corretto, copi
il file di un livello più in alto, mantenendo il nome dello strumento nel nome del file, poi
ricostruisca rilievi e report. Lo dica all'utente; non lo nasconda. Copi, non sposti.
L'originale in `evidence/defensive/<tool>/` resta l'evidenza registrata nel manifesto. Annoti
la copia, con il suo SHA-256 (`Get-FileHash`), in `activity-log.md`.

**Come verificare:** apra `findings/ai-config-scan.json`. Ogni voce indica il percorso, il
problema e una breve riga di evidenza oscurata. Una cartella non elencata non è stata
scansionata e il log dell'esecuzione indica "not assessed". Lo comunichi invece di lasciar
intendere una copertura completa.

Per associare i rilievi a ISO 27001, SOC 2, PCI DSS o a una legge sulla privacy, usi
"Framework nel report" (`wiz.fw_title`, help id `frameworks`) nella scheda "04 · Deliverable
& hub dirigenziale" (`gui.card_deliverables`, help id `deliverables`). Per un auditor,
costruisca il "Pacchetto di evidenze per l'auditor" (`wiz.pack_title`, help id
`auditorpack`) oppure esegua
`python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1`
dalla cartella `tools`. La mappatura è un'indicazione; non la descriva mai come
certificazione o conformità.

---

**Lingua.** Risponda nella lingua dell'utente. Comandi, opzioni, nomi di file e nomi delle
skill restano in inglese. Il file `SKILL.md` in inglese fa fede.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Avvia valutazione sicurezza |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Avvia, Arresto di emergenza e Ricomincia da capo |
| `wiz.fw_title` | Frameworks in the report | Framework nel report |
| `help.frameworks.title` | Frameworks in the report | Framework nel report |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
| `wiz.pack_title` | Findings pack for an auditor | Pacchetto dei rilievi per l'auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacchetto di evidenze per l'auditor |
<!-- labels:end -->
