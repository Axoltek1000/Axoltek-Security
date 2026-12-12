<!-- translation: lang=it source=plugins/application-security/skills/container-and-kubernetes-security/SKILL.md source-sha256=e747d3bd4405 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Sicurezza di container e Kubernetes

La revisione della postura cloud si ferma al piano di controllo; il livello di container e
Kubernetes è dove i carichi di lavoro dell'ente vengono davvero eseguiti, e cede a modo suo:
un pod privilegiato, un ruolo RBAC con carattere jolly, una rete dei pod piatta, un segreto
incorporato in un'immagine. Questa skill esamina immagini e cluster di proprietà
rispetto a benchmark riconosciuti, così queste lacune di runtime emergono prima che un
attaccante le sfrutti per spostarsi. È una revisione in sola lettura, non un attacco al
cluster.

**Prerequisiti:** ambito superato, registri/cluster/namespace in ambito elencati in
`engagement/scope.md` e attività svolta secondo `safety-ruleset`. La revisione in sola
lettura tramite un account di audit a privilegi minimi (scansione delle immagini, `get`/`list`
degli oggetti del cluster, controlli di benchmark) è Tier 1 e autonoma. Distribuire un carico
di lavoro di test, modificare una risorsa o sfruttare una configurazione errata è Tier 2
(approvazione umana). DoS, azioni distruttive ed esfiltrazione di dati sono Vietati a ogni
tier.

## Esaminare le immagini

1. **Vulnerabilità e configurazioni errate.** Scansioni le immagini alla ricerca di CVE di
   sistema operativo/librerie e di cattive pratiche: esecuzione come root, digest non
   fissati, immagini di base sovradimensionate, segreti incorporati. Passi l'analisi
   approfondita delle dipendenze a `software-supply-chain-review`.
2. **IaC.** Esamini Dockerfile, manifest Kubernetes e chart Helm come codice:
   `securityContext` a privilegi minimi, capability rimosse, file system root in sola
   lettura, limiti di risorse.

## Esaminare il cluster

1. **Privilegio minimo RBAC.** Enumeri ruoli/binding alla ricerca di verbi o risorse con
   carattere jolly, proliferazione di `cluster-admin` e service account con più permessi del
   necessario.
2. **Postura pericolosa dei pod.** Segnali container `privileged`, `hostPath`,
   `hostNetwork`/`hostPID` e allow-privilege-escalation; li imponga tramite Pod Security
   Standards / controllo di ammissione.
3. **Network policy.** Confermi un rifiuto predefinito tra namespace invece di una rete dei
   pod piatta e completamente raggiungibile.
4. **Segreti e controllo di ammissione.** Verifichi come i segreti vengono conservati e
   montati (gestore di segreti esterno o semplici Kubernetes Secrets), la cifratura di etcd e
   che un controller di ammissione (ad es. OPA/Gatekeeper, Kyverno) imponga le policy.

## Strumenti (eseguiti dal team, in sola lettura, a titolo illustrativo)

Trivy (scansione di immagini, IaC, Kubernetes, KBOM e segreti; sostituisce kube-hunter,
deprecato), kube-bench (controlli del CIS Kubernetes Benchmark) e Falco (rilevamento a
runtime, in funzione di monitoraggio). Registri strumento + versione + versione del
benchmark. Valuti rispetto ai CIS Kubernetes e CIS Docker Benchmark e alla NSA/CISA
Kubernetes Hardening Guide.

## Registrare i rilievi

Scriva ciascuno in `engagement/findings/` nello schema di `risk-scoring`: cosa, dove
(cluster/namespace/immagine mascherati), evidenze (percorso del manifest o lettura
`kubectl`/API + quale controllo del benchmark non è stato superato), impatto sul business,
rimedio (modifica specifica di manifest, RBAC o policy) e riferimenti ai framework: ID dei
controlli dei CIS Kubernetes/Docker Benchmark, NSA/CISA Kubernetes Hardening Guide, CIS
Controls v8 (4 Secure Configuration, 6 Access Control), NZISM, NIST CSF 2.0. Elimini i
duplicati per causa principale (un'immagine di base difettosa su 30 pod è un unico rilievo
con un numero di pod interessati); segni i risultati non verificati come `candidate`
(plausibili) finché non sono confermati.

## Salvaguardie

- Sola lettura come impostazione predefinita: non distribuisca mai un pod di prova, non
  modifichi l'RBAC e non sfrutti una configurazione errata per dimostrare l'impatto; si fermi
  per il Tier 2 e preferisca prove in sola lettura.
- Non copi mai dati reali da un container o da un volume per dimostrare un'esposizione
  (Vietato); la descriva a partire dalla configurazione.
- Mascheri qualsiasi segreto trovato e lo passi a `secrets-and-exposure-scanning`. Tratti le
  credenziali di audit secondo `safety-ruleset` e non le incolli mai.
- Registri ogni cluster/registro toccato in `activity-log.md`. Colleghi
  `cloud-posture-review` per il piano di controllo cloud circostante, assegni i punteggi
  tramite `risk-scoring`, riferisca a `engagement-orchestrator` e installi gli strumenti
  tramite `tool-installer`.

## Eseguirlo con Axoltek

**Tier:** la scansione con Trivy di immagini e cartelle IaC in ambito è Tier 1 attraverso la
protezione. `T2-K8S-BENCH-01` è un'attività Tier 2, ma non esegue ancora un benchmark: annota
solo se kubescape o Trivy sono installati e registra `TOOL_MISSING` o `NOT_EXECUTED`, mai un
superamento o un fallimento. kube-bench, le scansioni del cluster con kubescape, la revisione
RBAC e Falco sono per ora **solo metodologia**. `T3-K8S-CANARY-01` (Tier 3) non ha una sonda
automatica: l'operatore esegue il test approvato e registra il risultato del SOC.

**Percorso nell'interfaccia grafica:** per il record Tier 2: nella scheda "02 · Livello di
esecuzione & governance" (chiave dell'etichetta `gui.card_tier`, help id `tier`) scelga
"Validazione attiva controllata" (`gui.tier2_desc`), poi in "Attività Tier-2 che approvi
(nessuna è approvata per impostazione predefinita)" (`gui.legend_t2`, help id `tier.tasks`)
spunti `T2-K8S-BENCH-01`. Prema "Avvia valutazione sicurezza" (`gui.btn_run`, help id
`run.controls`). Le scansioni di immagini e IaC non hanno ancora una scheda; usi la CLI qui
sotto.

**CLI:**
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <image reference> -ToolArgs image -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (prima elencare l'immagine in `inScopeImages` di `scope.json`).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <manifests folder> -ToolArgs config -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  per Dockerfile, YAML di Kubernetes e chart Helm (cartella elencata in `inScopePaths`).
- Tier 2: `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-K8S-BENCH-01"`.

**Dove finiscono i risultati:** il JSON di Trivy in `evidence/defensive/trivy/`; i record
Tier 2/3 in `assets/tier23-validation-results.json`; i rilievi in `findings/`; il report in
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

**Come verificare:** i rilievi di Trivy mostrano l'immagine o il file e l'ID del controllo.
Un risultato `NOT_EXECUTED` o `TOOL_MISSING` per `T2-K8S-BENCH-01` significa che il cluster
**non è stato valutato**. Lo dica chiaramente e non riporti il cluster come irrobustito.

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
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Livello di esecuzione & governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Livello di esecuzione |
| `gui.tier2_desc` | Controlled Active Validation | Validazione attiva controllata |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Attività Tier-2 che approvi (nessuna è approvata per impostazione predefinita) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Approvazione delle attività Tier 2 / Tier 3 |
| `gui.btn_run` | Run Security Assessment | Avvia valutazione sicurezza |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Avvia, Arresto di emergenza e Ricomincia da capo |
| `wiz.fw_title` | Frameworks in the report | Framework nel report |
| `help.frameworks.title` | Frameworks in the report | Framework nel report |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
| `wiz.pack_title` | Findings pack for an auditor | Pacchetto dei rilievi per l'auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacchetto di evidenze per l'auditor |
<!-- labels:end -->
