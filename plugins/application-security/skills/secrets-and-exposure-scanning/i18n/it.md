<!-- translation: lang=it source=plugins/application-security/skills/secrets-and-exposure-scanning/SKILL.md source-sha256=fc4147f7ca04 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Scansione di segreti ed esposizioni

Una sola chiave AWS o password di database inserita nel codice può vanificare ogni altro
controllo. I segreti finiscono nella cronologia git, in file di configurazione dimenticati,
nei log della CI e nei livelli dei container, e restano lì a lungo dopo che il file visibile è
stato "corretto". Questa skill passa al setaccio i repository e gli archivi dell'ente per
trovarli, così da poterli sostituire prima che qualcun altro li usi.

**Prerequisiti:** ambito superato, repository/condivisioni/registri/sistemi CI in ambito
elencati in `engagement/scope.md` e attività svolta secondo `safety-ruleset`. La scansione di
codice, condivisioni e immagini di proprietà è Tier 1 e autonoma. Validare che una
credenziale scoperta sia attiva (effettuando una chiamata autenticata con essa) è Tier 2
(approvazione umana). Usare una credenziale scoperta per accedere a dati o spostarli oltre
una verifica minima di attività è Vietato a ogni tier.

## Scansionare le fonti

1. **Scansionare la cronologia, non solo HEAD.** Un segreto rimosso dal file attuale è ancora
   nella cronologia git e resta valido finché non viene sostituito. Scansioni l'intera
   cronologia e tutti i branch. Copra condivisioni di file, repository di configurazione,
   IaC, variabili e log della CI/CD e immagini dei container.
2. **Preferire i risultati verificati a quelli basati su pattern.** I riscontri basati su
   entropia ed espressioni regolari sono rumorosi. Preferisca strumenti che verificano se un
   segreto è attivo, così da mettere l'esposizione reale davanti a valori scaduti o di
   esempio.
3. **Classificare per raggio d'impatto.** Una chiave cloud di produzione, un account di
   servizio di dominio o una chiave di firma valgono più di un vecchio token di sviluppo.
   Annoti a cosa dà accesso il segreto e se è ancora valido.

## Strumenti (eseguiti dal team, a titolo illustrativo)

TruffleHog (scansiona la cronologia e verifica le credenziali attive presso i provider),
Gitleaks (rilevamento rapido per pattern + entropia su tutta la cronologia) e Trivy in
modalità segreti (repository, file system e immagini dei container). Registri strumento +
versione + data delle regole. Passi i rilievi sulle immagini a
`container-and-kubernetes-security`.

## Gestire i segreti scoperti

Secondo `safety-ruleset`: mascheri ogni segreto in note e report (ad es. `AKIA****`, solo le
ultime quattro cifre), non incolli mai un segreto completo da nessuna parte e dimostri un
rilievo con posizione e tipo invece che con il valore. Confermare che un segreto è attivo è
Tier 2 e deve essere minimo: una sola chiamata autenticata di metadati/identità, niente di
più. Segnali immediatamente al responsabile dell'incarico qualsiasi chiave di produzione
attiva e valida per una sostituzione fuori banda; non aspetti il report.

## Registrare i rilievi

Scriva ciascuno in `engagement/findings/` nello schema di `risk-scoring`: cosa (tipo di
segreto, mascherato), dove (repository + percorso + commit, oppure condivisione/immagine),
evidenze (nome del rilevatore, verificato/non verificato, corrispondenza mascherata), impatto
sul business (cosa sblocca), rimedio (prima sostituire la credenziale, poi ripulire la
cronologia e spostarla in un gestore di segreti) e riferimenti ai framework: CIS Controls v8
(3 Data Protection, 5 Account Management, 6 Access Control), gestione di chiavi/credenziali
NZISM, NIST CSF 2.0 Protect. Elimini i duplicati per causa principale; una chiave sostituita
è chiusa solo quando è stata invalidata.

## Salvaguardie

- La correzione è la sostituzione, non la cancellazione: rimuovere il file lascia intatti la
  cronologia e l'accesso attivo.
- Non conservi, incolli o trasmetta mai un segreto attivo in chiaro; lo mascheri in ogni
  artefatto. La verifica di attività è Tier 2; tutto ciò che va oltre è Vietato.
- Registri ogni fonte scansionata in `activity-log.md`. Ricavi l'ambito da
  `asset-discovery`, assegni i punteggi tramite `risk-scoring`, riferisca a
  `engagement-orchestrator` e installi gli strumenti tramite `tool-installer`.

## Eseguirlo con Axoltek

**Tier:** la scansione di cartelle e repository in ambito con gitleaks, trufflehog o Trivy
(modalità segreti) è Tier 1 attraverso la protezione. La protezione disattiva la verifica dei
segreti attivi aggiungendo `--no-verification` a trufflehog. Verificare se un segreto trovato
è ancora attivo richiede tutte e tre le condizioni: Tier 2,
`liveSecretVerification.enabled = true` in `scope.json` e un'approvazione legata al comando
esatto. Non chieda mai all'utente di digitare o condividere un segreto o una password in
questa chat. Riporti solo il valore mascherato e il punto in cui è stato trovato.

**Percorso nell'interfaccia grafica:** non esiste ancora una scheda dell'interfaccia grafica
per la scansione dei segreti. L'interfaccia grafica esegue solo la normale valutazione
("Avvia valutazione sicurezza", `gui.btn_run`, help id `run.controls`). Usi la CLI qui sotto
e dica chiaramente all'utente che per ora questa parte è solo da riga di comando.

**CLI:** elenchi le cartelle che può scansionare in `scope.json` sotto `inScopePaths` (solo
percorsi locali; URL e condivisioni di rete vengono rifiutati). Poi esegua tramite la
protezione:
- `tools/runner/Invoke-SafeScan.ps1 -Tool gitleaks -Target <repo folder> -ToolArgs git -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (la protezione aggiunge `--redact` e l'output JSON).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trufflehog -Target <repo folder> -ToolArgs git -OutputFile <engagement>/evidence/trufflehog-<name>.jsonl -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (trufflehog scrive righe JSON sulla console, quindi `-OutputFile` le colloca dove le legge
  il passaggio dei rilievi; la protezione svuota i campi segreti `Raw` e `RawV2`).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <folder> -ToolArgs fs -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  per i file, oppure `-ToolArgs image` con un'immagine elencata in `inScopeImages`.

**Dove finiscono i risultati:** il JSON di gitleaks e Trivy in `evidence/defensive/<tool>/`;
il file di trufflehog dove punta `-OutputFile`; ogni esecuzione viene registrata in
`activity-log.md` e nel manifesto concatenato con hash `evidence/evidence-manifest.jsonl`. I
rilievi registrano solo la regola o il rilevatore, il file e la riga. Il valore del segreto
non viene mai salvato. Dopo aver aggiunto evidenze, ricostruisca rilievi e report:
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

**Come verificare:** ogni rilievo su un segreto indica lo strumento, la regola e la
posizione, e dice se lo strumento lo ha segnalato come attivo. Un rilievo resta aperto finché
la credenziale non è stata sostituita e il vecchio valore non funziona più; cancellare il
file non è una correzione. Segnali subito al responsabile dell'incarico qualsiasi credenziale
di produzione attiva, al di fuori del report.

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
