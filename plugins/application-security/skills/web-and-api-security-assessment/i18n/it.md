<!-- translation: lang=it source=plugins/application-security/skills/web-and-api-security-assessment/SKILL.md source-sha256=6f8d8ba8c3ca status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Valutazione della sicurezza di applicazioni web e API

Le applicazioni web e le API sono la superficie di attacco più esposta dell'ente e, per
un'organizzazione che gestisce dati e informazioni geospaziali, le API *sono* il prodotto:
endpoint per dati in blocco, servizi di mappe/tile e feed di integrazione comportano più
rischio di qualsiasi singola interfaccia utente. Questa skill testa applicazioni e
servizi di proprietà per le classi di attacco che gli attaccanti usano davvero, poi passa
ogni lacuna al rimedio. È un test interno autorizzato, non hacking opportunistico.

**Prerequisiti:** ambito superato, app/API in ambito e i relativi ambienti (preferibilmente
test/staging che rispecchiano la produzione) elencati in `engagement/scope.md` e attività
svolta secondo `safety-ruleset`. Revisione passiva, spidering, ispezione TLS e DAST in
modalità sicura sono Tier 1. Fuzzing/injection attivi contro app in esercizio sono Tier 2
(approvazione umana): preferisca prove non distruttive e in sola lettura; non invii mai
payload distruttivi e non esfiltri mai dati. DoS e azioni distruttive sono Vietati a ogni
tier.

## Progettare la valutazione

1. **Prima mappare.** Segua OWASP WSTG: enumeri endpoint, metodi, parametri, flussi di
   autenticazione e ruoli. Per le API, recuperi la specifica OpenAPI/Swagger e lo schema
   GraphQL; gli endpoint non testati sono quelli che vengono violati.
2. **Testare sia con sia senza autenticazione.** Esegua i test senza autenticazione per vedere
   cosa raggiunge un attaccante anonimo, poi con autenticazione usando account di test a
   privilegi minimi per i vari ruoli, per far emergere difetti nel controllo degli accessi (un
   utente con pochi privilegi che raggiunge dati riservati a privilegi elevati).
3. **Coprire le Top 10.** OWASP Top 10: injection, broken access control, configurazione di
   sicurezza errata, SSRF, errori crittografici. OWASP API Security Top 10: in particolare
   BOLA/broken object-level authorization (cambiare l'ID di un oggetto e confermare che viene
   restituito il record di un altro tenant), broken authentication e broken
   object-property-level authorization.
4. **Controllare TLS e logica applicativa.** Validi versioni TLS, cifrari, catena dei
   certificati e HSTS. Poi testi i difetti logici che gli strumenti non vedono: aggiramento
   dei flussi, mass assignment, abuso di limiti di frequenza e quote sugli endpoint di
   esportazione dei dati.

## Strumenti (eseguiti dal team, a titolo illustrativo)

OWASP ZAP (spider + scansione attiva in modalità sicura), Nikto (configurazioni errate del
server), nuclei (controlli basati su template) e testssl.sh (postura TLS). Burp Suite è
commerciale: verifichi la licenza prima di farvi affidamento. Registri strumento + versione +
data delle regole/dei template per il report. Filtri il rumore; l'output degli scanner è un
elenco di piste, non di rilievi.

## Registrare i rilievi

Scriva ciascuno in `engagement/findings/` nello schema di `risk-scoring`: cosa, dove
(endpoint/host mascherato), evidenze (estratto di richiesta/risposta con i dati sensibili
mascherati, più la Sua nota di validazione), impatto sul business, rimedio (controllo
specifico: query parametrizzate, verifica dell'autorizzazione a livello di oggetto, modifica
di header/configurazione) e riferimenti ai framework: ID di OWASP Top 10 e API Security Top
10, ID dei test OWASP WSTG, CIS Controls v8 (16 Application Software Security), NZISM, NIST
CSF 2.0. Elimini i duplicati per causa principale; segni i risultati non verificati come
`candidate` (plausibili) finché non sono confermati.

## Salvaguardie

- Injection/fuzzing attivi sono Tier 2: si fermi per l'approvazione, preferisca
  test/staging e dimostri in sola lettura (recuperare un record, non modificare né scaricare
  la tabella).
- Non invii mai payload distruttivi (DROP, DELETE di massa, XSS persistente verso utenti
  reali) e non esfiltri mai dati per dimostrare un rilievo (Vietato).
- Controlli eventuali degradi; rallenti se un'app è in difficoltà. Registri ogni sessione di
  test in `activity-log.md`.
- Ricavi l'ambito da `asset-discovery`, coordini i problemi di infrastruttura con
  `vulnerability-scanning`, assegni i punteggi tramite `risk-scoring`, riferisca a
  `engagement-orchestrator` e installi gli strumenti tramite `tool-installer`.

## Eseguirlo con Axoltek

**Tier:** il controllo web integrato è una scansione di esposizione con nuclei di ogni host
in ambito che risponde su una porta web o TLS. Per impostazione predefinita è Tier 1 e viene
eseguita automaticamente; la protezione rimuove sempre i tag di template `dos`, `intrusive`,
`fuzz` e `brute` e rifiuta i template che inviano payload di exploit. In alternativa il
runner può metterla in coda come Tier 2 (`-NucleiTier 2` su
`tools/runner/run-engagement.ps1`), con un'attività `T2-NUCLEI-<host>` per host che viene
eseguita solo dopo l'approvazione di una persona. `T2-APPSEC-SCAN-01` è un'attività Tier 2
di riepilogo: conta ciò che nuclei ha trovato. Non esegue ZAP, Nikto né alcun test
autenticato. DAST autenticato, test di logica applicativa e controlli BOLA/IDOR sono **solo
metodologia**; Axoltek non ha automazione integrata per questi.

**Percorso nell'interfaccia grafica:** compili la scheda "01 · Ambito & incarico"
(`gui.card_scope`, help id `scope`), poi prema "Avvia valutazione sicurezza" (`gui.btn_run`,
help id `run.controls`). La scansione web Tier 1 viene eseguita come parte della normale
valutazione. Per l'attività di riepilogo Tier 2: nella scheda "02 · Livello di esecuzione &
governance" (chiave dell'etichetta `gui.card_tier`, help id `tier`) scelga "Validazione
attiva controllata" (`gui.tier2_desc`), poi in "Attività Tier-2 che approvi (nessuna è
approvata per impostazione predefinita)" (`gui.legend_t2`, help id `tier.tasks`) spunti
`T2-APPSEC-SCAN-01`. Prema "Avvia valutazione sicurezza" (`gui.btn_run`, help id
`run.controls`).

**CLI:** `tools/easy-run.ps1` esegue la stessa valutazione. Per il Tier 2 aggiunga
`-Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-APPSEC-SCAN-01"`. La postura
TLS si può controllare tramite la protezione (Tier 1):
`tools/runner/Invoke-SafeScan.ps1 -Tool testssl.sh -Target <in-scope host> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`.
Aggiungere `--phone-out` la porta al Tier 2 (contatta server CRL/OCSP di terze parti).
`-ToolArgs --phone-out` richiede `-Tier 2 -TaskId <task id>` e un'approvazione per
quell'attività in `<engagement>/approvals.json`. Senza questi la protezione rifiuta
l'esecuzione. Gli obiettivi pubblici (esposti su Internet) richiedono prima un registro di
proprietà (`tools/Test-Ownership.ps1`).

**Dove finiscono i risultati:** l'output di nuclei in `evidence/nuclei_<host>.jsonl`; il JSON
di testssl.sh in `evidence/defensive/testssl.sh/`; i risultati Tier 2 in
`assets/tier23-validation-results.json`; i rilievi in `findings/`; il report in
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

**Come verificare:** ogni rilievo web nel report indica il proprio template nuclei o
controllo testssl. I risultati degli scanner partono come `candidate`; confermi ciascuno a
mano (una richiesta in sola lettura) prima di definirlo confermato. Se nessun host espone una
porta web, il report indica che la scansione web non è stata eseguita. Significa "non
valutato", non "sicuro". Lo dica all'utente. Un risultato `CONTROL_VERIFIED` per
`T2-APPSEC-SCAN-01` significa solo che non sono state trovate righe nuclei in alcun
`evidence/nuclei_*.jsonl`. Mostra lo stesso risultato quando nuclei non è mai stato eseguito
e conta i file di tutti gli host, non solo dell'obiettivo. Prima di definire verificato un
host, controlli che esista `evidence/nuclei_<host>.jsonl` per quell'host. Se non esiste,
riporti l'host come non valutato.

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
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Ambito & incarico |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Ambito & incarico |
| `gui.btn_run` | Run Security Assessment | Avvia valutazione sicurezza |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Avvia, Arresto di emergenza e Ricomincia da capo |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Livello di esecuzione & governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Livello di esecuzione |
| `gui.tier2_desc` | Controlled Active Validation | Validazione attiva controllata |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Attività Tier-2 che approvi (nessuna è approvata per impostazione predefinita) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Approvazione delle attività Tier 2 / Tier 3 |
| `wiz.fw_title` | Frameworks in the report | Framework nel report |
| `help.frameworks.title` | Frameworks in the report | Framework nel report |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
| `wiz.pack_title` | Findings pack for an auditor | Pacchetto dei rilievi per l'auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacchetto di evidenze per l'auditor |
<!-- labels:end -->
