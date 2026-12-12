<!-- translation: lang=it source=plugins/application-security/skills/ai-llm-and-agentic-posture/SKILL.md source-sha256=5836baaa9248 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Postura di sicurezza di IA avanzata, LLM e agenti

Le aziende stanno adottando rapidamente LLM locali, pipeline di Retrieval-Augmented
Generation (RAG), server Model Context Protocol (MCP) e agenti IA autonomi. Gli attaccanti
prendono ora di mira questo piano di controllo dell'IA per ottenere prompt injection
indiretta, raccogliere embedding proprietari, dirottare strumenti di agenti con privilegi
elevati o abusare di endpoint di inferenza GPU senza autenticazione.

**Prerequisiti:** `scope-and-authorization` superato e attività svolta secondo
`safety-ruleset`.

## Tier 1: rilevamento autonomo in sola lettura e audit dell'architettura

1. **Endpoint di inferenza e orchestrazione IA esposti:**
   - Scansioni sottoreti e host in ambito alla ricerca di porte IA/ML senza autenticazione:
     Ollama (`:11434`), vLLM / FastAPI (`:8000`), Ray Dashboard (`:8265`, vettore critico di
     esecuzione di codice remoto se senza autenticazione), MLflow (`:5000`), JupyterLab
     (`:8888`), Triton (`:8001/:8002`), LocalAI (`:8080`) e Gradio/Streamlit
     (`:7860/:8501`).
   - Interroghi `/api/tags` o `/v1/models` (in sola lettura) per inventariare i modelli
     distribuiti, i livelli di quantizzazione e se sono imposti autenticazione o mTLS.
2. **Igiene dei database vettoriali e degli archivi di conoscenza RAG:**
   - Verifichi l'accesso di rete senza autenticazione agli archivi vettoriali: Qdrant
     (`:6333/:6334`), Chroma (`:8000`), Milvus (`:19530`), Weaviate (`:8080`), configurazioni
     Pinecone/pgvector e Redis Stack (`:6379`).
   - Verifichi se gli elenchi di controllo degli accessi (ACL) a livello di documento vengono
     preservati durante la suddivisione e il recupero RAG (impedendo a utenti con pochi
     privilegi di interrogare embedding della dirigenza o delle risorse umane).
3. **Limiti di privilegio di agenti e server MCP (OWASP LLM06, Excessive Agency):**
   - Verifichi i server MCP configurati (`mcp.json`, configurazioni degli agenti di
     Claude/Cursor/IDE) e i plugin dei copilot IA aziendali.
   - Segnali gli agenti eseguiti con accesso illimitato in scrittura alla shell o al file
     system, ambiti OAuth con carattere jolly (`Mail.ReadWrite`, `Directory.ReadWrite.All`) o
     credenziali di account di servizio condivise invece di token delegati On-Behalf-Of (OBO)
     per utente.
4. **Governance dello shadow AI e dell'uscita dei dati:**
   - Esamini la telemetria DNS/proxy e le configurazioni degli endpoint alla ricerca di uso
     non autorizzato di API LLM di terze parti senza accordi aziendali di zero-data-retention
     (ZDR).

## Tier 2: red teaming e validazione dell'IA approvati dall'operatore

Richiede l'approvazione esplicita dell'operatore in `approvals.json`:
1. **Sondaggio automatizzato delle vulnerabilità LLM (`garak` / `promptfoo` / `pyrit`):**
   - Eseguire suite di sonde autorizzate e a velocità limitata contro endpoint LLM di staging
     o interni approvati, per testare la resistenza a prompt injection diretta/indiretta
     (OWASP LLM01), fuga del prompt di sistema (LLM07), gestione insicura dell'output / XSS /
     SSRF (LLM05) ed estrazione di dati personali/di addestramento (LLM02).
2. **Simulazione di prompt injection indiretta (avvelenamento RAG):**
   - Inserire un'istruzione canary innocua in un documento di test acquisito dalla pipeline
     RAG per verificare se l'agente esegue istruzioni non attendibili incorporate nei dati
     recuperati.

## Tier 3: verifica finale di hardening e telemetria delle protezioni, fortemente limitata

Richiede l'approvazione congiunta di amministratore + CISO, la notifica al SOC e una finestra
di modifica:
1. **Verifica end-to-end della kill chain degli agenti e delle protezioni:**
   - Validare che i livelli di firewall/protezione dell'IA (NeMo Guardrails, Llama Guard,
     Azure AI Content Safety, AWS Bedrock Guardrails) e la telemetria SIEM/EDR blocchino
     attivamente e segnalino i jailbreak multi-turno degli agenti (MITRE ATLAS `AML.T0051`,
     `AML.T0054`) e il concatenamento non autorizzato delle chiamate agli strumenti.

## Riferimenti ai framework

- **MITRE ATLAS:** `AML.T0051` (LLM Prompt Injection), `AML.T0054` (LLM Jailbreak),
  `AML.T0048` (Exfiltration via AI Agent), `AML.T0043` (Craft Adversarial Data)
- **OWASP Top 10 for LLM & GenAI (2025/2026):** LLM01 (Prompt Injection), LLM02 (Sensitive
  Information Disclosure), LLM06 (Excessive Agency), LLM08 (Vector and Embedding Weaknesses)
- **NIST AI RMF 1.0:** GOVERN 1.2, MAP 3.5, MEASURE 2.6, MANAGE 2.2
- **ISO/IEC 42001 e CIS Controls v8:** Control 3 (Data Protection), Control 4 (Secure
  Configuration), Control 16 (Application Software Security)

## Eseguirlo con Axoltek

**Tier:**
- Tier 1 (automatico): la normale valutazione elenca i servizi IA e di database vettoriali in
  ascolto (Ollama, vLLM/Chroma, Ray, Qdrant, Milvus, MLflow, Gradio) sul computer che esegue
  Axoltek e chiede all'Ollama locale l'elenco dei modelli. I risultati vanno in
  `assets/ai-agentic-posture.json`. Le porte su tutta la rete provengono dal normale
  rilevamento.
- Tier 1 (automatico): lo scanner delle configurazioni degli agenti IA legge i repository in
  ambito e, quando attivato, le configurazioni degli agenti per utente di questo computer
  (server MCP, hook, impostazioni di approvazione automatica, concessioni di strumenti con
  carattere jolly). Analizza solo i file e non li esegue mai.
- Tier 2 `T2-AI-REDTEAM-01`: chiede alla porta Ollama dell'obiettivo (11434) se elenca i
  modelli senza accesso. garak e promptfoo vengono rilevati ma **non eseguiti**; il red
  teaming di prompt injection è **solo metodologia**.
- Tier 3 `T3-AI-CANARY-01`: un controllo preliminare con canary sulle protezioni. Serve
  comunque una conferma del SOC prima che conti come verificato.

**Percorso nell'interfaccia grafica:** compili "01 · Ambito & incarico" (`gui.card_scope`,
help id `scope`) e prema "Avvia valutazione sicurezza" (`gui.btn_run`, help id
`run.controls`). Per il controllo Tier 2: nella scheda "02 · Livello di esecuzione &
governance" (chiave dell'etichetta `gui.card_tier`, help id `tier`) scelga "Validazione attiva
controllata" (`gui.tier2_desc`), poi in "Attività Tier-2 che approvi (nessuna è approvata per
impostazione predefinita)" (`gui.legend_t2`, help id `tier.tasks`) spunti
`T2-AI-REDTEAM-01`. Prema "Avvia valutazione sicurezza" (`gui.btn_run`, help id
`run.controls`). La scansione delle configurazioni degli agenti legge le cartelle elencate in
`scope.json` sotto `aiConfigScan.paths`. Legge anche le configurazioni degli agenti per
utente di questo computer quando `aiConfigScan.userProfile` è `true` oppure, se
l'impostazione è omessa, ogni volta che questo computer è esso stesso in ambito. Imposti
`aiConfigScan.userProfile` a `false` per escluderle. Le funzioni IA proprie di Axoltek sono
un'altra cosa e si configurano in "03 · Sintesi IA & sessioni CLI" (`gui.card_ai`, help id
`ai`).

**CLI:** `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-AI-REDTEAM-01"`.
Dalla cartella `tools`:
`python -m axoltek.aiconfig.scanner --engagement <engagement> --path <repo folder> --user-profile`.
L'uscita verso servizi di shadow AI (un computer può raggiungere siti di API LLM che non
dovrebbe?) viene controllata da `T2-EGRESS-POSTURE-01`, per ora solo da riga di comando (non
è nell'elenco delle attività dell'interfaccia grafica, perché la sua approvazione richiede un
ticket di deconflitto con il SOC). Quel controllo risolve solo nomi canary di proprietà
dell'organizzazione e richiede un ticket di deconflitto con il SOC nella sua approvazione.
Vedere `agentic-threat-readiness` in ai-adversary-defense.

**Dove finiscono i risultati:** `assets/ai-agentic-posture.json`,
`findings/ai-config-scan.json`, i record Tier 2/3 in `assets/tier23-validation-results.json`
e il report in `report/posture-report.html`.

**Come verificare:** se il backend IA di Axoltek è un Ollama locale, la sonda Tier 2 salta di
proposito il computer della valutazione e registra `INCONCLUSIVE`. Un risultato
`INCONCLUSIVE` o `NOT_EXECUTED` significa **non valutato**, non "sicuro". Indichi quali
controlli dell'IA (protezioni, controllo degli accessi RAG, resistenza alla prompt injection)
non sono stati testati.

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
| `gui.card_ai` | 03 · AI Synthesis & CLI Sessions | 03 · Sintesi IA & sessioni CLI |
| `help.ai.title` | 03 · AI Synthesis | 03 · Sintesi IA |
| `wiz.fw_title` | Frameworks in the report | Framework nel report |
| `help.frameworks.title` | Frameworks in the report | Framework nel report |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
| `wiz.pack_title` | Findings pack for an auditor | Pacchetto dei rilievi per l'auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacchetto di evidenze per l'auditor |
<!-- labels:end -->
