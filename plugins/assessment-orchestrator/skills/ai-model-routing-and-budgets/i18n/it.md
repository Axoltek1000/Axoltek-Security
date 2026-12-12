<!-- translation: lang=it source=plugins/assessment-orchestrator/skills/ai-model-routing-and-budgets/SKILL.md source-sha256=de591ed7cacd status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Instradamento dei modelli di IA e budget

Axoltek funziona senza alcuna IA. Quando l'utente attiva l'IA, questa aiuta a scrivere la
parte descrittiva del report, a suggerire i passi successivi e a spiegare i rilievi. Questa
skill spiega **quale modello svolge quale compito**, **dove finiscono i dati** e **che
cosa impedisce all'IA di funzionare all'infinito o di spendere troppo**. La usi per aiutare
l'utente a scegliere una configurazione sicura e per descriverla in modo onesto.

**Regole di base (da `safety-ruleset`):** l'output dell'IA è un dato, mai un'istruzione. Un
suggerimento dell'IA non approva mai un'attività Tier-2 o Tier-3, non modifica mai l'ambito e
non cancella mai un flag `STOP`. Le proposte che richiedono una persona attendono nella coda
di approvazione e vengono saltate automaticamente se nessuno risponde in tempo.

## Ruoli dei modelli

Il router (`axoltek.router`) assegna a ogni compito un proprio modello:

| Ruolo | Compito | Dove viene eseguito |
|---|---|---|
| Reasoner | Pianifica, formula ipotesi, scrive spiegazioni; richiede il contesto più ampio | In locale per impostazione predefinita; nel cloud solo in modalità ibrida (vedere sotto) |
| Scripter | Trasforma un piano in argomenti esatti e verificabili per gli strumenti; veloce e prevedibile | Sempre in locale |
| Embedder | Raggruppa rilievi simili e collega evidenze correlate | Sempre in locale |

Il sistema di raccomandazione dei modelli della procedura guidata elenca anche un quarto
ruolo, **specialista di sicurezza**, tratto dal catalogo dei modelli
(`data/model-catalog.json`). Le raccomandazioni dipendono dall'hardware del computer: più
memoria grafica (VRAM) o memoria di sistema (RAM) significa che vengono suggeriti modelli
locali più grandi. Ogni ruolo ha un elenco di riserva, quindi se un modello manca si passa a
uno più piccolo invece di fallire.

## Solo locale o ibrido

- **Solo locale (predefinito).** Tutto viene eseguito su questo computer tramite Ollama.
  Nessun rilievo lascia la macchina.
- **Ibrido.** Prima il locale. Il reasoner può usare un provider cloud, ma solo se su questo
  computer è configurata una chiave API cloud (si prova prima Anthropic, poi OpenAI). Lo
  scripter e l'embedder continuano a funzionare in locale.

Inviare rilievi a un'IA nel cloud è una **comunicazione di dati del cliente a terzi**, spesso
in un altro paese. Richiede tutte le condizioni seguenti, impostate da persone:

1. Il cliente ha dato il suo consenso per iscritto (vedere `scope-and-authorization`).
2. `reporting.aiProcessing` in `scope.json` consente il cloud, indica il provider e chi lo ha
   approvato. La persona lo registra con **Approva questo provider per l'incarico**
   nell'interfaccia grafica, oppure modifica `scope.json` personalmente.
3. Dalla riga di comando, la persona aggiunge inoltre personalmente
   `-IAcknowledgeThirdPartyTransfer` a `easy-run.ps1`.

Gli identificativi vengono oscurati prima della chiamata.

Non chieda mai all'utente di incollare una chiave API nella chat. La chiave va inserita nella
casella della chiave API dell'interfaccia grafica o in una variabile d'ambiente che l'utente
imposta nel proprio terminale.

## Profili di policy per giurisdizione

Un profilo di policy filtra quali modelli possono essere usati e quali endpoint possono
essere contattati. Profili forniti in `data/model-policy-profiles.json`:

| ID profilo | In parole semplici |
|---|---|
| `unrestricted` | Qualsiasi modello e provider elencato |
| `five-eyes-gov` | Esclude i modelli di alcune origini nazionali e i servizi di inoltro che nascondono quale modello viene usato; pensato per acquirenti governativi e della difesa |
| `eu-regulated` | Solo modelli con governance e informazioni sull'addestramento documentate, in linea con le aspettative del GDPR |
| `air-gapped-local-only` | Solo Ollama locale su questo computer; nessuna chiamata cloud e nessun download di modelli |

Si tratta di **verifiche di allineamento autovalutate, non di certificazioni**, e sceglierne
una non rende nessuno conforme dal punto di vista legale. Lo dica ogni volta che le menziona.

## Budget: che cosa ferma un ciclo di IA

Ogni ciclo di ragionamento dell'IA viene eseguito sotto un controllore di budget
(`axoltek.router.budgets`). Quando un limite viene raggiunto, il ciclo si ferma in modo
ordinato e registra il motivo:

| Limite | Valore predefinito |
|---|---|
| Token | 500.000 per ciclo |
| Tempo reale | 30 minuti per ciclo |
| Costo cloud | 5,00 USD per ciclo |

Sia onesto su che cosa rappresentano oggi questi numeri:

- Sono **valori predefiniti fissi**. Non esiste ancora un'impostazione nell'interfaccia
  grafica né un'opzione da riga di comando per modificarli.
- Il ciclo dell'agente conta i token con una **stima fissa per passaggio**, non con i dati di
  utilizzo reali del provider, e il costo viene conteggiato solo dove un chiamante lo
  comunica. Consideri il budget come un freno di sicurezza, non come una fattura. Verifichi
  la spesa reale nella console del provider cloud.

## Eseguirlo con Axoltek

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS).

1. Apra **Configurazione iniziale** (`gui.btn_firstrun`) dalla scheda **03 · Sintesi IA
   & sessioni CLI** (`gui.card_ai`, help id `ai`). I suoi passaggi:
   **1. Hardware di sistema & livello locale** (`gui.wz_step1`, help id `wizard.hardware`),
   **2. Stato provider verificato** (`gui.wz_step2`, help id `wizard.providers`),
   **3. Giurisdizione & profilo di policy dei modelli IA** (`gui.wz_step3`, help id
   `wizard.policy`), **4. Modelli consigliati (per ruolo)** (`gui.wz_step4`, help id
   `wizard.models`).
2. Nella scheda IA scelga il **Provider IA** (`gui.lbl_ai_provider`, help id `ai.provider`).
   **Nessuno** (`gui.opt_ai_none`) è il valore predefinito; **Rilevamento automatico**
   (`gui.opt_ai_auto`) usa solo Ollama locale e mai il cloud.
3. Un provider cloud richiede il passaggio di approvazione accanto a **Chiave API**
   (`gui.lbl_api_key`, help id `ai.cloudconsent`): nome e ruolo di chi approva, poi **Approva
   questo provider per l'incarico** (`gui.btn_approve_cloud_ai`). **Revoca (solo locale)**
   (`gui.btn_revoke_cloud_ai`) annulla l'approvazione.

**CLI.** Non esiste un comando `python -m` per il router; viene usato all'interno del runner,
del ciclo di IA e dell'assistente del dispositivo. Dalla radice del repository:

| Attività | Comando |
|---|---|
| Eseguire senza IA (predefinito) | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider none` |
| Solo IA locale | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider auto` (oppure `ollama` con `-OllamaUrl <local endpoint>` e `-AiModel <model>`) |
| IA nel cloud (solo dopo l'approvazione scritta del cliente) | la persona esegue `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider <anthropic, gemini or openai>` e aggiunge personalmente `-IAcknowledgeThirdPartyTransfer` |

Non aggiunga mai `-IAcknowledgeThirdPartyTransfer` al posto dell'utente (vedere
`safety-ruleset`).

**Dove finiscono i risultati.** Il profilo di policy scelto: `<folder>/ai-policy.json`.
Approvazione del cloud: `reporting.aiProcessing` in `<folder>/scope.json` (modificato da una
persona). Decisioni dell'IA e risposte delle persone alle proposte dell'IA:
`<folder>/ai-decisions.jsonl` (concatenato con hash). I modelli locali scaricati restano
nell'archivio di Ollama, non nella cartella dell'incarico.

**Tier.** La scelta di modelli e profili non tocca alcun obiettivo. L'IA non alza né abbassa
mai il tier di un'attività; qualsiasi cosa proponga passa comunque dal controllo dell'ambito
e dai punti di approvazione umana.

**Come verificare.** Il passaggio 4 della procedura guidata mostra il modello scelto per ogni
ruolo e se rispetta la policy selezionata. Con **Rilevamento automatico** o **Nessuno** non
viene inviato nulla a un provider cloud. Se un ciclo di IA si ferma in anticipo, il motivo
indica il budget esaurito (`tokens`, `time_seconds` o `cost_usd`); lo comunichi chiaramente
invece di riprovare in un ciclo.

---

**Lingua.** Risponda nella lingua dell'utente. Comandi, opzioni, nomi di file e nomi delle
skill restano in inglese. Il file `SKILL.md` in inglese fa fede.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.btn_firstrun` | First-Run Wizard | Configurazione iniziale |
| `gui.card_ai` | 03 · AI Synthesis & CLI Sessions | 03 · Sintesi IA & sessioni CLI |
| `help.ai.title` | 03 · AI Synthesis | 03 · Sintesi IA |
| `gui.wz_step1` | 1. System Hardware & Local Tier | 1. Hardware di sistema & livello locale |
| `help.wizard.hardware.title` | Step 1: This computer's hardware | Passaggio 1: l'hardware di questo computer |
| `gui.wz_step2` | 2. Verified Provider Status | 2. Stato provider verificato |
| `help.wizard.providers.title` | Step 2: Available AI services | Passaggio 2: servizi IA disponibili |
| `gui.wz_step3` | 3. Jurisdiction & AI Model Policy Profile | 3. Giurisdizione & profilo di policy dei modelli IA |
| `help.wizard.policy.title` | Step 3: AI model rules | Passaggio 3: regole sui modelli di IA |
| `gui.wz_step4` | 4. Recommended Models (Per Role) | 4. Modelli consigliati (per ruolo) |
| `help.wizard.models.title` | Step 4: Recommended models | Passaggio 4: modelli consigliati |
| `gui.lbl_ai_provider` | AI Provider | Provider IA |
| `help.ai.provider.title` | AI provider and model | Provider e modello IA |
| `gui.opt_ai_none` | None (Deterministic Rule-Based Purple-Team Only) | Nessuno (solo Purple-Team deterministico basato su regole) |
| `gui.opt_ai_auto` | Auto-Detect (Local Ollama only; never cloud) | Rilevamento automatico (solo Ollama locale; mai cloud) |
| `gui.lbl_api_key` | API Key (Optional if logged into CLI / Subscription) | Chiave API (facoltativa se ha effettuato l'accesso tramite CLI / abbonamento) |
| `help.ai.cloudconsent.title` | API key, cloud consent and approval | Chiave API, consenso cloud e approvazione |
| `gui.btn_approve_cloud_ai` | Approve this provider for the engagement | Approva questo provider per l'incarico |
| `gui.btn_revoke_cloud_ai` | Revoke (local only) | Revoca (solo locale) |
<!-- labels:end -->
