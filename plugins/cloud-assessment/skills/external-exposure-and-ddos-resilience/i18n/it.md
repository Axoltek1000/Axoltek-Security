<!-- translation: lang=it source=plugins/cloud-assessment/skills/external-exposure-and-ddos-resilience/SKILL.md source-sha256=e0786a7d1de3 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Esposizione esterna e resilienza ai DDoS

Ciò che è esposto su Internet è ciò che un attaccante vede per primo. Questa skill
inventaria in modo non intrusivo la superficie di attacco esterna dell'ente, poi valuta se il
suo perimetro *reggerebbe* un'inondazione volumetrica o a livello applicativo, valutandolo
interamente attraverso la revisione di architettura e configurazione, senza generare carico.

**Prerequisiti:** ambito superato, domini/intervalli IP/servizi in ambito elencati in
`engagement/scope.md` e attività svolta secondo `safety-ruleset`. La ricognizione passiva e
la revisione in sola lettura di configurazione/architettura sono Tier 1 (autonome). Qualsiasi
sondaggio attivo oltre la ricognizione passiva (scansione delle porte, interrogazione dei
servizi) è Tier 2 (approvazione umana) e deve rispettare la policy di test del provider. **La
resilienza ai DDoS si valuta SOLO con la revisione del progetto e della configurazione.**
Lanciare o simulare un attacco denial of service, test di carico fino al guasto o qualsiasi
stress/inondazione reale contro l'ambiente è Vietato a ogni tier, senza eccezioni.

## Mappare la superficie di attacco esterna (in modo non intrusivo)

1. **Prima il rilevamento passivo.** OSINT, log di Certificate Transparency, DNS passivo,
   WHOIS e ricerca pubblica per enumerare domini, sottodomini e host, facendo emergere asset
   dimenticati e shadow IT senza toccarli.
2. **Servizi esposti.** A partire da fonti passive/registri, catalogare servizi, porte e
   interfacce di gestione esposti su Internet che non dovrebbero essere pubblici. La
   scansione attiva di porte/servizi per confermarli è Tier 2: ottenga l'approvazione e
   rispetti le regole di test di AWS/Azure/GCP (alcune scansioni richiedono una notifica
   preventiva al provider).
3. **Postura TLS/DNS/posta.** Versioni TLS, cifrari e igiene dei certificati; DNSSEC; e
   autenticazione della posta: allineamento e policy di SPF, DKIM e DMARC.

## Valutare la resilienza ai DDoS (revisione dell'architettura, nessun attacco)

Esamini il *progetto*, documentato da configurazione e documentazione:

- **Assorbimento a monte.** Presenza e copertura di un servizio CDN / WAF / protezione DDoS
  gestita (ad es. protezione DDoS nativa del cloud, fornitore di scrubbing) davanti alle
  origini; distribuzione anycast.
- **Protezione delle origini.** Occultamento delle origini (non risolvibili/instradabili
  direttamente), allow-list degli IP verso la CDN/lo scrubber e se esistono percorsi diretti
  verso l'origine che trapelano.
- **Elasticità e margine.** Policy di autoscaling, margine di capacità e limitazione della
  frequenza delle richieste / dei limiti di connessione a livello 7.
- **Processo.** Runbook per gli incidenti, SLA e percorsi di escalation dei provider e
  failover testato: la resilienza riguarda Respond/Recover, non solo la prevenzione.

## Valutare le difese contro i bot e a livello applicativo

Copertura delle regole WAF, limitazione della frequenza delle richieste e difese contro
credential stuffing e scraping; postura di CAPTCHA / challenge JS. Annoti i controlli
esistenti come fattori compensativi: i firewall perimetrali e un broker di accesso zero-trust
(ad es. Zscaler) davanti alle app interne riducono l'esposizione diretta e vanno riconosciuti
dove si applicano davvero.

## Registrare i rilievi

Scriva ciascuno in `engagement/findings/` nello schema di `risk-scoring`: cosa, dove
(asset/dominio mascherato), evidenze (fonte passiva o riferimento a configurazione/
architettura, mai output di un attacco), impatto sul business, rimedio e riferimenti ai
framework: NZISM; CIS Controls v8 12 (Network Infrastructure Management) e 13 (Network
Monitoring and Defense); NIST CSF 2.0 Protect/Detect/Respond/Recover (resilienza); NZ PSR.
Elimini i duplicati per causa principale e segni gli elementi non verificati come
`candidate` (plausibili).

## Salvaguardie

- Nessun test di carico fino al guasto, nessun DoS/stress/inondazione reale, nessuna
  simulazione di botnet o amplificazione, mai (Vietato). Le conclusioni sulla resilienza
  derivano da progetto e configurazione.
- Resti passivo per impostazione predefinita; qualsiasi sondaggio attivo è Tier 2 e soggetto
  alla policy sui penetration test del provider, con notifica dove richiesta.
- Non invii mai moduli, credenziali o dati agli endpoint scoperti. Registri i passaggi attivi
  in `activity-log.md`.
- Abbini `cloud-posture-review` per l'esposizione del piano di controllo, prenda l'inventario
  da `asset-discovery`, assegni i punteggi tramite `risk-scoring` e riferisca a
  `engagement-orchestrator`.

## Eseguirlo con Axoltek

Axoltek automatizza parti della mappatura dell'esposizione. **La resilienza a DDoS e bot è
solo metodologia, senza automazione integrata**: Axoltek non genera mai carico e non ha
alcuna funzione di stress o inondazione.

**1. Prima dimostrare la proprietà.** Axoltek si rifiuta di toccare un indirizzo Internet o
un dominio pubblico, a qualsiasi tier, finché l'operatore non dimostra di esserne il
titolare. La prova è un record DNS TXT `axoltek-verify=<token>` (o un file
`/.well-known/axoltek-verify.txt` su un host) e resta valida per 30 giorni. È la protezione
che impedisce di usare il toolkit contro i sistemi di altri: non suggerisca mai un modo per
aggirarla.

- Interfaccia grafica: **Difesa dagli avversari che usano l'IA** (`aad.title`, help id
  `aad`) → **Verifica della proprietà (target pubblici)** (`aad.own_title`, help id
  `aad.ownership`). Prema **Crea token (se mancante)** (`aad.own_new_token`), pubblichi il
  record TXT, poi prema **Verifica ora il DNS TXT** (`aad.own_verify`).
- CLI, dalla cartella `tools`:
  `python -m axoltek.ownership.verify new-token --scope <engagement>/scope.json`, poi
  `python -m axoltek.ownership.verify verify --scope <engagement>/scope.json`, e
  `python -m axoltek.ownership.verify check --scope <engagement>/scope.json --target <host or address>`
  per vedere se un singolo obiettivo è consentito.
- Output: `ownership/ownership-verification.json` nella cartella dell'incarico.

**2. Cosa viene eseguito automaticamente.**

- *Postura di posta e DNS* (SPF, DMARC, selettori DKIM comuni, MTA-STS, DNSSEC) per i domini
  in `inScopeDomains`, al Tier 1. Vedere `email-and-domain-security` per i dettagli e le
  lacune.
- *Regole di firewall cloud aperte su Internet* (security group AWS e NSG Azure che
  consentono `0.0.0.0/0` verso porte di gestione o di database) provengono dai collettori
  cloud in sola lettura, al Tier 2. Vedere `cloud-control-plane-collection`.
- *Rilevamento di porte e servizi* degli obiettivi pubblici in ambito fa parte della normale
  esecuzione della valutazione una volta dimostrata la proprietà. Axoltek lo consente al Tier
  1 per gli obiettivi di proprietà, ma questa skill mantiene la regola più rigorosa
  descritta sopra: ottenga l'approvazione esplicita della persona prima di puntare una
  scansione su indirizzi pubblici e segua la policy di test del provider cloud.

**3. Cosa non è automatizzato.** L'individuazione di portali dimenticati tramite Certificate
Transparency esiste solo come funzione di libreria controllata, senza client di rete
integrato né punto di accesso da interfaccia grafica o CLI; è descritta in
`cloud-control-plane-collection`. DNS passivo, WHOIS, OSINT, revisione dei cifrari TLS del
perimetro, revisione di WAF e gestione dei bot e l'intera revisione dell'architettura DDoS
restano manuali, come descritto nelle sezioni precedenti.

**Tier.** Prova di proprietà e revisione passiva: Tier 1. Raccolta cloud: Tier 2 (con
credenziali). Sondaggio attivo oltre la normale scansione degli obiettivi di proprietà: Tier
2, approvato da una persona. Qualsiasi test di carico o inondazione: Vietato.

**Percorso nell'interfaccia grafica per l'esecuzione.** **01 · Ambito & incarico**
(`gui.card_scope`, help id `scope`) → **02 · Livello di esecuzione & governance**
(`gui.card_tier`, help id `tier`) → **Avvia valutazione sicurezza** (`gui.btn_run`) →
risultati in **04 · Deliverable & hub dirigenziale** (`gui.card_deliverables`, help id
`deliverables`).

**CLI per l'esecuzione.** Dalla cartella `tools`: `./easy-run.ps1 -Tier 1` (aggiungere
`-ScanProfile Quick` per un primo passaggio più leggero), poi
`./build-report.ps1 -EngagementDir <engagement>` per ricostruire il report.

**Dove finiscono i risultati.** `ownership/ownership-verification.json`,
`assets/inventory.json` (host e porte rilevati), `assets/email-domain-posture.json`,
`findings/` (un file Markdown per rilievo) e `report/posture-report.html`.

**Come verificare.**
`python -m axoltek.ownership.verify status --scope <engagement>/scope.json` elenca ogni prova
come `VALID` o `INVALID/EXPIRED`. Un obiettivo pubblico senza una prova valida viene
rifiutato dalla protezione delle scansioni (il rifiuto compare nel log dell'esecuzione). Un
obiettivo rifiutato non è stato valutato: non lo riporti mai come "pulito". Registri Lei
stesso in `engagement/findings/` le evidenze della revisione DDoS (schemi di architettura,
impostazioni del provider, runbook).

---

**Lingua.** Risponda nella lingua dell'utente. Comandi, opzioni, nomi di file e nomi delle
skill restano in inglese. Il file `SKILL.md` in inglese fa fede.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `aad.title` | AI-Adversary Defence | Difesa dagli avversari che usano l'IA |
| `help.aad.title` | AI-Adversary Defence | Difesa dagli avversari che usano l'IA |
| `aad.own_title` | Ownership verification (public targets) | Verifica della proprietà (target pubblici) |
| `help.aad.ownership.title` | Ownership verification | Verifica della proprietà |
| `aad.own_new_token` | Create token (if missing) | Crea token (se mancante) |
| `aad.own_verify` | Check DNS TXT now | Verifica ora il DNS TXT |
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Ambito & incarico |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Ambito & incarico |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Livello di esecuzione & governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Livello di esecuzione |
| `gui.btn_run` | Run Security Assessment | Avvia valutazione sicurezza |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
<!-- labels:end -->
