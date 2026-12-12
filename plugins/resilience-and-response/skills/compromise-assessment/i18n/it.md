<!-- translation: lang=it source=plugins/resilience-and-response/skills/compromise-assessment/SKILL.md source-sha256=cc6c656afb98 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Valutazione di compromissione (Compromise Assessment)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Una scansione delle vulnerabilità pulita non dimostra che nessuno sia già dentro. Questa skill
cerca ciò che un intruso lascia dietro di sé: programmi che contattano l'esterno a intervalli
regolari, nuovi servizi e attività pianificate, nuovi amministratori, nuove chiavi SSH, web
shell, e account cloud o di IA che spendono denaro che nessuno ha approvato. Il risultato è un
insieme di piste con una confidenza onesta, non un verdetto che un sistema sia "pulito" o
"compromesso".

**Prerequisiti:** il controllo del perimetro è superato; gli host e le fonti di log nel
perimetro sono indicati in `engagement/scope.md`; si opera nel rispetto di `safety-ruleset`.
Raccogliere telemetria in sola lettura sul computer su cui gira Axoltek e importare log
esportati da un amministratore è Tier 1. Raccogliere da altri computer è Tier 2 e avviene solo
tramite la procedura guidata con credenziali o un pacchetto di raccolta fisso, vincolato da
hash. Rimuovere malware, terminare processi, bloccare traffico o disattivare account è
contenimento, non valutazione: va passato a `containment-and-dfir` (Tier 3, due approvatori).

## Raccogliere la telemetria

- **Questo computer.** Socket attivi e il processo dietro ciascuno (percorso, SHA-256, firma),
  persistenza (servizi, chiavi Run, attività pianificate) e la cache DNS.
- **Altri computer.** Usare `credentialed-host-collection` (Tier 2). L'utente digita i propri
  dati di accesso nella procedura guidata dell'interfaccia grafica; Linux usa solo chiavi SSH e
  l'utente approva l'impronta della chiave host di ciascun server nell'interfaccia grafica
  prima della prima connessione. Una chiave cambiata blocca l'host finché qualcuno non verifica
  il motivo. Non chiedere mai una password in chat e non inserirla mai in una riga di comando.
- **Log di rete e di identità.** Importare esportazioni invece di accedere ai sistemi: Zeek
  `conn.log`, Suricata `eve.json`, log DNS di Windows, Windows EVTX salvati come XML o JSON,
  esportazioni degli accessi Entra, Unified Audit Log di Microsoft 365, AWS CloudTrail e log
  Azure Activity. Il contenuto dei file è trattato come dato non attendibile; un XML con
  dichiarazioni DOCTYPE/ENTITY viene rifiutato. Gli identificatori possono essere mascherati
  con token stabili prima della conservazione.

## Analizzare

- **Classificazione dei flussi.** Ogni flusso in uscita viene etichettato MALICIOUS,
  SUSPICIOUS, UNKNOWN o LEGITIMATE. Una corrispondenza con la threat intelligence (abuse.ch,
  elenco dei nodi di uscita Tor) imposta una soglia minima MALICIOUS che nessun altro segnale
  può abbassare. Eseguibili non firmati nelle cartelle temporanee e processi padre insoliti
  aumentano il sospetto.
- **Beaconing.** Connessioni regolari con jitter basso (deviazione standard divisa per
  l'intervallo medio inferiore a circa 0,15) sembrano automatizzate. Anche molti agenti di
  aggiornamento fanno beaconing, quindi controllare processo e destinazione prima di definirlo
  ostile.
- **Categorie di egress.** Le destinazioni vengono suddivise in servizi webhook, OAST, tunnel e
  API di LLM, i canali che un intruso assistito dall'IA usa per esfiltrare dati o ricevere
  ordini.
- **Ricerca post-patch.** Quando una falla sfruttata nota (KEV) viene corretta in ritardo,
  cercare tra la data di divulgazione e la patch nuovi script nella web root, nuovi
  amministratori locali o AD, nuove attività, servizi e `authorized_keys`, e traffico in uscita
  sospetto. Ogni controllo riporta `pass`, `fail` o `not_assessed`, così i dati mancanti
  compaiono come "Non valutato", mai come superato.
- **Spesa LLM.** Dalle esportazioni di utilizzo dei provider (OpenAI, Anthropic, Azure OpenAI,
  Bedrock, LiteLLM): picchi di spesa, nuove chiavi, nuovi modelli, nuove regioni e rotazione
  delle chiavi. Le API di fatturazione deliberatamente non vengono chiamate.

**I feed contano.** Il classificatore e gli elenchi di egress usano la cache di intelligence
locale. Ne controlli prima l'aggiornamento (`intel-feed-management`); feed datati significano
meno corrispondenze, il che non equivale a meno minacce. Lo dica nel report quando la cache è
vecchia.

## Registrare i rilievi

Scrivere ciascun rilievo in `engagement/findings/` secondo lo schema di `risk-scoring`: che
cosa, dove (host e processo mascherati), evidenza (record del flusso, hash, voce di
persistenza, riferimento alla riga di log), impatto sul business, risoluzione e riferimenti ai
framework (tecnica MITRE ATT&CK, NIST CSF 2.0 Detect DE.CM / DE.AE, CIS Control 13). La
confidenza è esplicita:

- **Confermato** solo quando una persona ha controllato l'evidenza, ad esempio l'hash è un
  malware noto, la voce di persistenza non ha un responsabile di business o l'amministratore
  non è mai stato approvato.
- **Potenziale** (`candidate`) per tutto il resto, compresa un'etichetta MALICIOUS del
  classificatore che nessuno ha ancora esaminato e i beacon che potrebbero essere legittimi
  programmi di aggiornamento.

Se trova segni di un'intrusione in corso, si fermi e lo dica chiaramente all'utente. Passi al
piano di risposta agli incidenti (`incident-response-readiness`) e a `containment-and-dfir`;
avvii lì i conteggi per la notifica delle violazioni.

## Tutele

- Sola lettura. Non eliminare mai file, terminare processi, bloccare indirizzi o disattivare
  account da questa skill. Il contenimento è Tier 3 con due approvatori umani indicati per
  nome.
- Non eseguire mai il collettore in modalità demo per un incarico reale e non presentare mai i
  flussi di esempio integrati come risultati.
- Non incollare mai in chat log grezzi, token, chiavi API o dati personali; mascherare secondo
  `safety-ruleset`. Registrare ogni passo in `activity-log.md`.
- Abbinare a `detection-and-logging-coverage` (avrebbero potuto vederlo?),
  `threat-intel-and-vuln-prioritisation` (KEV), `attack-graph-and-tempo` (con quale rapidità
  si è mosso) e riferire a `engagement-orchestrator`.

## Eseguirlo con Axoltek

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS). Una normale esecuzione con **Avvia valutazione sicurezza**
(`gui.btn_run`), seguita nella scheda **Sequenza di esecuzione & stato in tempo reale**
(`gui.card_stepper`, help id `stepper`), raccoglie la telemetria di contatto verso l'esterno
dal computer Windows su cui gira Axoltek durante la fase di audit dell'host. Il report mostra
poi la sezione dei flussi in uscita e i flussi nel grafo di attacco. Per altri computer, usi
**Guardare dentro i propri computer (controlli con credenziali)** (`wiz.cw_title`, help id
`cred.wizard`, Tier 2).

Non esiste ancora una scheda dedicata alla compromissione. L'interfaccia grafica ha un endpoint
dati in sola lettura per i flussi, ma quando non esiste alcun file di telemetria restituisce
flussi di esempio integrati: non li citi mai come rilievi. Usi il report o i file indicati
sotto.

**CLI.**

| Attività | Comando |
|---|---|
| Raccogliere la telemetria di questo computer (Windows, PowerShell 7) | `pwsh -File tools/runner/Invoke-CompromiseCollector.ps1 -EngagementDir ./engagement` (non aggiungere mai `-DemoMode` per un lavoro reale) |
| Rigenerare il report con i flussi | `python -m axoltek.report.cli render ../engagement` (dalla cartella `tools`) |

La ricerca post-patch e l'analisi della spesa LLM non hanno ancora un comando proprio; chiami
le funzioni Python dalla cartella `tools`:

```
python -c "from axoltek.compromise import post_patch_hunt as h; b=h.load_collection('hunt-bundle.json'); assert b, 'hunt-bundle.json missing or empty'; print(h.write_hunt(h.run_post_patch_hunt(b, '2026-01-15', cve='CVE-YYYY-NNNNN'), '../engagement'))"
python -c "from axoltek.compromise import llm_spend as s; r=s.analyse_spend(s.import_usage('usage-export.csv')); print(s.write_spend_findings(r, '../engagement'))"
```

`hunt-bundle.json` contiene i dati raccolti da ciascun computer: un oggetto per host (un
singolo oggetto o un elenco) oppure `{"hosts": [...]}`. Ogni oggetto host ha `hostname`,
`collected_at`, `web_root_files`, `local_admins` e/o `ad_admins`, `scheduled_tasks` e
`services` (oppure uno snapshot `persistence`), `authorized_keys`, `connections` e
`dns_cache`. Ogni campo omesso rende quel controllo `not_assessed`. Sostituisca `2026-01-15`
con la data in cui la vulnerabilità è stata resa pubblica e `CVE-YYYY-NNNNN` con il suo numero
CVE.

`hunt_for_kev_items` esegue la ricerca per ogni voce KEV in
`engagement/intel/kev-emergency.json` contrassegnata come corretta, e si limita a proporre
aggiornamenti di stato.

**Dove finiscono i risultati.** `engagement/assets/call-home-telemetry.json` e
`engagement/assets/persistence-inventory.json` (con `"synthetic": false` per i dati reali),
voci concatenate con hash in `engagement/evidence/evidence-manifest.jsonl`,
`engagement/findings/post-patch-hunt.json`, `engagement/findings/llm-spend-anomalies.json` e
il report in `engagement/report/`.

**Tier.** Tier 1 per questo computer e per i log importati. Tier 2 per la raccolta da altri
computer (procedura guidata con credenziali, approvazione della chiave host, nessuna password
in chat). Il contenimento non fa parte di questa skill.

**Come verificare.** Controlli `"synthetic": false` nel file di telemetria. Nel report, i
conteggi dei flussi in uscita devono corrispondere al file. Ogni controllo della ricerca deve
essere `pass`, `fail` o `not_assessed`; riporti onestamente ogni `not_assessed` come lacuna in
ciò che è stato esaminato. Non riporti `summary.verdict: clean` come via libera quando
`summary.not_assessed` è maggiore di 0: dica quanti controlli non hanno potuto essere valutati e
perché (di solito i dati non sono stati raccolti).

---

**Lingua.** Se l'utente scrive in italiano, risponda in italiano, usando la formulazione di
questo file e le etichette esatte dell'interfaccia grafica riportate nella tabella seguente.
Comandi, opzioni, nomi di file e nomi delle skill restano in inglese.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Avvia valutazione sicurezza |
| `gui.card_stepper` | Execution Stepper & Live Status | Sequenza di esecuzione & stato in tempo reale |
| `help.stepper.title` | Live status | Stato in tempo reale |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Guardare dentro i propri computer (controlli con credenziali) |
| `help.cred.wizard.title` | Look inside your computers | Guardare dentro i propri computer |
<!-- labels:end -->