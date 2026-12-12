<!-- translation: lang=it source=plugins/security-architecture/skills/zero-trust-architecture-review/SKILL.md source-sha256=60d6c23a98e3 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisione dell'architettura Zero Trust (Zero Trust Architecture Review)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Lo Zero Trust sostituisce la fiducia implicita nella rete con una verifica continua, a ogni
richiesta. Questa revisione confronta l'architettura reale dell'organizzazione con i pilastri
Zero Trust, assegna a ciascuno un livello di maturità e mette in luce dove una fiducia ampia o
implicita consente ancora a un attaccante di muoversi liberamente una volta entrato. È una
valutazione dell'architettura, non un inventario dei controlli: conta la copertura.

**Prerequisiti:** il controllo del perimetro è superato; l'architettura e la documentazione nel
perimetro sono in `engagement/scope.md`; si opera nel rispetto di `safety-ruleset` (la revisione
di progetto e configurazione è Tier 1; ogni test dal vivo segue la propria skill).

## Mappare i controlli sui pilastri

Valutare ciascun pilastro di CISA ZTMM v2 (Identity, Devices, Networks, Applications &
Workloads, Data) più le capacità trasversali Visibility & Analytics, Automation & Orchestration
e Governance. Ricavare le evidenze di base da `active-directory-review`, `entra-m365-review`,
`internal-network-pentest` e `cloud-posture-review` invece di ricostruirle.

- **Riconoscere onestamente i controlli compensativi.** L'organizzazione usa già firewall e un
  broker di accesso zero-trust Zscaler. Riconoscerli dove applicano davvero un accesso per
  singola richiesta, ma valutare la copertura effettiva (quali utenti, applicazioni e sedi vi
  sono dietro) invece di presumere che lo strumento equivalga a uno Zero Trust completo.

## Trovare le lacune di fiducia implicita

- Reti interne piatte in cui raggiungere un segmento implica fidarsi di esso.
- Accesso ampio in stile VPN che concede a un dispositivo la rete invece di un'applicazione.
- Dispositivi non gestiti o non attestati che raggiungono risorse sensibili.
- Applicazioni e dati privi di una propria autorizzazione una volta superato il perimetro.

## Valutare la maturità per pilastro

Assegnare a ogni pilastro un livello sulla scala ZTMM v2 (Traditional, Initial, Advanced,
Optimal) con una motivazione di una riga e il singolo passo successivo con il maggiore effetto.
Fare riferimento a NIST SP 800-207 per il modello dello stato obiettivo.

## Registrare i rilievi

Scrivere ciascun rilievo in `engagement/findings/` secondo lo schema di `risk-scoring`: che
cosa, dove (pilastro e perimetro interessato, mascherato), evidenza (osservazione su
configurazione/progetto e skill di origine), impatto sul business, risoluzione (il controllo
specifico del pilastro da aggiungere o rafforzare) e riferimenti ai framework (NIST SP 800-207,
CISA Zero Trust Maturity Model v2, NZISM, NIST CSF). Passare i livelli per pilastro a
`maturity-benchmark`; assegnare il punteggio tramite `risk-scoring`; pianificare la sequenza
tramite `engagement-orchestrator`.

## Tutele

- È una revisione di progetto e configurazione (Tier 1); non mette alla prova, non aggira e non
  testa l'applicazione di alcun controllo. Dove l'applicazione è dichiarata ma non dimostrata,
  registrarla come `candidate` (plausibile), non come confermata.
- Non presumere che uno strumento installato implichi la copertura completa di un pilastro:
  valutare il divario tra capacità acquistata e applicazione effettiva.
- Trattare i dettagli architetturali che aiuterebbero un attaccante secondo `safety-ruleset` e
  registrare la revisione in `activity-log.md`.

## Eseguirlo con Axoltek

In Axoltek non esiste un calcolatore della maturità Zero Trust: la valutazione per pilastro è
un Suo giudizio, scritto a mano. Axoltek fornisce evidenze per diversi pilastri.

| Pilastro | Evidenze che Axoltek può produrre |
|---|---|
| Networks | Attività Tier 2 `T2-VLAN-ISOLATION-01` (SMB/RDP sono raggiungibili da un segmento all'altro?) e `T2-EGRESS-POSTURE-01` (i server raggiungono categorie webhook, tunnel, paste o API di IA? Usa nomi canary dell'organizzazione stessa e risolve solo il DNS, a meno che non si attivi HTTPS). |
| Devices | Regole di hardening con credenziali (firewall, cifratura del disco, LAPS, firma SMB, impostazioni SSH); vedere `host-hardening-benchmark`. |
| Identity | Evidenze sull'identità da `active-directory-review` e `entra-m365-review`. |
| Visibility | Prerequisiti di telemetria (policy di audit, registrazione di PowerShell, Sysmon, dimensione dei log, sincronizzazione dell'ora) da un'esecuzione normale. |

I risultati di un'attività di raggiungibilità sono onesti sui limiti: "INCONCLUSIVE" significa
che il test non ha potuto distinguere una porta bloccata da un host spento. Non riconosca una
segmentazione sulla base di un risultato inconcludente.

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS). In **02 · Livello di esecuzione & governance**
(`gui.card_tier`, help id `tier`) scelga Tier 2 e selezioni `T2-VLAN-ISOLATION-01` sotto
**Attività Tier-2 che approvi** (`gui.legend_t2`, help id `tier.tasks`); poi prema **Avvia
valutazione sicurezza** (`gui.btn_run`, help id `run.controls`). Legga i risultati in **04 ·
Deliverable & hub dirigenziale** (`gui.card_deliverables`, help id `deliverables`).

**CLI.** Eseguire dalla radice del repository. Prima dei comandi `python -m axoltek...`,
impostare `$env:PYTHONPATH='tools'` in PowerShell o `PYTHONPATH=tools` in bash.

| Attività | Comando |
|---|---|
| Esecuzione Tier 2 con l'attività di segmentazione approvata | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>" -ApproveTasks T2-VLAN-ISOLATION-01` |
| Attività di egress in un'esecuzione (solo riga di comando; avvisare prima il SOC) | `./tools/runner/run-engagement.ps1 -EngagementDir <eng> -Execute -ApproveTask T2-EGRESS-POSTURE-01 -ApprovedBy "<approver name>" -SocDeconflictionTicket <ticket id>` |
| Test della postura di egress da solo (richiede `<eng>/egress/egress-config.json` con nomi canary di proprietà dell'organizzazione nel perimetro) | `python -m axoltek.egress --engagement <eng>`; aggiungere `--https` per aprire anche una connessione TCP al canary HTTPS dell'organizzazione stessa (nessun dato inviato) |
| Rigenerare il report | `python -m axoltek.report.cli render <eng> --frameworks NIST-CSF-2.0` |

L'attività di egress non è ancora disponibile nell'interfaccia grafica, perché richiede un
ticket di deconflitto con il SOC che la dashboard non raccoglie. Senza di esso l'esecuzione la
rifiuta.

**Dove finiscono i risultati.** Record delle attività Tier 2:
`<eng>/assets/tier23-validation-results.json`. Risultato dell'egress:
`<eng>/findings/egress-posture.json`. Controlli di telemetria:
`<eng>/findings/telemetry-prereqs.json`. Hardening: `<eng>/findings/f-harden-*.md`. Le Sue
valutazioni per pilastro e i rilievi: `<eng>/findings/`. Report: `<eng>/report/`.

**Tier.** La revisione dell'architettura in sé è Tier 1. Le attività di raggiungibilità ed
egress e la raccolta con credenziali sono Tier 2.

**Come verificare.** Ogni record di attività ha un `outcome`: `CONTROL_VERIFIED`,
`GAP_CONFIRMED`, `INCONCLUSIVE` o `NOT_EXECUTED`. Solo `CONTROL_VERIFIED` giustifica il
riconoscimento di un controllo. Mantenga le valutazioni per pilastro coerenti con questi esiti.

---

**Lingua.** Se l'utente scrive in italiano, risponda in italiano, usando la formulazione di
questo file e le etichette esatte dell'interfaccia grafica riportate nella tabella seguente.
Comandi, opzioni, nomi di file e nomi delle skill restano in inglese.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Livello di esecuzione & governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Livello di esecuzione |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Attività Tier-2 che approvi (nessuna è approvata per impostazione predefinita) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Approvazione delle attività Tier 2 / Tier 3 |
| `gui.btn_run` | Run Security Assessment | Avvia valutazione sicurezza |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Avvia, Arresto di emergenza e Ricomincia da capo |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
<!-- labels:end -->