<!-- translation: lang=it source=plugins/ai-adversary-defense/skills/ai-governance-admin-pack/SKILL.md source-sha256=d53018a57df9 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Pacchetto amministrativo per la governance dell'IA (AI governance admin pack)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

I modelli da compilare si trovano in `docs/templates/` (indice: `docs/templates/ADMIN-PACK.md`).
Questa skill aiuta l'utente a sceglierli, adattarli e seguirne lo stato. Scrive solo documenti;
non modifica mai i sistemi.

## Regole

- **Allineamento, non certificazione.** Ogni documento e ogni tabella di corrispondenza
  prodotti devono dirlo. Non dica mai all'utente che è "conforme" o "certificato".
- I modelli sono punti di partenza in linguaggio semplice. Raccomandi una revisione legale /
  privacy / HR prima dell'adozione, e lo dica esplicitamente per le notifiche alle autorità di
  controllo e ai clienti.
- Compili i segnaposto (`[[...]]`) solo con fatti forniti dall'utente. Lasci come segnaposto
  ciò che non è noto e lo elenchi alla fine; non inventi mai nomi, numeri o scadenze.
- Le scadenze di notifica sono obblighi di legge: rimandi ai modelli dei conteggi per le
  violazioni e dica all'utente di confermare con un consulente legale.

## Scegliere i modelli in base al profilo dell'organizzazione

Usare `tools/axoltek/profiles.py` (`get_profile(id)["adminPack"]`):

| Profilo | Iniziare con |
|---|---|
| home | Uso accettabile dell'IA, segreti, richiamata contro i deepfake |
| small-office | + accesso MSP/RMM, checklist ClickFix |
| smb, msp, enterprise, regulated | L'intero pacchetto: `policies/`, `tabletops/`, `comms/` |

## Collegare le lacune ai documenti

| Rilievo / lacuna | Modello |
|---|---|
| Strumenti MCP con caratteri jolly, server MCP non vincolati a una versione, hook degli agenti nei repository (C14) | `policies/ai-agent-mcp-governance.md`, tabletop 3 |
| Chiavi di IA o cloud trapelate, nessun limite di spesa (C13) | `policies/secrets-and-api-key-management.md`, tabletop 2 |
| Patch lente per KEV / dispositivi perimetrali (C02, C03) | `policies/vulnerability-sla-policy.md`, `policies/poc-handling-policy.md`, tabletop 4 |
| Amministratori senza MFA resistente al phishing (C06, C08) | `policies/privileged-access.md`, tabletop 1 |
| Reset dell'help desk sulla sola parola di chi chiama, rischio deepfake (C15) | `comms/helpdesk-identity-verification.md`, `comms/deepfake-callback-protocol.md`, tabletop 5 |
| Esche ClickFix / incolla-comando (C15) | `comms/clickfix-endpoint-controls-checklist.md` |
| Egress dei server senza restrizioni, uso di API di IA da parte di processi sconosciuti (C10, C12) | `policies/egress-policy.md` |
| Accesso di terze parti / RMM (C06) | `policies/msp-rmm-third-party-access.md` |
| Backup raggiungibili e non testati (C19) | tabletop 6 |
| Nessun canale di divulgazione | `policies/vulnerability-disclosure-policy.md`, `policies/security.txt.sample` |
| Tempo di contenimento lento (C16) | tabletop 1 e punteggio di `tabletops/README.md` |

## Tabella di corrispondenza dei controlli

Usare `tools/axoltek/governance/crosswalk.py`: `controls_for_counter("C14")`,
`controls_for_check("F-INJECTION-PROBE")`, `build_ai_compliance_rows(report_model)`. I cataloghi
sono in `data/controls/`; ogni controllo ha una `confidence` (`high`, `medium`, `unverified`).
Mostrare le mappature `medium` e `unverified` con quell'etichetta.

## Condurre le esercitazioni tabletop

Seguire `docs/templates/tabletops/README.md`: RACI, tempistica degli inject, punteggio 0-2,
tempo per rilevare / decidere / contenere. Le esercitazioni tabletop sono solo discussione; non
toccano mai i sistemi in produzione.

## Framework e pacchetto di evidenze per l'auditor

I cataloghi di governance dell'IA (NIST AI RMF, ISO/IEC 42001, OWASP LLM Top 10, OWASP Agentic
Threats, MITRE ATLAS, Google SAIF, NZ PSR) alimentano le righe di conformità IA del report
tramite `build_ai_compliance_rows`. A parte NZ PSR, **non** sono chiavi per le viste delle
lacune per framework del report. Lì si possono scegliere solo i framework generali (ad esempio
ISO-27001-2022, SOC2-TSC, PCI-DSS-4.0.1, NIST-CSF-2.0, NZ-PSR, GDPR). Se l'utente chiede una
"vista delle lacune ISO 42001", lo spieghi e offra invece le righe di conformità IA più i
modelli di policy corrispondenti.

Quando un auditor chiede evidenze, indirizzi l'utente al pacchetto di evidenze per l'auditor.
Contiene il perimetro e il record dei permessi, il modo in cui sono stati svolti i controlli, i
rilievi mappati sui framework scelti e le impronte dei file di evidenza, così da poter rilevare
modifiche successive. È una consegna che rende evidente ogni manomissione, **non un parere di
audit né una certificazione**. I file di evidenza (che possono contenere dati personali) sono
esclusi per impostazione predefinita; li aggiunga con `--include-evidence` (e il documento di
autorizzazione con `--include-authorization-doc`) solo quando l'auditor ne ha bisogno e l'utente
è autorizzato a condividerli.

## Eseguirlo con Axoltek

**Tier:** Tier 1. Scegliere e compilare i modelli e condurre le esercitazioni tabletop non tocca
mai i sistemi in produzione. Nessuna scheda dell'interfaccia grafica compila i modelli al posto
Suo: questa parte è **solo metodologia, nessuna automazione integrata** (i modelli sono in
`docs/templates/`).

**Percorso nell'interfaccia grafica** (avviare l'interfaccia grafica con `tools/easy-run.ps1`):

| Che cosa | Scheda > etichetta | Help id (`data-help`) |
|---|---|---|
| Profilo dell'organizzazione (decide da quali modelli partire) | Difesa dagli avversari che usano l'IA > Profilo dell'organizzazione | `aad.profile` |
| Su quali framework il report mappa i rilievi | 04 · Deliverable & hub dirigenziale > Framework nel report | `frameworks` |
| Creare il pacchetto per l'auditor | 04 · Deliverable & hub dirigenziale > Framework nel report > Pacchetto di evidenze per l'auditor | `auditorpack` |
| Versioni del report per consiglio di amministrazione e autorità di controllo | Difesa dagli avversari che usano l'IA > Versioni del report per i destinatari | `aad.variants` |

**CLI** (dalla radice del repository, dopo `$env:PYTHONPATH='tools'` in PowerShell o
`PYTHONPATH=tools` in bash):

```
python -m axoltek.profiles show small-office
python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NZ-PSR
python -m axoltek.report.cli auditor-pack ./engagement --frameworks ISO-27001-2022 --lang en
python -m axoltek.governance.suggest_mappings --framework ISO-27001-2022 --only-new
```

`suggest_mappings` si limita a proporre mappature candidate che una persona deve esaminare; non
modifica mai da solo la mappa dei controlli.

**Dove finiscono i risultati:** i documenti compilati vanno dove l'utente conserva le policy
(suggerisca una cartella fuori dall'incarico, perché le policy gli sopravvivono). Le righe di
conformità IA sono in `report/posture-report.html`; il pacchetto è
`report/auditor-evidence-pack.zip`; la scelta del profilo è `org-profile.json` nella cartella
dell'incarico (mai in `scope.json`).

**Come verificare:** cerchi in ogni documento compilato i segnaposto `[[...]]` rimasti e li
elenchi per l'utente. Nel report, verifichi che ogni mappatura `medium` o `unverified` riporti
quell'etichetta. I test dei modelli e della tabella di corrispondenza si eseguono con
`python -m pytest tools/axoltek/tests/test_govern_admin_pack.py tools/axoltek/tests/test_govern_crosswalk.py -q`.

**Lingua.** Se l'utente scrive in italiano, risponda in italiano, usando la formulazione di
questo file e le etichette esatte dell'interfaccia grafica riportate nella tabella seguente.
Comandi, opzioni, nomi di file e nomi delle skill restano in inglese.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
<!-- labels:end -->