<!-- translation: lang=it source=plugins/governance-and-compliance/skills/compliance-framework-mapping/SKILL.md source-sha256=30ac705fe684 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Mappatura sui framework di conformità (Compliance Framework Mapping)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Questa skill spiega, con parole semplici, a quali controlli di un framework si riferisce un
rilievo e su quali controlli una scansione non può dire nulla. Non dà mai un verdetto di
superato o non superato su un framework e non dice mai che un controllo è soddisfatto. Solo un
auditor accreditato (e, per PCI DSS, un QSA o un ASV) può esprimere un parere di questo tipo.

Ogni output riporta l'etichetta **"Indicatore di allineamento, non certificazione"**. Mantenga
questa formulazione quando riassume i risultati per l'utente.

## Che cosa si può dire onestamente

- "Questi rilievi si riferiscono a questi controlli" (una mappatura).
- "Per questo controllo, la valutazione ha osservato una lacuna" oppure "non ha osservato
  lacune in ciò che ha testato".
- "Una scansione non può testare questo controllo; l'organizzazione deve fornire evidenze."
- "Questo controllo non è stato valutato in questo incarico."

## Che cosa non si deve mai dire

- "Conforme", "superato", "soddisfatto", "certificato", "attestato", "pronto per l'audit",
  "report SOC 2", "Dichiarazione di applicabilità" (Statement of Applicability), "scansione
  ASV" o "valutazione QSA".
- Una percentuale di conformità. La vista delle lacune riporta una cifra di **copertura
  tecnica**: la quota di controlli tecnicamente testabili che sono stati effettivamente
  testati. La indichi sempre con la sua etichetta e spieghi che non è un punteggio.

## I framework inclusi

I cataloghi si trovano in `data/controls/` (schema `axoltek.control-catalog/2`, oppure `/1` per
CIS v8, Essential Eight, NZ PSR e i cataloghi dell'IA). Ciascuno contiene gli ID dei controlli
più **titoli brevi scritti da Axoltek** (al massimo 90 caratteri). Non viene distribuito alcun
testo di ISO, AICPA, PCI SSC o CIS. Se l'utente ha bisogno della formulazione ufficiale, deve
leggerla nella propria copia dello standard con licenza.

| Chiave del framework (usare esattamente) | Che cos'è | Note |
|---|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022, tutti i 93 controlli dell'Allegato A più le clausole 4-10 | Le clausole sono solo riferimenti (una scansione non può testarle) |
| `SOC2-TSC` | AICPA SOC 2 Trust Services Criteria (2017, punti di attenzione rivisti nel 2022) | Evidenze di preparazione, mai un report SOC 2 |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 | Molti controlli si applicano solo all'ambiente dei dati dei titolari di carta (vedere sotto). Alcuni numeri di requisito sono contrassegnati *(riferimento da verificare)* |
| `NIST-CSF-2.0` | NIST Cybersecurity Framework 2.0 | Lo **hub** a cui rimandano tutti gli altri cataloghi |
| `NZ-Privacy-Act-2020` | NZ Privacy Act 2020: IPP1-13, IPP3A e obblighi in caso di violazione della Parte 6 | Gli ID degli obblighi in caso di violazione riportano `ref_status: "verify"` finché i numeri di sezione non sono confermati |
| `GDPR` | Articoli del GDPR dell'UE su sicurezza, responsabilizzazione, violazioni e trasferimenti | L'art. 32(1)(d) è solo `partial`: un incarico è un singolo test, non un processo regolare |
| `MX-LFPDPPP-2025` | LFPDPPP del Messico (DOF 2025-03-20), ID basati sui principi | Numeri degli articoli ancora da verificare. Citare sempre la data del DOF, perché la legge del 2010 ha lo stesso nome |
| `NZISM-NZPA`, `NZ-PSR`, `HIPAA-Security`, `ASD-Essential-Eight`, `CIS-Controls-v8` | Altri framework con una vista delle lacune | Le righe CIS riportano solo numeri e nostri nomi brevi |

`ISO-IEC-42001-2023`, `NIST-AI-RMF-1.0`, `OWASP-LLM-Top10-2025`, `OWASP-Agentic-Threats`,
`MITRE-ATLAS` e `Google-SAIF` sono cataloghi di governance dell'IA; per questi usi la skill
`ai-governance-admin-pack`.

**Traduzioni.** Oggi i titoli dei controlli sono dati in inglese. Una mappa dei titoli per
lingua è prevista per i file di catalogo in una versione futura. Fino ad allora, traduca la
spiegazione per l'utente ma mantenga in inglese gli ID dei controlli e le chiavi dei framework.

## Come funziona la mappatura

1. **Mappa controllo-verifica** (`data/check-control-map.json`, schema
   `axoltek.check-control-map/2`). Ogni ID di verifica (esatto, o un glob come `vuln-osv-*`)
   elenca i controlli per cui fornisce evidenze, per framework, come `direct` oppure
   `supporting`. Ogni voce è mappata su NIST CSF 2.0, e su ISO, SOC 2 e PCI, oppure fornisce
   un motivo `na` onesto.
2. **Solo un'evidenza diretta determina uno stato.** Le mappature `supporting` e i controlli
   solo "possibilmente correlati (tramite l'hub NIST CSF)" sono mostrati come contesto e non
   cambiano mai uno stato.
3. **I rilievi non mappati vengono elencati come non mappati.** Lo strumento non indovina mai
   un controllo.

### Stati della vista delle lacune (uno per controllo, vale la prima regola che corrisponde)

| Stato | Significato in parole semplici |
|---|---|
| `not_assessable` | Una scansione non può testarlo (policy, persone, contratti). L'organizzazione deve fornire evidenze. |
| `out_of_cde_scope` | Solo PCI: si applica all'ambiente dei dati dei titolari di carta, e nessun host nel perimetro è contrassegnato come parte di esso. |
| `gap_observed` | Un rilievo (ancora aperto) o una verifica non superata è mappato direttamente su questo controllo. |
| `partial_evidence` | Una verifica è stata superata, ma una scansione può coprire solo una parte di questo controllo. |
| `no_gap_observed` | Ogni verifica mappata direttamente ed eseguita è stata superata. **Non** significa "conforme": copre solo ciò che è stato testato. |
| `coverage_unknown` | Le verifiche sono mappate, ma nessuna ha lasciato un record di risultato. |
| `not_assessed` | Nessuna mappatura diretta, oppure le verifiche mappate sono andate in errore o sono state saltate. |

### PCI DSS: ambiente dei dati dei titolari di carta (CDE)

I controlli contrassegnati come solo CDE mostrano `out_of_cde_scope`, a meno che il file del
perimetro non contrassegni come CDE gli host nel perimetro. Chieda all'utente quali host
conservano, elaborano o trasmettono dati di carte, poi gli faccia registrare l'informazione in
`scope.json` sotto `reporting.cde.hosts` (indirizzi IP) o `reporting.cde.cidrs`. Un host CDE
conta solo se è anche nel perimetro. Non tiri mai a indovinare quali host siano CDE.

## Eseguirlo con Axoltek

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS), scelga l'incarico e vada alla scheda **Deliverable** (chiave
dell'etichetta `gui.card_deliverables`, help id `deliverables`). In **Framework nel report**
(`wiz.fw_title`, help id `frameworks`):

1. Selezioni i framework che l'utente segue. L'elenco mostra la versione di ciascun catalogo e
   quanti controlli una scansione può testare.
2. Prema **Salva la scelta dei framework** (`wiz.fw_save`). Questo scrive solo
   `reporting.frameworks` nel `scope.json` dell'incarico.
3. Generi il report come di consueto. Ora contiene una sezione di vista delle lacune per ogni
   framework scelto.

Se l'utente non salva nulla, il report usa il valore predefinito del profilo della sua
organizzazione (`data/org-profiles.json`), oppure non mostra sezioni sui framework.

**CLI.** Eseguire dalla cartella `tools/` (è la radice di importazione Python), oppure
impostare `PYTHONPATH=tools` dalla radice del repository.

| Attività | Comando |
|---|---|
| Report con viste delle lacune per i framework scelti | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,SOC2-TSC,PCI-DSS-4.0.1` |
| Lo stesso, in un'altra lingua | aggiungere `--lang de` (en, es, fr, de, it, pt, ja, ko, zh-Hans, zh-Hant) |
| Anche la vista per il consiglio di amministrazione o per l'autorità di controllo | aggiungere `--variant board` oppure `--variant regulator` |
| Manutentore: suggerire nuove mappature da esaminare | `python -m axoltek.governance.suggest_mappings --framework PCI-DSS-4.0.1 --out review.csv --only-new` |

Le chiavi di `--frameworks` devono corrispondere esattamente a un catalogo caricato (la tabella
sopra); tutto il resto viene rifiutato. `suggest_mappings` scrive solo un CSV di revisione con i
candidati trovati tramite l'hub NIST CSF. Non modifica mai `data/check-control-map.json`: una
persona esamina ogni riga e modifica la mappa a mano.

**Dove finiscono i risultati.** Le viste delle lacune si trovano in
`<engagement>/report/posture-report.html` e `.md` (e in eventuali file di variante). La scelta
dei framework è in `scope.json`.

**Tier.** Tier 1. Legge solo file locali (cataloghi, mappa, modello del report e risultati delle
verifiche). Non tocca mai la rete né un obiettivo.

**Come verificare il risultato.** Apra la sezione dei framework del report e verifichi che:
l'etichetta "Indicatore di allineamento, non certificazione" sia presente; i controlli che una
scansione non può testare mostrino `not_assessable`; la cifra di copertura abbia la sua
etichetta; e compaia un elenco "Rilievi non mappati su un controllo di framework" se qualche
rilievo non ha mappatura.

## Regole

- La mappatura è una guida formulata con parole di Axoltek. Lo dica ogni volta che i risultati
  vanno a un cliente, a un auditor o al consiglio di amministrazione.
- Non copiare mai testo di uno standard in un rilievo, una mappatura, un catalogo o una risposta
  in chat, nemmeno da una copia con licenza in possesso dell'utente. Citare invece l'ID del
  controllo.
- Trattare *(riferimento da verificare)* con onestà: dire all'utente che l'ID potrebbe ancora
  cambiare.
- Per un parere formale, indirizzare l'utente a un auditor accreditato (un organismo di
  certificazione ISO 27001, uno studio CPA per SOC 2, un QSA o ASV per PCI DSS, o un avvocato
  esperto di privacy per le leggi sulla privacy).
- Per consegnare le evidenze a un auditor, usare la skill `auditor-evidence-pack`.
- Per le richieste sulla privacy relative ai dati dell'incarico stesso, usare la skill
  `privacy-dsar-pii-retention`.

Maggiori dettagli: [docs/COMPLIANCE.md](../../../../../docs/COMPLIANCE.md) e
[docs/COMPLIANCE-AND-CERTIFICATIONS.md](../../../../../docs/COMPLIANCE-AND-CERTIFICATIONS.md).

---

**Lingua.** Se l'utente scrive in italiano, risponda in italiano, usando la formulazione di
questo file e le etichette esatte dell'interfaccia grafica riportate nella tabella seguente.
Comandi, opzioni, nomi di file e nomi delle skill restano in inglese.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
| `wiz.fw_title` | Frameworks in the report | Framework nel report |
| `help.frameworks.title` | Frameworks in the report | Framework nel report |
| `wiz.fw_save` | Save framework choice | Salva la scelta dei framework |
<!-- labels:end -->