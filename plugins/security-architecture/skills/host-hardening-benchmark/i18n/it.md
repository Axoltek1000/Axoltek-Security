<!-- translation: lang=it source=plugins/security-architecture/skills/host-hardening-benchmark/SKILL.md source-sha256=fd8f0caa4d72 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Benchmark di hardening degli host (Host Hardening Benchmark)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Aggiornato e supportato non significa rinforzato. Un host con tutte le patch può comunque
avere impostazioni predefinite insicure: servizi inutili, protocolli deboli, diritti di
amministratore locale troppo estesi, registrazione scarsa. Questa skill confronta la
configurazione con benchmark riconosciuti e trasforma il divario in rilievi con punteggio,
a complemento di `patch-and-eol-review` (che copre l'aggiornamento delle versioni, non le
impostazioni).

**Prerequisiti:** il controllo del perimetro è superato; gli host da analizzare e le baseline
sono in `engagement/scope.md`; è disponibile un accesso con credenziali o una configurazione
esportata; si opera nel rispetto di `safety-ruleset`. Valutare una configurazione che
l'organizzazione ha già esportato, e rivalutare evidenze già raccolte, è Tier 1. Accedere agli
host per leggerne le impostazioni (la raccolta con credenziali WinRM/SSH di Axoltek) è
**Tier 2**: richiede il record di autorizzazione scritto e un'esecuzione Tier-2 approvata
(vedere `credentialed-host-collection`). Tutto ciò che modifica un'impostazione è fuori dal
perimetro di questa skill.

## Valutare rispetto a un benchmark

1. **Scegliere la baseline di riferimento per ogni piattaforma.** CIS Benchmarks o DISA STIG
   per il sistema operativo/ruolo; la gold image dell'organizzazione, se esiste. Registrare
   benchmark, versione e profilo (ad es. CIS Level 1 o Level 2) usati.
2. **Eseguire la valutazione in sola lettura.** Strumenti (gestiti dal team, a titolo di
   esempio): CIS-CAT (Lite gratuito / Pro con iscrizione), Lynis per Unix/Linux, OpenSCAP con
   contenuti SCAP, e Microsoft Security Compliance Toolkit + Policy Analyzer per confrontare i
   GPO di Windows con le baseline Microsoft.
3. **Riportare un punteggio di benchmark, non solo un elenco superato/non superato.**
   Percentuale di conformità per classe di host, con i controlli falliti raggruppati per causa
   principale.

## Cercare le impostazioni deboli più comuni

- Servizi non necessari e protocolli obsoleti attivi (SMBv1, TLS 1.0/1.1, LLMNR/NBT-NS).
- Diritti di amministratore locale eccessivi o non gestiti; nessuna gestione delle password
  dell'amministratore locale in stile LAPS.
- Policy di registrazione/audit scarsa o assente; nessuna registrazione della riga di comando o
  di PowerShell.
- Blocco schermo e timeout di inattività non applicati; Secure Boot / measured boot
  disattivati.
- Lacune di hardening di applicazioni e sistema operativo: host di script senza restrizioni e
  macro di Office non bloccate o non limitate a fonti attendibili/firmate.

## Registrare i rilievi

Scrivere ciascun rilievo in `engagement/findings/` secondo lo schema di `risk-scoring`: che
cosa, dove (conteggi mascherati per classe di host), evidenza (ID del controllo del benchmark +
valore misurato), impatto sul business, risoluzione (la modifica specifica dell'impostazione o
la baseline da applicare) e riferimenti ai framework (CIS Benchmarks e CIS Control 4 "Secure
Configuration", DISA STIG, ASD Essential Eight "User Application Hardening" / "Configure
Microsoft Office Macro Settings" / hardening del sistema operativo, hardening dei sistemi NZISM,
NIST CSF Protect). Passare i punteggi di conformità a `maturity-benchmark`; assegnare il
punteggio tramite `risk-scoring`.

## Tutele

- Questa skill valuta solo la configurazione; non applica, non ripristina e non testa l'effetto
  di alcuna impostazione. Valutare le evidenze raccolte è Tier 1; raccoglierle accedendo agli
  host è Tier 2. La risoluzione passa dal processo di gestione delle modifiche
  dell'organizzazione, sulla sua baseline.
- Preferire letture locali con credenziali alle deduzioni da remoto; annotare quando
  un'impostazione non ha potuto essere confermata invece di tirare a indovinare.
- L'output del benchmark indica host deboli specifici: trattarlo secondo `safety-ruleset` e
  registrare ogni scansione in `activity-log.md`.

## Eseguirlo con Axoltek

Axoltek include proprie regole di hardening in sola lettura (21 per Windows, 16 per Linux,
formulate da Axoltek) in `data/hardening/windows.json` e `data/hardening/linux.json`. Vengono
valutate sulle impostazioni lette dai collettori con credenziali. I riferimenti ai benchmark
nelle regole (`refs`) sono solo identificatori e vengono forniti come non verificati: i rilievi
li mostrano come "(riferimento incrociato non verificato)" finché qualcuno non li controlla su
una copia del benchmark con licenza. Non presenti il risultato come punteggio CIS-CAT o come
risultato di benchmark certificato.

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS).

1. **02 · Livello di esecuzione & governance** (`gui.card_tier`, help id `tier`): scelga
   Tier 2. Accedere agli host è un'azione Tier 2.
2. **Guardare dentro i propri computer (controlli con credenziali)** (`wiz.cw_title`, help id
   `cred.wizard`): segua i cinque passi. Il passo 1 registra il permesso scritto
   (`cred.permission`, `cred.authrecord`). Il passo 2 imposta la profondità per Windows
   (`cred.windows_depth`) e l'accesso Linux (`cred.linux`). Il passo 3 chiede all'utente di
   confermare l'impronta di identità di ciascun server Linux (`cred.hostkeys`). Il passo 4 è
   l'elenco consentiti sudo, facoltativo e disattivato per impostazione predefinita
   (`cred.sudo`). Il passo 5 riepiloga l'esecuzione (`cred.review`).
3. Prema **Avvia valutazione sicurezza** (`gui.btn_run`, help id `run.controls`).
4. Legga l'esito per ciascun computer in **Risultati con credenziali** (`wiz.cw_res_title`,
   help id `cred.results`). **Ricontrolla con i dati più recenti sulle vulnerabilità**
   (`wiz.cw_rematch_btn`) riesegue offline le regole di hardening, senza un nuovo accesso.

I dati di accesso si digitano solo nei campi dell'interfaccia grafica. Non chieda mai
all'utente di digitare o incollare in chat una password, una chiave o una passphrase. Per
Linux è preferito l'accesso con chiave e non esiste alcuna opzione con password.

**CLI.** Eseguire dalla radice del repository. Prima dei comandi `python -m axoltek...`,
impostare `$env:PYTHONPATH='tools'` in PowerShell o `PYTHONPATH=tools` in bash.

| Attività | Comando |
|---|---|
| Raccogliere le impostazioni durante un'esecuzione Tier 2 | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>"` (un'esecuzione Tier 2 effettiva attiva i collettori con credenziali; i dati di accesso provengono da variabili d'ambiente che l'operatore imposta nella propria shell, mai dalla chat o dalla riga di comando) |
| Rivalutare le regole offline (nessun contatto con gli obiettivi) | `python -m axoltek.patch.hardening_rules <eng>` |
| Usare un'altra cartella di regole | `python -m axoltek.patch.hardening_rules <eng> --rules-dir <folder>` |
| Controllare solo i file delle regole | `python -m axoltek.patch.hardening_rules --validate-only` |
| Ricontrollo offline di tutto (vulnerabilità, fine supporto, hardening); la forma con il runner rigenera anche il report | `./tools/runner/run-engagement.ps1 -EngagementDir <eng> -ScopePath <eng>/scope.json -RematchOnly` oppure `python -m axoltek.intel.host_vuln_match <eng> --rematch` |
| Generare il report | `python -m axoltek.report.cli render <eng>` |

**Dove finiscono i risultati.** Impostazioni raccolte: `<eng>/assets/host-config.json`. Ogni
comando remoto eseguito dal collettore:
`<eng>/evidence/credentialed/<run_id>/commands.jsonl`. Un rilievo raggruppato per ogni regola
non superata: `<eng>/findings/f-harden-NN-*.md` (`F-HARDEN-NN`,
`confidence: confirmed (credentialed)`). Un risultato per ogni regola, compresi i superati:
`<eng>/evidence/check-results.jsonl`. Il report li mostra nel flusso di lavoro degli endpoint
in `<eng>/report/`.

**Tier.** La raccolta è Tier 2 (autorizzazione scritta, esecuzione approvata, approvazione
della chiave host per Linux, sudo solo con il doppio consenso). La valutazione delle regole è
Tier 1 e offline.

**Come verificare.** Il comando stampa `hardening: N finding(s)`. Apra
`evidence/check-results.jsonl` e verifichi che ogni regola abbia un risultato. Una regola
mostra `not_evaluated` quando l'impostazione non ha potuto essere letta: lo riporti come "non
verificato", mai come superato. Se un host manca da `host-config.json`, il suo accesso non è
riuscito; il motivo è in **Risultati con credenziali**.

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
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Guardare dentro i propri computer (controlli con credenziali) |
| `help.cred.wizard.title` | Look inside your computers | Guardare dentro i propri computer |
| `gui.btn_run` | Run Security Assessment | Avvia valutazione sicurezza |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Avvia, Arresto di emergenza e Ricomincia da capo |
| `wiz.cw_res_title` | Credentialed results | Risultati con credenziali |
| `help.cred.results.title` | Credentialed results | Risultati con credenziali |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | Ricontrolla con i dati più recenti sulle vulnerabilità |
<!-- labels:end -->
