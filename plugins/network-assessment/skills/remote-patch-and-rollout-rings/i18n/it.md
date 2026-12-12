<!-- translation: lang=it source=plugins/network-assessment/skills/remote-patch-and-rollout-rings/SKILL.md source-sha256=769266c94f31 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Patch da remoto e anelli di distribuzione

Sapere cosa manca è metà del lavoro. L'altra metà è applicare le patch senza bloccare
l'attività: prima un piccolo gruppo, attendere, verificare, poi allargare, entro finestre di
manutenzione concordate e con una via di ritorno. Questa skill costruisce quel piano.
Non lo esegue mai.

**Prerequisiti:** ambito superato, esistono rilievi sulle patch (da `patch-and-eol-review`,
`vulnerability-scanning` o `credentialed-host-collection`) e l'attività si svolge secondo
`safety-ruleset`. La pianificazione è Tier 1. Qualsiasi modifica a un sistema è Tier 2 (Tier
3 per gli asset da non toccare mai automaticamente) e passa per il percorso di approvazione
umana.

## Misurare

1. **Questo computer:** livello di patch del sistema operativo locale, giorni dall'ultimo
   aggiornamento, aggiornamenti in attesa.
2. **Altri host Windows:** la raccolta WinRM con credenziali legge build, ultimo hotfix e
   aggiornamenti Windows Update in attesa (Windows Update viene solo *interrogato*, mai
   installato). Tier 2; vedere `credentialed-host-collection`. Gli host Linux riportano allo
   stesso modo le versioni dei pacchetti tramite SSH.

## Stabilire le priorità con la corsia rapida KEV

- Le CVE sfruttate attivamente (CISA KEV) su asset in ambito diventano voci di emergenza con
  un conto alla rovescia SLA: 24 ore se è noto l'uso da parte di ransomware, 48 ore se
  esposte su Internet, 7 giorni se interne (si applica la più breve; il titolare può
  modificarle). Il conto parte quando la voce viene vista per la prima volta e sopravvive alle
  nuove esecuzioni.
- Una proof of concept pubblica da sola non aumenta mai la priorità.
- Gli asset da non toccare mai automaticamente (domain controller, server di backup,
  hypervisor, OT) sono segnalati su ogni voce.

## Pianificare la distribuzione

- **Anelli.** Gli anelli predefiniti sono `pilot` (osservazione di 24 h, nessun errore
  consentito), `broad` (osservazione di 48 h, 95% di successo) e `prod`. Un asset entra in un
  anello per scelta esplicita, per tag, per classe di asset, oppure finisce nell'ultimo
  anello.
- **Finestre di manutenzione.** Ogni anello ha una finestra (predefinita: ogni giorno alle
  02:00 UTC per 3 ore). Un fuso orario mancante o sconosciuto conta come finestra chiusa.
- **Decisione per voce.**
  - `auto_eligible` solo quando valgono **tutte** le condizioni: KEV o critica, la classe di
    asset è nell'elenco consentiti (allow-list) dell'operatore (vuoto per impostazione
    predefinita, quindi nulla è idoneo finché qualcuno non indica classi a basso rischio), la
    finestra è aperta e l'asset non è da non toccare mai automaticamente. Anche in quel caso
    viene eseguita solo tramite il runner Tier 2 con un'approvazione della policy firmata, mai
    su decisione di un'IA.
  - `approval_required`: tutto il resto; una persona nominata approva al Tier 2, oppure al
    Tier 3 con un ticket di modifica e una seconda approvazione per gli asset da non toccare
    mai automaticamente.
  - `blocked`: il comando di catalogo scelto non può essere usato in sicurezza (il catalogo
    non è firmato o è alterato, un parametro non è valido o il passaggio di ripristino non può
    essere preparato); il motivo viene indicato. Le voci senza comando di catalogo ricevono
    invece indicazioni scritte basate sugli avvisi del fornitore.
- **Ogni passaggio è già scritto.** Snapshot o punto di ripristino, controllo preliminare,
  prova senza modifiche, comando, controllo successivo e ripristino provengono dal catalogo
  di rimedio firmato. Un controllo successivo non superato significa ripristinare; un anello
  viene promosso solo dopo il tempo di osservazione e il tasso di successo previsti.

## Registrare i rilievi e passare le consegne

Le carenze di patch restano rilievi in forma `risk-scoring`. Il piano di distribuzione è un
allegato usato dal processo di modifica del titolare: indichi anello, finestra e approvatore
per ogni voce e dichiari chiaramente che non è stato installato nulla. Passi le modifiche
approvate a `remediation-plans-and-change-tickets`; associ a Essential Eight "Patch
Applications" e "Patch Operating Systems" e a CIS Control 7.

## Salvaguardie

- La pianificazione non modifica mai un sistema. Installare, riavviare o ripristinare è Tier
  2 con un'approvazione nominata legata al comando esatto; gli asset da non toccare mai
  automaticamente richiedono il Tier 3.
- Le approvazioni scadono (24 ore, 4 ore al Tier 3) e decadono se il comando o il catalogo
  cambiano dopo l'approvazione.
- Un catalogo non firmato o alterato fornisce comunque indicazioni scritte, ma ogni percorso
  di esecuzione rifiuta.

## Eseguirlo con Axoltek

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS).

- **Stato di aggiornamenti e patch** (chiave dell'etichetta `gui.patch_title`, help id
  `patch`): **Controlla ora lo stato degli aggiornamenti** (`gui.patch_check`) per questo
  computer.
- **Guardare dentro i propri computer (controlli con credenziali)** (`wiz.cw_title`, help id
  `cred.wizard`) per gli altri host (Tier 2).
- **04 · Deliverable & hub dirigenziale** (`gui.card_deliverables`, help id
  `deliverables`): **Piano di risoluzione (Tier 1 e 2)** (`gui.deliv_remediation`) mostra i
  passaggi di correzione.
- **Non esiste ancora un pulsante dell'interfaccia grafica per il piano degli anelli.** Il
  server dell'interfaccia grafica ha un endpoint in sola lettura, ma nessuna scheda lo usa;
  usi la CLI qui sotto.

**CLI.** Eseguire dalla radice del repository; i moduli `python -m` si eseguono dalla
cartella `tools`.

| Attività | Comando |
|---|---|
| Stato delle patch di questo computer | `python -m axoltek.patch.os_patch --engagement ../engagement` |
| Host Windows tramite WinRM (Tier 2, accesso dal percorso di esecuzione dell'interfaccia grafica) | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| Aggiornare CISA KEV e altre informazioni sulle minacce | `./tools/Update-Utilities.ps1 -UpdateThreatIntel` |
| Voci di emergenza KEV con conto alla rovescia SLA (offline) | `python -m axoltek.intel.kev_fastlane ../engagement` (aggiungere `--delta-only` per le voci KEV aggiunte di recente) |
| Anteprima del piano degli anelli (stampa JSON, non scrive alcun file di piano) | `python -c "import json; from axoltek.patch.rings import plan_from_engagement; from axoltek.remediation.catalogue import load_catalogue; e='../engagement'; print(json.dumps(plan_from_engagement(e, catalogue=load_catalogue(engagement_dir=e), write=False), indent=2))"` |
| Elencare i comandi di rimedio firmati | `python -m axoltek.remediation list` |
| Verificare la firma del catalogo | `python -m axoltek.remediation verify --engagement ../engagement` |

Per modificare anelli, finestre o l'elenco consentiti per le patch automatiche, scriva
`patch/rings.json` nella cartella dell'incarico, ad esempio
`{"windows": [{"name": "default", "timezone": "Pacific/Auckland", "days": ["sat"], "start": "22:00", "duration_minutes": 240}], "auto_patch": {"allowed_asset_classes": []}}`.
Un file malformato fa tornare alle impostazioni predefinite sicure e il piano lo segnala.

**Dove finiscono i risultati (cartella dell'incarico).**

- `assets/patch-posture.json`, `assets/remote-patch-results.json`, `findings/F-PATCH-*.md`,
  `findings/f-patch-remote-*.md`.
- `intel/kev-emergency.json` (voci di emergenza e conti alla rovescia SLA) e
  `intel/kev-version-checks.json`.
- `patch/rings.json` (le Sue impostazioni), `patch/remediation-map.json` (facoltativo: quale
  comando di catalogo corregge quale CVE, scelto da una persona), `patch/rollout-plan.json`
  (solo quando un piano viene salvato) e `patch/rings-audit.jsonl` (registro concatenato con
  hash). Nota: anche un'anteprima aggiunge una riga `plan_generated` a questo registro.
- `approvals.json`: approvazioni Tier 2 e Tier 3.

**Tier.** Misurare questo computer, la corsia KEV e la pianificazione sono Tier 1. La
raccolta con credenziali è Tier 2. Eseguire qualsiasi patch, riavvio o ripristino è Tier 2
con un'approvazione nominata, Tier 3 per gli asset da non toccare mai automaticamente. Non
chieda mai all'utente di digitare una password nella chat.

**Come verificare.** Il piano inizia con un banner `REVIEW-BEFORE-RUN` e un riepilogo
(`auto_eligible`, `approval_required`, `blocked`, `never_auto_touch`). Controlli che ogni
asset da non toccare mai automaticamente mostri `required_tier: 3`, che `catalogue_signed`
sia true prima che qualcuno approvi una modifica e che `patch/rings-audit.jsonl` registri ogni
piano.

---

**Lingua.** Risponda nella lingua dell'utente. Comandi, opzioni, nomi di file e nomi delle
skill restano in inglese. Il file `SKILL.md` in inglese fa fede.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.patch_title` | Patch & Update Status | Stato di aggiornamenti e patch |
| `help.patch.title` | Patch & Update Status | Stato di aggiornamenti e patch |
| `gui.patch_check` | Check my patch status now | Controlla ora lo stato degli aggiornamenti |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Guardare dentro i propri computer (controlli con credenziali) |
| `help.cred.wizard.title` | Look inside your computers | Guardare dentro i propri computer |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
| `gui.deliv_remediation` | Remediation Plan (Tier 1 & 2) | Piano di risoluzione (Tier 1 e 2) |
<!-- labels:end -->
