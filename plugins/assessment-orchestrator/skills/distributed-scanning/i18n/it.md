<!-- translation: lang=it source=plugins/assessment-orchestrator/skills/distributed-scanning/SKILL.md source-sha256=a98bcdb3ebbb status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Scansione distribuita (più sedi, un unico report)

Alcune reti non si possono vedere da un unico punto: una sede centrale, una VLAN del data
center e una filiale, ciascuna dietro il proprio firewall. La scansione distribuita colloca un
piccolo computer **collettore** all'interno di ogni segmento e mantiene un solo
**aggregatore** al centro. Ogni collettore esegue l'incarico ordinario e protetto per la
propria porzione dell'ambito. L'aggregatore legge soltanto ciò che i collettori inviano,
verifica che nulla sia stato modificato durante il trasferimento e costruisce un unico report.

**Prerequisiti:** `scope-and-authorization` è stato superato per **l'intero** perimetro e
l'ambito principale è firmato da una persona. Ogni collettore rispetta `safety-ruleset`
esattamente come un'esecuzione locale.

## L'idea di sicurezza in una riga

La distribuzione **suddivide** l'ambito autorizzato; non lo **amplia** mai. Una porzione che
indica un qualsiasi indirizzo fuori dall'ambito principale fa rifiutare l'intera
suddivisione, senza alcun output parziale. Il controllo di ogni collettore applica poi la
propria porzione come qualsiasi ambito locale.

Che cosa si applica invariato a ogni collettore: l'elenco degli elementi fuori ambito, il
limite di velocità, la finestra di test e i periodi di blocco, la conservazione dei dati, la
governance Tier-3, il flag `STOP` (per collettore), il controllo per la raccolta con
credenziali (`credentialedScope`, il record `authorization` e la scelta del framework) e il
registro delle evidenze, solo in aggiunta e concatenato con hash.

Che cosa non viaggia mai in una porzione o in un pacchetto: password, chiavi o passphrase.
L'operatore di ogni collettore inserisce i dati di accesso per la propria esecuzione,
nell'interfaccia grafica o nel proprio terminale. Non li chieda mai nella chat.

## Come funziona

1. **Pianificare la suddivisione.** Scrivere `scope.master.json` (schema
   `axoltek.distributed-scope/1`): l'intero perimetro autorizzato più un elenco `collectors`
   che assegna a ogni collettore un `id`, un'etichetta `site` e i relativi `inScopeCidrs` /
   `inScopeHosts`. Una persona lo esamina.
2. **Approvare le identità dei server una sola volta, centralmente (solo controlli Linux con
   credenziali).** Le chiavi host SSH vengono approvate sull'incarico principale. La
   suddivisione consegna a ogni collettore solo le chiavi approvate dei propri host e lega
   quel file alla porzione firmata, quindi un file di chiavi sostituito durante il
   trasferimento blocca il collettore SSH. Un collettore la cui porzione è arrivata con delle
   chiavi non può approvare nuove chiavi in locale: approvarle sull'incarico principale e
   suddividere di nuovo.
3. **Suddividere e firmare.** `New-CollectorScope.ps1` scrive un `<id>/scope.json` per
   collettore e, con `-SignWith`, firma ciascuno con la chiave dell'operatore, così il
   controllo del collettore verifica la firma prima dell'esecuzione. Firmare sempre: una
   cartella di porzione non firmata potrebbe essere manomessa durante il trasferimento.
4. **Eseguire ogni collettore.** Copiare la porzione sul collettore ed eseguire lì l'incarico
   normale (interfaccia grafica o `run-engagement.ps1`). Le regole dei tier valgono per
   collettore: le attività Tier-2 richiedono l'approvazione di una persona di quel collettore.
5. **Esportare un pacchetto firmato.** `Export-CollectorBundle.ps1` impacchetta l'incarico
   completato (porzione dell'ambito, catena e file delle evidenze, asset, rilievi, registro
   delle attività) in un unico `.tgz` e ne firma il manifesto con la chiave del collettore.
   Rifiuta di scrivere in una cartella sincronizzata con il cloud.
6. **Spostare i pacchetti offline.** Copiare i file `.tgz` sull'aggregatore tramite supporti
   rimovibili o un altro trasferimento di file approvato. Un trasporto di rete tra collettori
   e aggregatore non è ancora disponibile.
7. **Aggregare.** `Invoke-Aggregator.ps1` verifica la firma di ogni pacchetto rispetto alla
   chiave pubblica registrata per quel collettore, ricontrolla l'hash del contenuto, percorre
   la catena di hash delle evidenze e ricalcola l'hash di ogni file. Un pacchetto che non
   supera un controllo viene **messo in quarantena** ed escluso dal report, e il codice di
   uscita è diverso da zero. I pacchetti validi vengono uniti per collettore
   (`evidence/collectors/<id>/`, `assets/<id>/` e file `findings/<id>__<name>`), la catena di
   ogni collettore viene conservata byte per byte e l'aggregatore scrive sopra la propria
   catena di riferimenti. Esegue poi la corrispondenza offline delle vulnerabilità sui dati
   uniti (nessun contatto con gli obiettivi) e costruisce un unico report con una sezione
   sulla copertura per collettore.

## Report onesto

- Indichi quali collettori sono stati accettati e quali messi in quarantena, e perché. Una
  sede in quarantena **non è valutata** in questo report, non è "pulita".
- Gli "intervalli valutati" complessivi sono l'unione di ciò che i collettori hanno
  effettivamente eseguito, mai l'ambito principale per impostazione predefinita.
- Gli host che un collettore ha trovato fuori dalla propria porzione restano **proposte** su
  quel collettore. Per includerli, una persona amplia l'ambito principale e suddivide di
  nuovo.
- Una firma dimostra che un pacchetto proviene dal detentore della chiave di quel collettore
  e non è stato modificato in seguito. Non dimostra che il computer collettore stesso fosse
  affidabile.

## Eseguirlo con Axoltek

**Percorso nell'interfaccia grafica.** Nell'interfaccia grafica non esiste ancora una scheda
per la scansione distribuita. Ogni collettore usa la normale interfaccia grafica per la
propria esecuzione (**01 · Ambito & incarico**, `gui.card_scope`, help id `scope`; **Avvia
valutazione sicurezza**, `gui.btn_run`, help id `run.controls`), con la propria porzione
copiata come `scope.json` dell'incarico. Oggi suddivisione, esportazione e aggregazione sono
passaggi da riga di comando.

**CLI.** Eseguire dalla radice del repository (i comandi `python -m` da `tools/`):

| Passaggio | Comando |
|---|---|
| Suddividere l'ambito principale (con blocco in caso di errore) e firmare ogni porzione | `./tools/runner/New-CollectorScope.ps1 -MasterPath <master>/scope.master.json -OutDir <slices folder> -SignWith <operator key PEM> -PromptPassphrase` |
| Stessa suddivisione senza firma (solo laboratorio) | `python -m axoltek.distributed.scope_split <master>/scope.master.json <slices folder>` |
| Eseguire su ogni collettore: prima il piano, poi l'esecuzione | `./tools/runner/run-engagement.ps1 -EngagementDir <folder> -ScopePath <folder>/scope.json`, poi aggiungere `-Execute` |
| Esportare il pacchetto firmato su ogni collettore | `./tools/runner/Export-CollectorBundle.ps1 -EngagementDir <folder> -CollectorId <id> -OutDir <bundle folder> -Site <site label> -KeyPath <collector key PEM> -PromptPassphrase` |
| Verificare un pacchetto prima di inviarlo | `python -m axoltek.distributed.bundle verify --bundle <file>.tgz --collector-id <id> --pubkey <collector public key PEM>` |
| Aggregare e costruire un unico report | `./tools/aggregator/Invoke-Aggregator.ps1 -TrustFile <collectors.trust.json> -MergedDir <merged folder> -RenderHtml <bundle1>.tgz <bundle2>.tgz` |
| Verificare qualsiasi catena di evidenze | `python -m axoltek.distributed.chain_verify <folder>/evidence/evidence-manifest.jsonl` |
| Esecuzione di prova con dati fittizi (nessuna scansione, non è un deliverable) | `python -m axoltek.distributed.demo <empty practice folder>` |

Il file di fiducia elenca la chiave pubblica di ogni collettore:
`{"schema": "axoltek.collector-trust/1", "collectors": [{"id": "<id>", "pubkey": "<path to .pem>"}]}`.
Non esiste ancora un comando per generare le chiavi: crei le chiavi Ed25519 del collettore e
dell'operatore con gli strumenti di gestione delle chiavi abituali della Sua organizzazione e
tenga le chiavi private fuori dalle cartelle condivise o sincronizzate. Non usi mai
`-AllowUnsigned` o `-DemoMode` in un incarico reale.

**Dove finiscono i risultati.** Porzioni: `<slices folder>/<id>/scope.json` (più
`scope.json.sig` e, quando le chiavi sono state approvate sull'incarico principale, il file
filtrato `credentialed/ssh-host-keys.json`). Pacchetti:
`<bundle folder>/collector-<id>-<engagement>-<time>.tgz`. Incarico unito:
`<merged folder>/evidence/collectors/<id>/evidence-manifest.jsonl` (ogni catena originale),
`<merged folder>/evidence/evidence-manifest.jsonl` (la catena di riferimenti
dell'aggregatore) e il report in `<merged folder>/report/`.

**Tier.** Suddivisione, esportazione, verifica e aggregazione non toccano alcun obiettivo e
non richiedono alcun tier. Ogni esecuzione di un collettore è Tier 1, 2 o 3 secondo la
propria porzione e le proprie approvazioni.

**Come verificare.** `New-CollectorScope.ps1` rifiuta, senza produrre output, quando una
porzione va oltre l'ambito principale. `Invoke-Aggregator.ps1` termina con un codice diverso
da zero quando un pacchetto è stato messo in quarantena; legga il suo output JSON
(`accepted` e `quarantined`; ogni voce in quarantena elenca i propri `errors`). La sezione
sull'integrità delle evidenze del report mostra intatta la catena di ogni collettore
accettato. `chain_verify` e `bundle verify` terminano con `0` solo quando tutto è corretto.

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
<!-- labels:end -->
