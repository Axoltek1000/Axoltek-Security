<!-- translation: lang=it source=plugins/cloud-assessment/skills/email-and-domain-security/SKILL.md source-sha256=37324d2552a8 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Sicurezza della posta elettronica e del dominio

Gli attaccanti si spacciano per enti pubblici per colpire con il phishing i cittadini e altri
uffici, quindi un dominio che chiunque può falsificare è un rischio diretto per cittadini e
partner. Questa skill valuta la postura di autenticazione della posta e di igiene del
dominio dell'ente usando interrogazioni DNS e di record verificabili dall'esterno: non viene
inviata alcuna email e nulla viene falsificato.

**Prerequisiti:** ambito superato, domini e servizi di invio della posta in ambito elencati in
`engagement/scope.md` e attività svolta secondo `safety-ruleset`. Leggere record DNS pubblici
e analizzare le policy pubblicate (SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC, BIMI) è non
intrusivo e Tier 1 (sola lettura, autonomo). Inviare email di test, falsificare mittenti o
qualsiasi test in stile phishing contro terze parti o personale è al massimo Tier 2 ed è fuori
ambito qui: va coordinato separatamente. Non falsifichi né testi mai domini che non
appartengono all'ente (Vietato a ogni tier).

## Valutare l'autenticazione della posta (SPF, DKIM, DMARC)

- **SPF.** Presente, sintatticamente valido e terminato con un fail rigido/morbido, mai
  `+all`. Verifichi che il record non superi il limite di 10 interrogazioni DNS e che tutti i
  mittenti legittimi siano inclusi.
- **DKIM.** Firma configurata per ogni servizio di invio, con lunghezza della chiave adeguata
  (RSA a 2048 bit preferibile a 1024) e chiavi ruotate, non obsolete.
- **DMARC.** Il cuore dell'anti-spoofing. Valuti la policy onestamente e spinga verso una
  progressione: `p=none` è solo monitoraggio e l'obiettivo è l'applicazione con
  `p=quarantine` e poi `p=reject`. Confermi che i report aggregati e forensi `rua`/`ruf`
  siano configurati e monitorati e che l'allineamento SPF/DKIM sia rispettato.

## Valutare trasporto e igiene del dominio

- **MTA-STS + TLS-RPT.** Policy MTA-STS presente e applicata per richiedere TLS sulla posta in
  arrivo, con TLS-RPT per la segnalazione degli errori di consegna.
- **DNSSEC.** Zone firmate, così la risoluzione non può essere manomessa facilmente; verifichi
  che la catena di fiducia sia valida.
- **BIMI (facoltativo).** Dove si usano indicatori del marchio, confermi che poggino su un
  dominio con DMARC applicato: BIMI senza applicazione non ha senso.
- **Consapevolezza dei domini simili / typosquatting.** Annoti se l'ente monitora i domini
  registrati simili o con caratteri ingannevoli (omoglifi) che potrebbero imitarlo. Solo
  consapevolezza passiva: non sondi né interagisca con domini di terzi.

## Strumenti

Eseguiti dal team, a titolo illustrativo e non intrusivi: `dig` / `nslookup` per le
interrogazioni dei record, template DNS ed email di `nuclei` per controlli di postura
ripetibili e analizzatori pubblici di DMARC/SPF/MX. Registri strumento e versione. Questi
strumenti leggono record pubblicati; non inviano email, non falsificano e non testano terze
parti.

## Registrare i rilievi

Scriva ciascuno in `engagement/findings/` nello schema di `risk-scoring`: cosa, dove (dominio
mascherato), evidenze (il record DNS pubblicato o l'output dell'analizzatore, mai l'output di
email inviate), impatto sul business (l'ente può essere imitato per colpire con il phishing
cittadini o personale), rimedio (ad es. restringere SPF, aggiungere DKIM, portare DMARC a
reject) e riferimenti ai framework: posta elettronica NZISM; NZ PSR; CIS Control 9 (Email and
Web Browser Protections); NIST CSF 2.0 Protect. Elimini i duplicati per causa principale e
segni gli elementi non verificati come `candidate` (plausibili).

## Salvaguardie

- Non intrusivo per impostazione predefinita: legga solo DNS e record pubblici. In questa
  skill nessun invio di email di test, nessuna falsificazione e nessun test in stile
  phishing contro personale o terze parti.
- Non sondi, registri o interagisca mai con domini simili o di terzi: annoti solo la
  consapevolezza. Non invii dati ad alcun endpoint scoperto.
- Registri le interrogazioni eseguite in `activity-log.md` e tratti qualsiasi dato sensibile
  secondo `safety-ruleset` (mascherarlo, non incollarlo mai).
- Estende `external-exposure-and-ddos-resilience` (che tocca anche la postura della posta al
  perimetro); assegni i punteggi tramite `risk-scoring`, il benchmark tramite
  `maturity-benchmark` e riferisca a `engagement-orchestrator`.

## Eseguirlo con Axoltek

Axoltek esegue automaticamente la parte DNS di questa skill a ogni valutazione, al
**Tier 1** (interrogazioni DNS pubbliche in sola lettura; non viene inviata alcuna email e
nulla viene falsificato).

**Cosa controlla.** Per ogni dominio in `inScopeDomains` di `scope.json`: MX, SPF
(scomposto, segue `redirect=`, segnala `+all`, `?all`, record neutrali e multipli), DMARC
(policy, `pct` inferiore a 100 come applicazione parziale, policy dei sottodomini `sp=`), DKIM
su un elenco fisso di selettori comuni (`selector1`, `selector2`, `s1`, `s2`, `google`,
`default`, `k1`, `mail`, `mandrill`, `smtp`, `dkim`), il record TXT di MTA-STS e DNSSEC
(DNSKEY nella zona **e** un record DS nella zona padre).

**Non automatizzato (da fare a mano, come sopra).** TLS-RPT, il file di policy MTA-STS via
HTTPS, BIMI, lunghezza della chiave DKIM, DKIM su selettori personalizzati, comportamento SMTP
STARTTLS e open relay, e consapevolezza dei domini simili. "DKIM non rilevato" può
semplicemente significare che il dominio usa un selettore non presente nell'elenco: lo
confermi con l'amministratore della posta prima di segnalarlo come mancante.

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS).

1. In **01 · Ambito & incarico** (`gui.card_scope`, help id `scope`) scelga l'incarico. I
   suoi domini provengono da `inScopeDomains` in `scope.json` (impostato da un profilo
   preimpostato di ambito o modificando il file). Il riepilogo dell'esecuzione li elenca come
   **Domini pubblici (email/DNS)** (`js.kv_domains`).
2. Prema **Avvia valutazione sicurezza** (`gui.btn_run`). Il controllo della posta viene
   eseguito nella fase "Expanded Posture Discovery".
3. Facoltativo, Tier 2: in **02 · Livello di esecuzione & governance** (`gui.card_tier`, help
   id `tier`; help id per l'approvazione delle attività `tier.tasks`) approvi l'attività
   `T2-EMAIL-SPOOFCHECK-01`. Ricontrolla l'applicazione di DMARC e SPF dalle stesse evidenze
   DNS e registra un esito di validazione. **Non** invia email e **non** testa STARTTLS o
   open relay; il suo riepilogo lo dichiara.
4. Legga i risultati in **04 · Deliverable & hub dirigenziale** (`gui.card_deliverables`,
   help id `deliverables`). Li associ ai framework con **Framework nel report**
   (`wiz.fw_title`, help id `frameworks`).

**CLI.** Eseguire dalla cartella `tools`.

| Attività | Comando |
|---|---|
| Esecuzione guidata completa (include il controllo della posta) | `./easy-run.ps1 -Tier 1` |
| Solo rilevamento esteso (posta, più gli altri moduli di postura in ambito) | `./Invoke-ExpandedDiscovery.ps1 -ScopePath <engagement>/scope.json -EngagementDir <engagement>` |
| Validazione DMARC/SPF Tier 2 | `./easy-run.ps1 -Tier 2 -NonInteractive -AdminName "<approver>" -ApproveTasks "T2-EMAIL-SPOOFCHECK-01"` |
| Ricostruire il report | `./build-report.ps1 -EngagementDir <engagement>` |

**Dove finiscono i risultati** (nella cartella dell'incarico):

- `assets/email-domain-posture.json`: un record per ogni dominio valutato.
- `assets/email-domain-unassessed.json`: domini la cui interrogazione SPF o DMARC **non è
  riuscita**. Sono "non valutati", mai superati, e il report li elenca come lacuna di
  copertura.
- `findings/F-NNNN.md`: rilievi come DMARC mancante o solo di monitoraggio e SPF permissivo,
  scritti da `ConvertTo-Findings.ps1`.
- `assets/tier23-validation-results.json`: l'esito di `T2-EMAIL-SPOOFCHECK-01`, se eseguito.
- `report/posture-report.html`: il report generato.

**Come verificare.** Apra `assets/email-domain-posture.json` e confronti `spfRecord` e
`dmarcRecord` di un dominio con un `nslookup -type=TXT _dmarc.<domain>` manuale. Controlli
`assets/email-domain-unassessed.json` prima di dire che un dominio è a posto. Le
interrogazioni usano `Resolve-DnsName` di Windows; su Linux o macOS si aspetti che i domini
finiscano nel file "unassessed" ed esegua i controlli a mano con `dig`.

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
| `js.kv_domains` | Public Domains (Email/DNS) | Domini pubblici (email/DNS) |
| `gui.btn_run` | Run Security Assessment | Avvia valutazione sicurezza |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Livello di esecuzione & governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Livello di esecuzione |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Approvazione delle attività Tier 2 / Tier 3 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
| `wiz.fw_title` | Frameworks in the report | Framework nel report |
| `help.frameworks.title` | Frameworks in the report | Framework nel report |
<!-- labels:end -->
