<!-- translation: lang=it source=plugins/network-assessment/skills/asset-discovery/SKILL.md source-sha256=4ef245af7427 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Rilevamento degli asset

Non si può valutare, aggiornare o difendere ciò che non si sa di possedere. Il rilevamento
stabilisce la situazione reale (ogni host, servizio e interfaccia esposta) da cui dipende ogni
skill successiva. Un inventario che tralascia in silenzio una sottorete o un apparato
dimenticato produce una valutazione sicura di sé ma sbagliata.

**Prerequisiti:** ambito superato, intervalli e account cloud in ambito elencati in
`engagement/scope.md` e attività svolta secondo `safety-ruleset` (inventario passivo e
rilevamento attivo a velocità sicura sono Tier 1; qualsiasi cosa intrusiva è Tier 2).

## Iniziare in modo passivo: riconciliare le fonti ufficiali

1. **Consultare prima gli archivi di riferimento.** Lease DHCP, zone DNS interne, oggetti
   computer di Active Directory e CMDB forniscono l'elenco di ciò che "dovrebbe esistere"
   senza toccare un solo host.
2. **Aggiungere gli inventari cloud.** AWS Config / Resource Explorer, Azure Resource Graph,
   GCP Asset Inventory, più eventuali registri SaaS e di container. Gli asset cloud sono quelli
   che più probabilmente si discostano dalla CMDB locale.
3. **Incrociare i dati, non fidarsi di un'unica fonte.** Ogni archivio sbaglia in una
   direzione diversa: il DHCP mostra dispositivi transitori, la CMDB quelli dismessi. Le
   discrepanze tra le fonti sono esse stesse rilievi.

## Poi il rilevamento attivo: verificare cosa c'è davvero

1. **Rilevamento degli host a velocità approvata.** Scansioni gli intervalli in ambito alla
   ricerca di host attivi (sonde ICMP, ARP, TCP/UDP). Rispetti l'intensità massima e le
   finestre di blocco delle modifiche del file dell'ambito.
2. **Scansione di porte e servizi.** Enumeri le porte TCP/UDP aperte e i servizi in ascolto.
   Strumenti (eseguiti dal team, a titolo illustrativo): `nmap` per un rilevamento accurato di
   servizi e versioni, `masscan` per scansioni ampie e poco dettagliate a velocità limitata.
3. **Identificare le versioni di sistema operativo e servizi.** Raccolga prodotto, versione e
   dettagli del banner. Questi alimentano direttamente `vulnerability-scanning` e
   `patch-and-eol-review`, quindi la precisione conta più della velocità.
4. **Cercare ciò che non è gestito.** Ogni host attivo assente da AD/CMDB/inventario cloud è
   un possibile dispositivo non autorizzato, shadow IT o dimenticato: lo segnali. È lì che si
   nasconde l'esposizione reale.

## Costruire l'inventario

Scriva l'inventario consolidato in `engagement/assets/`: host, indirizzi rilevati (mascherati
se l'ambito lo richiede), servizi aperti e versioni, impronta del sistema operativo, in quali
fonti ufficiali è comparso e un indicatore gestito/non gestito/sconosciuto. Annoti la
copertura in modo onesto: quali intervalli erano raggiungibili, quali no e perché.

## Registrare i rilievi

Scriva ciascuno in `engagement/findings/` nello schema di `risk-scoring`: cosa, dove (conteggi
mascherati), evidenze (quali fonti non concordavano, dettagli della scansione), impatto sul
business, rimedio (portare sotto gestione, dismettere o documentare) e riferimenti ai
framework (corrisponde a CIS Control 1 "Inventory of Enterprise Assets" e Control 2
"Inventory of Software Assets", gestione degli asset NZISM, NIST CSF Identify). Passi i
dettagli su versioni e fine vita a `vulnerability-scanning` e `patch-and-eol-review`; i punti
d'appoggio di rete non gestiti a `internal-network-pentest`. Coordini l'ambito tramite
`engagement-orchestrator`.

## Salvaguardie

- Mantenga il rilevamento attivo alla velocità approvata; rallenti subito se un host o un
  collegamento fragile è in difficoltà. I segmenti fragili/OT vengono scansionati con
  delicatezza e solo con approvazione (Tier 2).
- La raccolta passiva tocca solo sistemi che è autorizzato a interrogare; non vada oltre gli
  account o gli intervalli in ambito.
- Registri ogni scansione attiva in `activity-log.md` con ora, intervallo e velocità, così
  qualsiasi impatto è tracciabile.
- Riporti le lacune di copertura come lacune: non presenti mai un inventario parziale come
  completo.

## Eseguirlo con Axoltek

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS).

1. **01 · Ambito & incarico** (chiave dell'etichetta `gui.card_scope`, help id `scope`):
   inserisca gli intervalli in ambito e applichi l'autorizzazione. Axoltek non amplia mai
   l'ambito da solo. Gli host attivi trovati fuori dall'ambito compaiono in **PROPOSTE DI
   AMBITO IN SOSPESO** (`gui.proposals_title`, help id `scope.proposals`) e non vengono
   scansionati finché una persona non li accetta.
2. Scelga un **Profilo di velocità della scansione** (`gui.lbl_scan_profile`, help id
   `ai.profile`): Quick, Standard (predefinito) o Deep. Deep fornisce i dettagli più completi
   su servizi e versioni.
3. Prema **Avvia valutazione sicurezza** (`gui.btn_run`, help id `run.controls`). L'arresto
   di emergenza sulla stessa riga interrompe ogni scansione.
4. **Inventario più approfondito (facoltativo, Tier 2).** La scheda **Guardare dentro i
   propri computer (controlli con credenziali)** (`wiz.cw_title`, help id `cred.wizard`)
   accede agli host Windows e Linux che il titolare ha approvato per iscritto e legge il
   software installato e le impostazioni di sicurezza. Compare come utile solo quando
   l'ambiente ne ha bisogno: una rete domestica senza dominio riceve invece una semplice nota.
   Vedere `credentialed-host-collection`.

**CLI.** Eseguire dalla radice del repository; i moduli `python -m` si eseguono dalla
cartella `tools`.

| Attività | Comando |
|---|---|
| Esecuzione guidata Tier 1 (rilevamento, scansione dei servizi, rilievi, report) | `./tools/easy-run.ps1 -Tier 1 -ScanProfile Standard` |
| Anteprima senza scansione | `./tools/easy-run.ps1 -Tier 1 -PlanOnly` |
| Runner diretto | `./tools/runner/run-engagement.ps1 -ScopePath engagement/scope.json -EngagementDir engagement -Execute` |
| Un singolo comando protetto | `./tools/runner/Invoke-SafeScan.ps1 -Tool nmap -Target <ip> -ToolArgs @('-sV','-T3') -ScopePath engagement/scope.json -EngagementDir engagement` |
| Decidere sulle proposte di ambito | `./tools/Resolve-ScopeProposal.ps1` |
| Classificare l'ambiente (offline) | `python -m axoltek.discovery.environment_profile ../engagement` |
| Identificare router, stampanti, telecamere, NAS (offline) | `python -m axoltek.patch.device_fingerprint ../engagement` (facoltativo `--oui <file>`) |

**Dove finiscono i risultati (cartella dell'incarico).**

- `assets/inventory.json`: l'inventario normalizzato di host e servizi letto da ogni passaggio
  successivo.
- `assets/environment-profile.json`: casa, dominio, cloud o ibrido, e perché.
- `assets/software-inventory.json` e `assets/host-config.json`: solo dopo un'esecuzione con
  credenziali; le voci da WinRM e SSH vengono unite per indirizzo IP.
- `evidence/`: output grezzo degli scanner (ad esempio XML di nmap) e
  `evidence/evidence-manifest.jsonl`.
- `scope-proposals.json`, `activity-log.md` e `findings/F-DEV-*.md` per i dispositivi di rete.

**Tier.** Inventario passivo e rilevamento a velocità sicura sono Tier 1. Accedere agli host
(raccolta con credenziali) è Tier 2 e richiede un registro di autorizzazione scritto in
`scope.json`. Non chieda mai all'utente di digitare una password, una chiave o una passphrase
nella chat: la procedura guidata dell'interfaccia grafica raccoglie i dati di accesso per una
sola esecuzione e non li salva mai.

**Come verificare.** Apra `assets/inventory.json` e confronti il numero di host con le fonti
ufficiali. Legga `activity-log.md` per ogni scansione (ora, intervallo, velocità). Il report
elenca le lacune di copertura; un intervallo non raggiungibile deve comparire come lacuna,
mai come pulito.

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
| `gui.proposals_title` | PENDING SCOPE PROPOSALS | PROPOSTE DI AMBITO IN SOSPESO |
| `help.scope.proposals.title` | Pending Scope Proposals | Proposte di ambito in sospeso |
| `gui.lbl_scan_profile` | Scan Speed Profile | Profilo di velocità della scansione |
| `help.ai.profile.title` | Scan Speed Profile | Profilo di velocità della scansione |
| `gui.btn_run` | Run Security Assessment | Avvia valutazione sicurezza |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Avvia, Arresto di emergenza e Ricomincia da capo |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Guardare dentro i propri computer (controlli con credenziali) |
| `help.cred.wizard.title` | Look inside your computers | Guardare dentro i propri computer |
<!-- labels:end -->
