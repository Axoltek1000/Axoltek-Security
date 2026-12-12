<!-- translation: lang=it source=plugins/application-security/skills/software-supply-chain-review/SKILL.md source-sha256=1386717a8f78 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisione della supply chain del software

La maggior parte del codice che l'ente esegue è stata scritta da altri. Log4Shell ha mostrato
come una sola dipendenza transitiva sepolta diventi un rischio sistemico per ogni servizio
che la include. Questa skill inventaria ciò da cui dipendono davvero le applicazioni
dell'ente, confronta quei componenti con le vulnerabilità note ed esamina come viene
costruito il software, così una dipendenza compromessa o non aggiornata viene trovata prima
di essere sfruttata. È un'analisi in sola lettura.

**Prerequisiti:** ambito superato, repository/artefatti/sistemi di build in ambito elencati in
`engagement/scope.md` e attività svolta secondo `safety-ruleset`. Generare SBOM, confrontare
le CVE ed esaminare la configurazione delle pipeline sono tutte attività in sola lettura e
Tier 1. Qui non c'è alcun passaggio intrusivo; tutto ciò che modificherebbe una build o
sfrutterebbe un componente è fuori dall'ambito di questa skill (Tier 2/3 altrove).

## Costruire l'inventario

1. **Generare una SBOM.** Produca una distinta dei componenti CycloneDX o SPDX per ogni
   applicazione/immagine, così da avere l'elenco completo dei componenti, diretti e
   transitivi, con versioni e licenze. Non si può valutare ciò che non è stato inventariato.
2. **Confrontare le vulnerabilità note.** Incroci la SBOM con i database delle vulnerabilità
   per far emergere i componenti con CVE pubblicate. Stabilisca le priorità in base a CISA
   KEV, raggiungibilità ed esposizione, non al solo CVSS.
3. **Tracciare la profondità transitiva.** La dipendenza più rischiosa è di solito una che gli
   sviluppatori non hanno mai scelto direttamente. Mappi l'albero delle dipendenze, così un
   componente di classe Log4j incluso tre livelli più in basso diventa visibile e
   attribuibile.
4. **Segnalare i componenti in cattivo stato.** Pacchetti obsoleti, non mantenuti,
   abbandonati o con un solo manutentore, e nomi simili a typosquatting, sono un rischio per
   la supply chain anche senza una CVE attuale.

## Esaminare l'integrità di build e pipeline

A livello di revisione, valuti la provenienza rispetto a SLSA: esiste un processo di build
verificabile, gli artefatti sono prodotti da una pipeline attendibile e resistente alle
manomissioni, le dipendenze sono fissate e con integrità verificata, e ogni artefatto può
essere ricondotto alla propria sorgente? Annoti il livello SLSA attuale e la distanza dal
successivo.

## Strumenti (eseguiti dal team, a titolo illustrativo)

Syft (genera SBOM CycloneDX/SPDX), Grype e OWASP Dependency-Check (confrontano i componenti
noti come vulnerabili), Trivy (SBOM + vulnerabilità + configurazione) e OWASP
Dependency-Track (monitoraggio continuo delle SBOM). Registri strumento + versione + data del
feed degli avvisi. Tutto in sola lettura.

## Registrare i rilievi

Scriva ciascuno in `engagement/findings/` nello schema di `risk-scoring`: cosa (componente +
versione), dove (quale app/immagine/servizio, diretto o transitivo), evidenze (ID della CVE e
percorso della SBOM, oppure stato di manutenzione), impatto sul business, rimedio (aggiornare
alla versione corretta, sostituire il pacchetto abbandonato, fissare e verificare) e
riferimenti ai framework: livelli di build SLSA, indicazioni NTIA/EO 14028 sugli elementi
minimi delle SBOM, CIS Controls v8 (16 Application Software Security, 2 Software Asset
Inventory), NZISM, NIST CSF 2.0. Elimini i duplicati per causa principale; un componente
vulnerabile in 12 servizi è un unico rilievo con un numero di servizi interessati.

## Salvaguardie

- Solo analisi in sola lettura: inventariare e valutare, non modificare mai una build né
  aggiornare sul posto per "dimostrare" una correzione.
- Le SBOM elencano componenti; tratti eventuali segreti incorporati trovati come una
  questione di `secrets-and-exposure-scanning` e li mascheri.
- Registri gli artefatti analizzati in `activity-log.md`. Ricavi l'ambito da
  `asset-discovery`, coordini i problemi di immagini/runtime con
  `container-and-kubernetes-security`, assegni i punteggi tramite `risk-scoring`, riferisca a
  `engagement-orchestrator` e installi gli strumenti tramite `tool-installer`.

## Eseguirlo con Axoltek

**Tier:** Tier 1. OSV-Scanner e Trivy vengono eseguiti attraverso la protezione su cartelle e
immagini locali in ambito; nulla viene inviato a un sistema di build. Generazione di SBOM con
Syft, confronto con Grype e Dependency-Track sono **solo metodologia**: Axoltek li elenca
nella scheda "Strumenti di sicurezza" ma non li esegue né ne interpreta l'output. Anche la
revisione della provenienza SLSA è solo metodologia.

**Percorso nell'interfaccia grafica:** non esiste ancora una scheda dedicata. La scheda
"Strumenti di sicurezza" (`gui.card_tools`, help id `tools`) mostra se OSV-Scanner, Trivy,
Syft e Grype sono installati. Esegua le scansioni con la CLI qui sotto e dica all'utente che
per ora questa parte è solo da riga di comando.

**CLI:** elenchi le cartelle in `inScopePaths` di `scope.json` (e le immagini in
`inScopeImages`), poi:
- `tools/runner/Invoke-SafeScan.ps1 -Tool osv-scanner -Target <repo folder> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <repo folder> -ToolArgs fs -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (oppure `-ToolArgs image`, o `-ToolArgs sbom` per un file SBOM esistente).

**Dove finiscono i risultati:** il JSON in `evidence/defensive/osv-scanner/` e
`evidence/defensive/trivy/`; i rilievi in `findings/`; il report in
`report/posture-report.html`. Dopo aver aggiunto evidenze, ricostruisca rilievi e report:
`tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` poi
`tools/build-report.ps1 -EngagementDir <engagement>`.

**Risultati degli strumenti eseguiti tramite la protezione (lacuna nota).** La protezione
salva il JSON di ogni strumento in `evidence/defensive/<tool>/`, ma
`tools/ConvertTo-Findings.ps1` attualmente legge il JSON degli strumenti solo dal livello
principale di `evidence/`, e solo quando il nome del file contiene il nome dello strumento
(ad esempio `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`,
`evidence/osv-scanner.json`, `evidence/testssl-host.json`). Finché non viene corretto, copi
il file di un livello più in alto, mantenendo il nome dello strumento nel nome del file, poi
ricostruisca rilievi e report. Lo dica all'utente; non lo nasconda. Copi, non sposti.
L'originale in `evidence/defensive/<tool>/` resta l'evidenza registrata nel manifesto. Annoti
la copia, con il suo SHA-256 (`Get-FileHash`), in `activity-log.md`.

**Come verificare:** OSV-Scanner produce un rilievo per avviso (i 30 più gravi per file);
Trivy trasforma in rilievi le vulnerabilità Critical e High ed elenca le altre in una nota di
copertura. Entrambi partono come `candidate`, perché confrontano versioni dichiarate, non
codice effettivamente raggiungibile. Non li confonda con i controlli sugli host con accesso
di Axoltek, che possono segnare come confermato un aggiornamento mancante del sistema
operativo (vedere `vulnerability-content-and-correlation` in network-assessment). I rilievi
sulle dipendenze di questa skill non sono mai "confermati" da soli.

Per associare i rilievi a ISO 27001, SOC 2, PCI DSS o a una legge sulla privacy, usi
"Framework nel report" (`wiz.fw_title`, help id `frameworks`) nella scheda "04 · Deliverable
& hub dirigenziale" (`gui.card_deliverables`, help id `deliverables`). Per un auditor,
costruisca il "Pacchetto di evidenze per l'auditor" (`wiz.pack_title`, help id
`auditorpack`) oppure esegua
`python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1`
dalla cartella `tools`. La mappatura è un'indicazione; non la descriva mai come
certificazione o conformità.

---

**Lingua.** Risponda nella lingua dell'utente. Comandi, opzioni, nomi di file e nomi delle
skill restano in inglese. Il file `SKILL.md` in inglese fa fede.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.card_tools` | Security Tools | Strumenti di sicurezza |
| `wiz.fw_title` | Frameworks in the report | Framework nel report |
| `help.frameworks.title` | Frameworks in the report | Framework nel report |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
| `wiz.pack_title` | Findings pack for an auditor | Pacchetto dei rilievi per l'auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacchetto di evidenze per l'auditor |
<!-- labels:end -->
