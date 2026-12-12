<!-- translation: lang=it source=plugins/security-architecture/skills/cryptography-pki-and-pqc-readiness/SKILL.md source-sha256=d506f9386a84 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Agilità crittografica, PKI interna e preparazione post-quantum (PQC)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Gli avversari conducono attivamente raccolte **Harvest-Now, Decrypt-Later (HNDL)**
("raccogli ora, decifra dopo") contro proprietà intellettuale di lunga durata, segreti di
Stato, dati finanziari e sanitari, mentre gli attaccanti interni sfruttano regolarmente
modelli di Active Directory Certificate Services (ADCS) mal configurati per passare in pochi
secondi da utente di dominio a Domain Admin.

**Prerequisiti:** `scope-and-authorization` superato; si opera nel rispetto di
`safety-ruleset`.

## Tier 1 — Audit autonomo, in sola lettura, di crittografia e PKI

1. **Igiene del livello di trasporto e dei cifrari (TLS / SSH / SMB):**
   - Verificare sugli endpoint esterni e interni la presenza di protocolli deprecati: SSLv2/v3,
     TLS 1.0, TLS 1.1, SSHv1 e SMB/HTTP/Telnet/FTP non cifrati.
   - Segnalare suite di cifratura deboli (RC4, 3DES, NULL, EXPORT, cifrari in modalità CBC
     senza EtM, scambio di chiavi RSA senza forward secrecy) e gruppi DH deboli (< 2048 bit).
   - Controllare la validità dei certificati, la lunghezza delle chiavi (segnalare RSA < 2048
     bit o ECC < P-256), gli hash di firma deboli (MD5, SHA-1) e i certificati wildcard o
     autofirmati sui servizi di produzione.
2. **Igiene di Active Directory Certificate Services (ADCS) e della PKI interna:**
   - Eseguire un'ispezione LDAP in sola lettura dei modelli di certificato in
     `CN=Configuration,DC=...` (`pKIExtendedKeyUsage`, `msPKI-Certificate-Name-Flag`,
     `msPKI-Enrollment-Flag`) per individuare le esposizioni classiche **ESC1–ESC8**:
     - **ESC1:** modello di autenticazione client che consente a utenti con pochi privilegi di
       indicare un `SubjectAltName` arbitrario (`ENROLLEE_SUPPLIES_SUBJECT`), permettendo di
       impersonare immediatamente un Domain Admin.
     - **ESC2 / ESC3:** modelli con EKU Any Purpose o Certificate Request Agent aperti agli
       utenti standard.
     - **ESC4:** ACL permissive (`WriteOwner`, `WriteDacl`, `WriteProperty`) sugli oggetti dei
       modelli di certificato.
     - **ESC8:** Web Enrollment su HTTP in chiaro (`/certsrv/`) vulnerabile al relay NTLM
       (`MITRE T1557.001`).
3. **Inventario e preparazione alla crittografia post-quantum (PQC) (CBOM):**
   - Costruire una Cryptographic Bill of Materials (CBOM) che individui i sistemi dipendenti da
     algoritmi asimmetrici vulnerabili al calcolo quantistico (RSA, ECDH, ECDSA, Ed25519) per
     proteggere dati che devono restare riservati per più di 5 anni.
   - Verificare se gateway web esterni, CDN, VPN e stack TLS moderni supportano lo scambio di
     chiavi ibrido post-quantum (ad es. `X25519MLKEM768` / `X25519Kyber768` secondo NIST FIPS
     203).

## Tier 2 — Convalida approfondita di cifrari e modelli, approvata dall'operatore

Richiede l'approvazione esplicita dell'operatore in `approvals.json`:

1. **Enumerazione completa degli handshake TLS/SSH (`testssl.sh` / `nmap --script ssl-enum-ciphers`):**
   - Eseguire un'enumerazione controllata dei cifrari sui gateway e sui load balancer
     applicativi nel perimetro, per verificare l'ordine rigoroso dei cifrari TLS 1.2/1.3 e
     l'applicazione di HSTS.

## Tier 3 — Verifica finale fortemente limitata di hardening e telemetria PKI

Richiede la doppia approvazione Admin + CISO, la notifica al SOC e una finestra di modifica:

1. **Verifica del rilevamento di anomalie nelle richieste ADCS e nei certificati:**
   - Richiedere un certificato di prova innocuo, senza SAN privilegiati, e verificare che il
     SIEM generi avvisi sugli Event ID di Windows `4886` / `4887` (richiesta ricevuta/approvata
     e certificato emesso da Certificate Services) quando sono presenti SAN o EKU anomali.

## Riferimenti ai framework

- **Standard NIST di crittografia post-quantum:** FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`),
  FIPS 205 (`SLH-DSA`), NIST SP 800-52r2, CNSA 2.0
- **NZISM:** Capitolo 17 (Crittografia — algoritmi approvati, TLS e gestione dei certificati)
- **CIS Controls v8 e ISO 27001:** CIS 3.10 (i dati sensibili viaggiano solo in forma cifrata),
  ISO/IEC 27001:2022 A.8.24 (regole documentate per l'uso della crittografia)
- **MITRE ATT&CK:** `T1649` (Steal or Forge Authentication Certificates), `T1557`
  (Adversary-in-the-Middle)

## Eseguirlo con Axoltek

Qui l'automazione è parziale. Spieghi chiaramente all'utente che cosa è stato davvero misurato.

| Controllo | Che cosa fa oggi Axoltek |
|---|---|
| TLS 1.0/1.1 obsoleti e cifratura SMB | Letti dalle impostazioni Windows **del computer stesso che esegue la valutazione** (Tier 1). Un host fuori perimetro viene riportato come lacuna di copertura, non come rilievo del cliente. |
| Scansione TLS/cifrari degli endpoint nel perimetro | Non eseguita automaticamente. Se il team esegue testssl.sh tramite il wrapper protetto `tools/runner/Invoke-SafeScan.ps1` e salva il JSON come `<eng>/evidence/*testssl*.json`, la fase dei rilievi lo importa (gravità Low e superiore, al massimo 40 per file). |
| Impostazioni degli host remoti (SMBv1, firma SMB, NTLMv1/LM, WDigest, accesso SSH con password e come root, servizi di accesso remoto in chiaro) | Coperte dalle regole di hardening con credenziali; vedere `host-hardening-benchmark` e `credentialed-host-collection`. |
| Revisione dei modelli ADCS ESC1-ESC8 | Non misurata. Il report la indica come "Non valutato". Va fatta a mano con LDAP in sola lettura come descritto sopra. |
| Scambio di chiavi ibrido post-quantum (ML-KEM) | Non misurato. Il report lo indica come "Non valutato". |
| Attività Tier 2 `T2-CRYPTO-CIPHERS-01` | Rilegge il file di postura crittografica raccolto e registra un verdetto. **Non** enumera i cifrari da sola, nonostante il titolo. |
| Attività Tier 3 `T3-CRYPTO-CANARY-01` | Registra "Non eseguito": non esiste un canary automatico. L'operatore esegue la richiesta di certificato approvata e registra il risultato del SIEM. |

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS).

1. Una normale esecuzione Tier 1 raccoglie la postura crittografica locale. Prema **Avvia
   valutazione sicurezza** (`gui.btn_run`, help id `run.controls`).
2. Per l'attività Tier 2: in **02 · Livello di esecuzione & governance** (`gui.card_tier`,
   help id `tier`) scelga Tier 2 e selezioni `T2-CRYPTO-CIPHERS-01` sotto **Attività Tier-2
   che approvi** (`gui.legend_t2`, help id `tier.tasks`).
3. Apra i rilievi in **04 · Deliverable & hub dirigenziale** (`gui.card_deliverables`, help id
   `deliverables`). I rilievi crittografici usano il flusso di lavoro `crypto`; le voci "Non
   valutato" compaiono nell'elenco delle lacune di copertura.

**CLI.** Eseguire dalla radice del repository. Prima dei comandi `python -m axoltek...`,
impostare `$env:PYTHONPATH='tools'` in PowerShell o `PYTHONPATH=tools` in bash.

| Attività | Comando |
|---|---|
| Esecuzione Tier 1 (include il modulo di postura crittografica) | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 1` |
| Tier 2 con l'attività crittografica approvata | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>" -ApproveTasks T2-CRYPTO-CIPHERS-01` |
| Rigenerare il report | `python -m axoltek.report.cli render <eng>` |

**Dove finiscono i risultati.** `<eng>/assets/crypto-pqc-posture.json` (valori misurati;
`null` significa non valutato). Record delle attività Tier 2 e 3:
`<eng>/assets/tier23-validation-results.json`. Rilievi: `<eng>/findings/`. Report:
`<eng>/report/`.

**Tier.** La lettura della postura locale è Tier 1. La scansione attiva dei cifrari di altri
sistemi e l'attività crittografica sono Tier 2. Il canary sulle richieste ADCS è Tier 3 e
manuale.

**Come verificare.** Apra `crypto-pqc-posture.json` e controlli ogni valore: `true`/`false` è
stato misurato, `null` no. Verifichi che ogni `null` compaia come "Non valutato" nel report e
mai come superato. Non descriva mai la preparazione PQC o l'igiene ADCS come verificate, a
meno che il team non l'abbia fatto a mano e registrato le evidenze.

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
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Avvia, Arresto di emergenza e Ricomincia da capo |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Livello di esecuzione & governance |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Attività Tier-2 che approvi (nessuna è approvata per impostazione predefinita) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Approvazione delle attività Tier 2 / Tier 3 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
<!-- labels:end -->
