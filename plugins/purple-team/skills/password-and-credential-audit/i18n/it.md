<!-- translation: lang=it source=plugins/purple-team/skills/password-and-credential-audit/SKILL.md source-sha256=ec8798128a43 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Audit di password e credenziali (Password and Credential Audit)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

La policy delle password dice che cosa è consentito; un audit delle credenziali mostra che
cosa le persone hanno scelto davvero. Decifrando offline estratti di hash autorizzati, questa
skill misura la debolezza reale (quante password cedono in fretta, quanto riutilizzo e quante
password stagionali ci sono) e la riporta come statistiche che guidano l'adozione della MFA e
le modifiche alla policy, mai come elenco delle password di qualcuno.

**Prerequisiti:** il controllo del perimetro è superato; la fonte delle credenziali (ad es.
NTDS.dit di AD o un dump di hash approvato) e il relativo processo di estrazione autorizzato
sono indicati in `engagement/scope.md`; si opera nel rispetto di `safety-ruleset`. **Questa
skill è interamente Tier 2**: sia ottenere gli hash sia decifrarli richiede un'approvazione
umana esplicita. L'estrazione deve seguire solo il processo approvato e documentato.
Esfiltrare NTDS o altro materiale di credenziali, conservare o incollare testo in chiaro, o
decifrare su sistemi condivisi o in rete è Vietato a ogni Tier. Tratti tutto il materiale
secondo `safety-ruleset`: mascherare, non conservare né incollare mai testo in chiaro,
distruggere al termine dell'incarico.

## Ottenere gli hash con un processo approvato

- Prelevare gli hash solo con il metodo approvato e documentato, con un approvatore indicato
  per nome e un ticket. Non improvvisare l'estrazione e non copiare database di origine oltre
  il perimetro concordato.
- Trasferire il materiale al sistema di analisi offline tramite il canale concordato e
  registrare la catena di custodia. Non inviare mai per e-mail, caricare o lasciare file NTDS
  o di hash su sistemi di uso generale.

## Decifrare offline su un sistema isolato approvato

- Decifrare solo su un sistema approvato, isolato e offline, dedicato all'incarico: air-gapped
  o rigorosamente segmentato, con disco cifrato e accesso controllato.
- Strumenti gestiti dal team: Hashcat e John the Ripper per testare la robustezza con
  wordlist, regole e maschere. Registrare strumento + versione e il set di regole usato.
- L'obiettivo è misurare la debolezza, non recuperare account: fermarsi quando le statistiche
  sono rappresentative; non serve decifrare ogni hash.

## Riferire secondo la policy di divulgazione

Le statistiche sono l'output predefinito e più sicuro; divulgare i valori reali delle password
è una scelta deliberata e configurata (`scope.reporting.credentialDisclosure`). Mostrare che
account reali, perfino quelli amministrativi, usano `Password1` è un modo legittimo ed efficace
per alzare l'asticella interna, quindi questa skill lo consente con delle tutele.

- **`masked`** (predefinito): riportare solo dati aggregati: percentuale decifrata entro fasce
  di tempo, riutilizzo tra account, schemi deboli/stagionali/da tastiera e debolezza
  concentrata negli account privilegiati o di servizio. Nessun testo in chiaro da nessuna
  parte.
- **`values`**: mostrare in più i *valori* delle password deboli/comuni con la loro frequenza e
  il contesto di privilegio, ad es. "`Password1` — 14 account, di cui 2 Domain Admins;
  `Winter2026!` — 9 account". Così il messaggio arriva senza diventare un elenco di accessi:
  **i valori non vengono mai abbinati a nomi utente o identità specifici.** Il report deve
  riportare la sua classificazione ed essere ad accesso controllato.
- **`full`**: testo in chiaro associato ad account specifici. Viene prodotto solo come
  **allegato di risoluzione separato, cifrato e ad accesso controllato** (non il report
  principale), solo con `disclosureApprovedBy` indicato, consegnato al team identità per
  guidare i reset e distrutto in modo sicuro dopo la risoluzione.

In qualsiasi modalità: preferire la divulgazione dei valori solo quando un **reset è
pianificato o forzato** (`requireResetBeforeDisclosure`), così ogni password esposta è già
inutilizzabile; e verificare l'esposizione rispetto agli elenchi di password violate con un
metodo che tuteli la privacy (API a intervalli con k-anonimato di HIBP Pwned Passwords: inviare
un prefisso dell'hash, mai un hash completo o una password). Passare la debolezza degli account
privilegiati o di servizio a `active-directory-review` per il tiering e la risoluzione con
gMSA.

## Registrare i rilievi

Scrivere ciascun rilievo in `engagement/findings/` secondo lo schema di `risk-scoring`: che
cosa, dove (conteggi mascherati della popolazione di account, mai identità con password),
evidenza (statistiche aggregate, tassi di decifratura, metriche di riutilizzo, nessun testo in
chiaro), impatto sul business, risoluzione (imporre la MFA, policy basata su passphrase,
bloccare le password violate, gMSA) e riferimenti ai framework (ASD Essential Eight
"Multi-factor authentication", CIS Controls 5 e 6, controlli NZISM su autenticazione e
password, linee guida NIST SP 800-63B sulle password). Collegare `active-directory-review`.

## Eseguirlo con Axoltek

Axoltek ha un'attività Tier 2 integrata per questa skill, `T2-CRED-AUDIT-01`. È un controllo
leggero, non una sessione completa di decifratura. Spieghi chiaramente all'utente che cosa fa e
che cosa non fa.

**Che cosa verifica `T2-CRED-AUDIT-01`, sul computer su cui gira Axoltek:**

- la lunghezza minima della password (riferimento: 14 caratteri o più);
- se WDigest conserva le password in chiaro in memoria;
- se Windows LAPS è configurato;
- gli account locali abilitati che non richiedono una password.

Se un estratto di hash autorizzato è stato collocato in `evidence/credential-hashes.txt` nella
cartella dell'incarico, confronta anche gli hash NTLM con un breve elenco integrato di password
molto comuni (vuota, `password`, `admin`, `123456` e poche altre). **Non** esegue Hashcat né
John the Ripper; riporta solo se sono installati. Un audit completo della robustezza resta un
passaggio gestito dal team sul sistema isolato approvato, come sopra.

**Percorso nell'interfaccia grafica (avviare la dashboard con `tools/easy-run.ps1 -Gui`):**

1. Scheda **"02 · Livello di esecuzione & governance"** (etichetta `gui.card_tier`, help
   `tier`): scegliere Tier 2.
2. **"Attività Tier-2 che approvi (nessuna è approvata per impostazione predefinita)"**
   (etichetta `gui.legend_t2`, help `tier.tasks`): selezionare `T2-CRED-AUDIT-01` solo quando
   l'approvazione lo copre.
3. La scheda **"Strumenti di sicurezza"** (etichetta `gui.card_tools`, help `tools`) può
   installare Hashcat e John the Ripper, proposti con un avviso di uso autorizzato. Li installi
   solo sul sistema isolato approvato.
4. Legga il risultato nella scheda **"04 · Deliverable & hub dirigenziale"** (etichetta
   `gui.card_deliverables`, help `deliverables`).

**CLI:**

```powershell
./tools/easy-run.ps1 -Tier 2 -NonInteractive -AdminName "<approver>" -ApproveTasks "T2-CRED-AUDIT-01"
./tools/build-report.ps1 -EngagementDir ./engagement
```

**Dove finiscono i risultati (cartella dell'incarico):** il record dell'attività è in
`assets/tier23-validation-results.json` e i report generati sono in `report/`.

**Tier:** Tier 2 (un approvatore indicato per nome). L'estratto di hash richiede comunque un
proprio processo di estrazione approvato e documentato.

**Come verificare il risultato e limiti noti:**

- L'esito è `GAP_CONFIRMED` o `CONTROL_VERIFIED` solo per i controlli effettivamente eseguiti.
  Un risultato pulito significa solo "nessuna delle poche password comuni integrate
  corrisponde", non "le password sono robuste".
- **Limite noto:** quando una password comune corrisponde, il riepilogo dell'attività
  attualmente indica l'account accanto alla password trovata. Questo viola la regola "non
  abbinare mai valori e identità" descritta sopra. Consideri
  `assets/tier23-validation-results.json` come classificato. Prima di condividere, verifichi
  che il report generato sia mascherato (il valore predefinito di
  `reporting.credentialDisclosure` è `masked`).
- Non crei mai un pacchetto di evidenze per l'auditor con `--include-evidence` mentre un
  estratto di hash si trova in `evidence/`. Distrugga l'estratto e l'output dell'attività alla
  chiusura dell'incarico e registri la distruzione.

**Non è la stessa cosa dei controlli con credenziali.** La scheda **"Guardare dentro i propri
computer (controlli con credenziali)"** (etichetta `wiz.cw_title`, help `cred.wizard`) accede
agli host per leggere aggiornamenti, software e impostazioni. Non verifica la robustezza delle
password. È anch'essa Tier 2 e richiede un record di autorizzazione scritto (help
`cred.authrecord`). I server Linux usano solo chiavi SSH, e Lei approva l'impronta di identità
di ciascun server in **"Passo 3 di 5: confermare l'identità dei server"** (help
`cred.hostkeys`). La password di un account di servizio Windows si digita solo nella dashboard,
viene usata solo per quell'esecuzione e non viene mai salvata. **Non chieda mai all'utente di
digitare o condividere una password in questa chat** e non la inserisca mai in una riga di
comando.

## Tutele

- Non esfiltrare mai NTDS.dit né alcun materiale di credenziali. Non incollare mai password in
  chiaro nella chat, in sistemi esterni o in qualsiasi file tracciato da git (`activity-log.md`
  e `findings/` restano mascherati). La divulgazione dei valori avviene solo all'interno del
  report o dell'allegato classificato, solo quando la policy lo consente, secondo le modalità
  sopra.
- L'allegato `full` (collegato alle identità) è l'artefatto più rischioso dell'intero
  incarico: lo cifri, ne limiti l'accesso al team dei reset e lo distrugga dopo i reset. Non lo
  renda mai il report principale e non lo faccia circolare per e-mail.
- Estrazione e decifratura sono Tier 2: fermarsi in attesa di approvazione esplicita, usare solo
  il sistema offline isolato approvato e fermarsi se il perimetro o la custodia non sono chiari.
- Distruggere in modo sicuro hash, output della decifratura e file derivati alla chiusura
  dell'incarico e registrare la distruzione. Registrare ogni azione in `activity-log.md`;
  segnalare i passi incerti tramite `engagement-orchestrator`.

**Lingua.** Se l'utente scrive in italiano, risponda in italiano, usando la formulazione di
questo file e le etichette esatte dell'interfaccia grafica riportate nella tabella seguente.
Comandi, opzioni, nomi di file e nomi delle skill restano in inglese.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Livello di esecuzione & governance |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Attività Tier-2 che approvi (nessuna è approvata per impostazione predefinita) |
| `gui.card_tools` | Security Tools | Strumenti di sicurezza |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Guardare dentro i propri computer (controlli con credenziali) |
<!-- labels:end -->
