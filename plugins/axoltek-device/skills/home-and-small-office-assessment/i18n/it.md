<!-- translation: lang=it source=plugins/axoltek-device/skills/home-and-small-office-assessment/SKILL.md source-sha256=22dc27fe1604 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Valutazione della casa e del piccolo ufficio (Home and small-office assessment)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Questa skill copre due attività:

1. **Un controllo di sicurezza su misura per una casa o un piccolo ufficio.** Breve, Tier 1
   (sola lettura), spiegato con parole di tutti i giorni, con poche correzioni chiare invece di
   un lungo elenco tecnico.
2. **Smart Home Assist.** Il dispositivo portatile Axoltek può fare da telecomando per la TV, il
   proiettore, il ventilatore, le luci e la pompa di calore dell'utente. Questa skill spiega come
   funziona e, soprattutto, le regole di sicurezza sull'invio dei segnali.

**Prerequisiti:** `scope-and-authorization` superato (l'utente è proprietario della casa o
dell'ufficio, oppure ha un permesso scritto); si opera nel rispetto di `safety-ruleset`. Non
chieda né conservi mai dati sulle persone che vi abitano o vi lavorano. In tutto ciò che scrive
(rilievi, esempi, test, documentazione) usi nomi generici come "Home 1", "Lounge", "TV 1"; mai
nomi reali, indirizzi, nomi di rete o descrizioni della composizione di una famiglia.

## Parte 1: il controllo della casa o del piccolo ufficio

### Passo 1: scegliere il profilo

Usi `tools/axoltek/profiles.py` (`recommend_profile(seats, ...)`) con
`data/org-profiles.json` e confermi la scelta con l'utente:

| Profilo | Quando | Varianti del report | Framework | Scansione |
|---|---|---|---|---|
| `home` | Un nucleo domestico | `home-plain-language`, `it-admin-monday` | NIST CSF 2.0 | Quick |
| `small-office` | Circa 1-20 postazioni | `executive`, `it-admin-monday` | NIST CSF 2.0, ASD Essential Eight, CIS Controls v8 | Quick |

Entrambi i profili hanno tutti i connettori esterni disattivati (niente SIEM, EDR, sistemi di
ticketing o notifiche) e restano al Tier 1 per impostazione predefinita. L'applicazione
automatica degli aggiornamenti è limitata a postazioni di lavoro e portatili, entro una finestra
approvata; contenimento e inganno (deception) non sono disponibili.

### Passo 2: eseguire i controlli (rimandare alle skill specialistiche)

| Area | Rimandare a | Casa | Piccolo ufficio |
|---|---|---|---|
| Cosa c'è in rete (compresi i dispositivi smart home) | `asset-discovery` | Sì | Sì |
| Impostazioni Wi-Fi e router | `wifi-assessment`; con il dispositivo, `axoltek-device-and-rf-assessment` | Sì | Sì |
| Debolezze note e aggiornamenti mancanti | `vulnerability-scanning`, `patch-and-eol-review` | Sì | Sì |
| Smart TV, telecamere, prese e altri dispositivi IoT | `ot-ics-and-iot-security` (parte IoT) | Sì | Sì |
| Dominio di posta (SPF, DKIM, DMARC) | `email-and-domain-security` | Se la famiglia possiede un dominio | Sì |
| Segreti e password trapelati | `secrets-and-exposure-scanning`, `password-and-credential-audit` | Sì | Sì |
| Strumenti e agenti di IA in uso | `ai-llm-and-agentic-posture` | Sì | Sì |
| Account Microsoft 365 / Google | `entra-m365-review` | Facoltativo | Sì |
| Cosa vede Internet | `external-exposure-and-ddos-resilience` | Facoltativo | Sì |
| Backup e ransomware | `backup-and-ransomware-resilience` | Facoltativo | Sì |
| Fornitori IT esterni e app | `third-party-and-saas-risk` | No | Sì |

Tutto ciò che non è stato controllato viene riportato come **"Not assessed"** (non valutato),
mai come superato.

### Passo 3: riportare con parole semplici

Generi la variante `home-plain-language` per una famiglia ed `executive` per un piccolo ufficio,
ciascuna con `it-admin-monday` per chi eseguirà le correzioni (`report-cli-and-variants`,
`posture-report-generator`). Metta in apertura le tre-cinque correzioni più importanti, indichi
quanto tempo richiede ciascuna ed eviti il gergo tecnico. Se l'utente ha usato il dispositivo, il
report contiene anche la sezione Smart Home Assist (Parte 2, passo 5).

## Parte 2: Smart Home Assist (telecomandi di casa)

Il firmware del dispositivo è proprietario e non si trova in questo repository (non è pubblicato e non
è coperto dall'Apache License 2.0). Tutto quanto segue riguarda la parte aperta della
piattaforma in `tools/axoltek/home/` e la pagina della guida del dispositivo
`docs/axoltek-tutorial/<lang>/infrared.md`. Il PC non invia mai un segnale: controlla, prepara e
carica i dati via USB, e **ogni invio è una pressione fisica della rotella sul dispositivo**.

### Passo 1: le regole di sicurezza (da comunicare sempre all'utente)

Queste regole sono applicate sul dispositivo e replicate sul PC da `home/txgate.py`
(`policy`, `pair_gate`), `home/region.py` e `home/raw_policy.py`. Non proponga mai un modo per
aggirarle e non descriva mai un espediente per farlo.

- **Mai: sicurezza e accessi.** Allarmi, apparecchiature salvavita, cancelli, porte da garage,
  serrature e veicoli non trasmettono mai e non vengono mai abbinati. I loro telecomandi sono
  classificati come sicurezza e i loro segnali grezzi non vengono mai salvati né condivisi.
- **Riscaldatori: solo SPEGNIMENTO, tranne che dalla pagina dell'apparecchio.** Dall'interfaccia
  grafica, dalle scene, dalle scansioni in sequenza e da qualsiasi altro percorso, stufe, camini a
  gas, termocoperte, apparecchi di cottura, bollitori, asciugatrici e ferri da stiro possono solo
  essere **spenti**, con un codice di spegnimento distinto e verificato. Per accenderne uno serve
  una pressione fisica della rotella sulla pagina di quell'apparecchio sul dispositivo, da parte di
  qualcuno che vede l'apparecchio. Scaldabagni, caricatori per veicoli elettrici e pompe
  richiedono quella pressione fisica per ogni invio.
- **Pompe di calore / climatizzatori** appartengono alla classe "clima": lo stato completo
  (modalità, temperatura impostata 16-31 C) si imposta solo dalla schermata del telecomando della
  pompa di calore sul dispositivo, con una pressione fisica. Scansioni in sequenza e scene restano
  solo SPEGNIMENTO. Non esistono timer di accensione né programmazioni; solo il timer di
  spegnimento dell'apparecchio stesso.
- **Premere per inviare.** In questa versione non ci sono invii programmati, via LAN, MQTT,
  Home Assistant, telecomando web o ripetitore. Un invio digitato nell'interfaccia grafica
  richiede una conferma digitata.
- **L'abbinamento a ricevitori radio** è disattivato in questa build e, anche se attivato, vale
  solo per climatizzatori, ventilatori, luci, prese, tapparelle e campanelli, dopo un avviso, una
  conferma digitata e la pressione del tasto PROG / apprendimento sull'apparecchio.
- **Regione di trasmissione.** Gli invii Sub-GHz vengono confrontati con l'elenco delle bande
  della regione (ad esempio 315 MHz è rifiutata in Nuova Zelanda). La regione si cambia solo
  tramite il cavo USB: digiti il nome della regione, poi prema la rotella sul dispositivo. Una
  regione diversa dal Paese di residenza compare nel report come elemento di gravità Medium.
- Usi la funzione solo sulle apparecchiature dell'utente. Legga
  [docs/LEGAL.md sezione 3](../../../../../docs/LEGAL.md) con l'utente prima del primo invio.

### Passo 2: aggiungere un telecomando

Nel pannello **Telecomandi di casa (Trova il mio codice, importa, telecomandi installati)**
dell'interfaccia grafica, con il dispositivo collegato via USB:

- **Trova il mio codice:** scelga l'apparecchio e la marca (oppure "non conosco la marca") e
  prema **Avvia sul dispositivo**. Il dispositivo mostra un candidato alla volta; l'utente preme la
  rotella per inviarlo e risponde YES o NO sul dispositivo. Non avanza mai da solo. YES salva
  l'intero telecomando.
- **Importa codici da un file:** scelga **Formato**, **Tipo di apparecchio**, **Provenienza del
  file** e **Nome**, scelga il file dei codici (al massimo 512 KB), prema **Controlla il file**,
  poi **Installa sul dispositivo**. Il controllo e l'installazione non inviano mai nulla. I file
  JSON per climatizzatori vengono salvati solo per l'apprendimento; usi invece il telecomando
  della pompa di calore sul dispositivo.
- **Pompa di calore / climatizzatore:** sul dispositivo, `5. Infrared > 2. Universal Remote > Heat pump / AC >
  Full remote set-up`: scelga la marca, poi esegua una prova di SPEGNIMENTO per ogni famiglia di
  modelli. Se nessuna funziona, usi Learn a remote (impara un telecomando); i tasti della pompa di
  calore appresi restano solo SPEGNIMENTO.
- **Stanze e portata:** assegni un telecomando a una stanza (Lounge, Bedroom, Office e così via)
  e usi il **Test di portata infrarossi (1, 3 e 5 m)** per verificare che arrivi dal punto in cui
  l'utente è seduto.

### Passo 3: licenze e provenienza dei codici

`home/bundle.py` decide che cosa può essere condiviso o distribuito:

- **IRDB CSV** ha una propria licenza restrittiva: l'utente deve spuntare "ho ottenuto questo
  file personalmente e lo userò solo sui miei dispositivi". I dati IRDB non vengono mai
  distribuiti, esportati o condivisi.
- I file di origine sconosciuta ("user import") restano solo sul PC e sul dispositivo
  dell'utente. I codici che l'utente ha appreso sul dispositivo sono considerati suoi.
- La libreria di telecomandi universali distribuita in `tools/axoltek/home/data/universal/`
  indica la fonte e la licenza di ogni set in `PROVENANCE.csv` e `NOTICE.txt`.

### Passo 4: strumenti per i manutentori (non scaricano mai nulla)

- `python -m axoltek.home.libdata --check` esegue i controlli di rilascio della libreria
  distribuita.
- `python -m axoltek.home.libbuild --out <dir> ...` ricostruisce la libreria da cloni git locali
  creati dal manutentore; le fonti vengono lette come dati non attendibili e
  `--exclude-licence GPL-3.0-only` produce una build con sole licenze permissive.
- `python -m axoltek.home.pack verify <file.axopack>` controlla un pacchetto di libreria firmato
  (`build` e `keygen` sono riservati al manutentore; la chiave privata resta offline). Il
  dispositivo rifiuta ogni pacchetto finché il manutentore non ha creato una chiave di rilascio, e
  un pacchetto non contiene mai classi di apparecchi di riscaldamento o di sicurezza.
- `python -m axoltek.home.menu_manifest` verifica che le tabelle dei menu del dispositivo
  corrispondano a `home/menu_manifest.json`.

### Passo 5: che cosa arriva nel report

`home/report_log.py` registra righe in `<engagement>/assets/home-assist-log.jsonl`: cambi di
regione, abbinamenti, invii rifiutati (solo il conteggio), stato della memoria del dispositivo e
un orologio del dispositivo non impostato. Ogni riga passa prima per
`raw_policy.sanitize_record()`, così nessuna temporizzazione di segnale grezzo arriva mai al log
o al report. Il modello del report le mostra nella sezione Smart Home Assist. I verdetti sulle
acquisizioni del dispositivo passano per `axoltek-device-and-rf-assessment`.

## Run it with Axoltek

- **Percorso nell'interfaccia grafica:** selettore del profilo dell'organizzazione (`home` o
  `small-office`), poi il normale flusso di scansione e report; per Smart Home Assist, il pannello
  **Telecomandi di casa** nella scheda Wireless (`home.title`).
- **Guida del dispositivo:** `docs/axoltek-tutorial/<lang>/infrared.md` (Trova il mio codice,
  importazione, telecomandi di casa, pompa di calore / climatizzatore, stanze).
- **Risultati prodotti:** i rilievi e il report dell'incarico; `assets/home-assist-log.jsonl`.
- **Tier:** il controllo è Tier 1. Ogni invio è un'azione dell'utente sul dispositivo e non è
  mai automatizzato.
- **Aspetti legali:** [docs/LEGAL.md sezione 3](../../../../../docs/LEGAL.md) (radio e
  trasmissione) e sezione 9 (licenza del dispositivo e del firmware).

**Lingua.** Se l'utente scrive in italiano, risponda in italiano, usando la formulazione di
questo file e le etichette esatte dell'interfaccia grafica riportate nella tabella seguente.
Comandi, opzioni, nomi di file e nomi delle skill restano in inglese.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `home.title` | Home remotes (Find my code, import, installed remotes) | Telecomandi di casa (Trova il mio codice, importa, telecomandi installati) |
<!-- labels:end -->
