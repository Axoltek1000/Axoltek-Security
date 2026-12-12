<!-- translation: lang=it source=plugins/network-assessment/skills/wifi-assessment/SKILL.md source-sha256=6eb95f26e225 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Valutazione WiFi

La rete wireless estende la rete oltre le mura dell'edificio ed è spesso la parte meno
governata del parco IT. Un SSID debole, una rete ospiti piatta o un access point non
autorizzato possono dare a un attaccante nel parcheggio la stessa portata di chi siede a una
scrivania. Questa skill verifica sia la postura di sicurezza sia l'effettiva adeguatezza
della copertura.

**Prerequisiti:** ambito superato, SSID, sedi e bande di frequenza in ambito elencati in
`engagement/scope.md` e attività svolta secondo `safety-ruleset` (rilevamento passivo e
revisione della configurazione sono Tier 1; qualsiasi attacco RF attivo è Tier 2).

## Sopralluogo: copertura e RF

- **Mappare segnale e copertura.** Percorra le sedi e registri intensità del segnale, zone
  morte e propagazione eccessiva oltre il perimetro dell'edificio. Le lacune sono un problema
  di disponibilità e sicurezza; la dispersione è un problema di esposizione.
- **Annotare lo stato RF.** Sovrapposizione dei canali, interferenze e contesa sullo stesso
  canale influiscono sia sull'affidabilità sia sulla fattibilità degli attacchi.

## Revisione di cifratura e autenticazione

- **Standard di cifratura.** WPA3 preferito; WPA2 accettabile con riserve; WEP/WPA o SSID
  aziendali aperti sono rilievi di per sé. Segnali le modalità di transizione che ripiegano
  in silenzio sull'opzione più debole.
- **Modello di autenticazione.** 802.1X/EAP con identità per utente è meglio di una PSK
  condivisa; una PSK condivisa che non viene mai cambiata ed è nota a tutto il parco è una
  debolezza sistemica. Controlli il metodo EAP e la validazione dei certificati dove si usa
  802.1X.
- **Protezione dei frame di gestione (802.11w).** Verifichi che sia attiva: la sua assenza
  rende molto più facili la deautenticazione e l'esposizione a evil twin.

## AP non autorizzati, evil twin e separazione

- **Esposizione ad AP non autorizzati ed evil twin.** Rilevi AP non autorizzati collegati
  alla rete cablata aziendale e SSID che imitano la rete aziendale. Valuti se il WIDS/WIPS li
  rileverebbe davvero e genererebbe un allarme.
- **Separazione degli SSID.** Ospiti, aziendale, OT e IoT devono essere reti isolate, non
  solo SSID diversi sulla stessa VLAN. Verifichi l'isolamento degli ospiti (blocco tra
  client, nessun instradamento verso l'interno) e che OT/IoT non possano raggiungere la rete
  aziendale.

## Registrare i rilievi

Scriva ciascuno in `engagement/findings/` nello schema di `risk-scoring`: cosa, dove
(sede/SSID, mascherati se l'ambito lo richiede), evidenze (misure del sopralluogo, export
della configurazione, risultati del rilevamento), impatto sul business, rimedio (passare a
WPA3/802.1X, attivare 802.11w, isolare gli SSID, regolare il WIPS) e riferimenti ai framework
(corrisponde a wireless NZISM, CIS Control 12 "Network Infrastructure Management", controlli
affini di Essential Eight). Passi i problemi di separazione a `internal-network-pentest`;
assegni i punteggi tramite `risk-scoring`; la sequenza tramite `engagement-orchestrator`.

## Salvaguardie

- Deautenticazione, cattura dell'handshake e simulazione di evil twin/AP non autorizzati sono
  Tier 2: disturbano utenti reali e richiedono un'approvazione esplicita, un limite di tempo
  e attenzione a non coinvolgere vicini o SSID fuori ambito.
- Normativa radio: esegua test di deautenticazione o evil twin solo in un ambiente schermato o
  isolato, o dove nessuna stazione di terzi possa essere coinvolta, e verifichi prima le
  regole radio locali (NZ: Radiocommunications Act 1989 e General User Radio Licences; vedere
  `docs/LEGAL.md`). Preferisca controlli passivi (ad esempio verificare che i Protected
  Management Frames siano obbligatori) all'invio di frame di deautenticazione.
- Qualsiasi materiale catturato (ad es. un handshake PSK) va gestito solo in condizioni
  autorizzate, offline e in ambito; il cracking si fa su sistemi isolati approvati e il
  materiale viene distrutto dopo l'incarico. Non prenda mai di mira reti fuori ambito.
- Nessun disturbo (jamming) né denial of service a nessun tier. Registri ogni azione RF attiva
  in `activity-log.md` con ora, luogo e SSID.

## Eseguirlo con Axoltek

Senza un dispositivo Axoltek questa skill è **solo metodologia, senza automazione
integrata**: esegua a mano sopralluogo e revisione della configurazione e scriva i rilievi
nello schema di `risk-scoring`.

Con un dispositivo Axoltek associato a questo computer, la scheda dell'interfaccia grafica
**02 · Sicurezza wireless e fisica (dispositivo Axoltek, dominio 13)** (chiave dell'etichetta
`gui.tab_wireless`) aiuta nelle parti passive:

1. **Dispositivo Axoltek · associazione e modalità autonoma** (`gui.rf_card_device`, help id
   `rf.device`): associ il dispositivo e verifichi che sia connesso.
2. **Che tipo di luogo stai controllando?** (`gui.facility_q`, help id `rf.guided`) e la
   **CHECKLIST DEL GIRO SUL CAMPO DAL DISPOSITIVO (5 PUNTI DI CONTROLLO)**
   (`gui.rf_fieldwalk_hdr`, help id `rf.fieldwalk`) guidano il sopralluogo.
3. **Analisi delle catture e risultati** (`dev29.an_title`, help id `rf.analyses`) è solo in
   ricezione. Trasforma ciò che il dispositivo ha ascoltato in rilievi che Lei esamina prima
   che vengano salvati.

Configurazione del dispositivo, regole radio e tutto ciò che trasmette sono trattati dalla
skill `axoltek-device-and-rf-assessment`; la legga prima di qualsiasi passaggio RF
attivo.

**CLI.** Nessun collettore wireless da riga di comando. Usi l'interfaccia grafica.

**Dove finiscono i risultati (cartella dell'incarico).** I rilievi wireless vengono scritti
come `findings/DOM13-*.md` e compaiono nella sezione wireless e fisica del report. Il
punteggio wireless indica "Non valutato" finché non è stato eseguito un controllo reale: non
lo presenti mai come superato.

**Tier.** Rilevamento passivo, ascolto e revisione della configurazione sono Tier 1.
Deautenticazione, cattura dell'handshake e test evil twin sono Tier 2, richiedono un contesto
schermato o isolato e devono rispettare la nota sulla normativa radio qui sopra e
`docs/LEGAL.md`. Non chieda mai all'utente di digitare nella chat una passphrase Wi-Fi o
qualsiasi altra password.

**Come verificare.** Apra i rilievi `DOM13-*` e controlli che ciascuno indichi la sede o lo
SSID (mascherati se l'ambito lo richiede) e le evidenze. Confermi che `activity-log.md`
elenca ogni azione RF attiva con ora, luogo e SSID.

---

**Lingua.** Risponda nella lingua dell'utente. Comandi, opzioni, nomi di file e nomi delle
skill restano in inglese. Il file `SKILL.md` in inglese fa fede.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.tab_wireless` | 02 · Wireless & physical security (Axoltek device, domain 13) | 02 · Sicurezza wireless e fisica (dispositivo Axoltek, dominio 13) |
| `gui.rf_card_device` | Axoltek device · pairing & standalone mode | Dispositivo Axoltek · associazione e modalità autonoma |
| `help.rf.device.title` | Axoltek handheld device | Dispositivo portatile Axoltek |
| `gui.facility_q` | What kind of place are you checking? | Che tipo di luogo sta controllando? |
| `help.rf.guided.title` | Guided walkthrough | Percorso guidato |
| `gui.rf_fieldwalk_hdr` | ON-DEVICE FIELD WALK CHECKLIST (5 CHECKPOINTS) | CHECKLIST DEL GIRO SUL CAMPO DAL DISPOSITIVO (5 PUNTI DI CONTROLLO) |
| `help.rf.fieldwalk.title` | Walk-around checklist | Checklist del giro di ispezione |
| `dev29.an_title` | Capture analysis and findings | Analisi delle catture e risultati |
| `help.rf.analyses.title` | Capture analysis and findings | Analisi delle catture e risultati |
<!-- labels:end -->
