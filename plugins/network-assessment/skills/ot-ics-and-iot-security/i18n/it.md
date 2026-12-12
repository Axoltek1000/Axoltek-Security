<!-- translation: lang=it source=plugins/network-assessment/skills/ot-ics-and-iot-security/SKILL.md source-sha256=5c7088d05e6f status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Postura di sicurezza OT / ICS, edifici intelligenti e IoT

La tecnologia operativa (OT), i sistemi di gestione degli edifici (HVAC, controllo accessi
con badge, CCTV, UPS, ascensori) e i sistemi di controllo industriale (PLC, RTU, HMI)
convergono sempre più con le reti IT aziendali. Tuttavia i protocolli OT tradizionali
(Modbus, BACnet, DNP3, S7comm, EtherNet/IP) non hanno un'autenticazione nativa e gli stack
TCP/IP embedded, fragili, possono bloccarsi o mandare in errore macchinari fisici se
sottoposti a scansioni aggressive di porte o vulnerabilità.

**Prerequisiti:** `scope-and-authorization` superato e attività svolta secondo
`safety-ruleset`. **REGOLA DI SICUREZZA CRITICA:** la scansione attiva delle versioni
(`nmap -sV`, `-O`, `--script vuln`) è **severamente vietata** contro sottoreti OT/ICS/SCADA,
a meno che non sia esplicitamente in ambito e approvata con controllo delle modifiche Tier-3
durante un fermo impianto programmato.

## Tier 1: revisione passiva e non intrusiva di architettura e segmentazione

1. **Audit del confine IT / OT e della segmentazione secondo il modello Purdue:**
   - Esamini regole del firewall, ACL dei router e tabelle VLAN tra IT aziendale (livelli
     Purdue 4/5), DMZ industriale (livello 3.5), controllo di supervisione (livello 3) e
     dispositivi di controllo/campo (livelli 0–2).
   - Verifichi che **non esista alcuna connettività Internet diretta in ingresso o in uscita**
     dalle sottoreti OT/BMS e che tutti i flussi di telemetria da IT a OT passino attraverso un
     data diode, un jump host o un broker irrobustito nella DMZ industriale.
2. **Rilevamento passivo e individuazione di dispositivi OT finiti nella LAN aziendale:**
   - Dalla rete IT aziendale (senza sondare direttamente le sottoreti OT), controlli cache
     ARP, lease DHCP, broadcast mDNS/SSDP e tabelle MAC degli switch (ricerca del fornitore
     tramite OUI) per individuare dispositivi OT/IoT collegati per errore a VLAN aziendali o
     utenti standard.
   - Identifichi le porte industriali o di gestione degli edifici esposte e raggiungibili
     dalle postazioni IT aziendali: Modbus TCP (`:502`), Siemens S7comm (`:102`), BACnet/IP
     (`:47808` UDP), EtherNet/IP (`:44818`), DNP3 (`:20000`), OPC UA (`:4840`), MQTT
     (`:1883/:8883`), telecamere RTSP (`:554`) e SNMPv1/v2c (`:161`).
3. **Accesso remoto dei fornitori e postazioni di ingegneria:**
   - Verifichi come si collegano i fornitori esterni di HVAC, ascensori o produzione
     (segnalare account TeamViewer/AnyDesk condivisi o VPN non monitorate; richiedere MFA
     resistente al phishing + registrazione delle sessioni just-in-time tramite bastion PAM).

## Tier 2: verifica del confine approvata dall'operatore

Richiede l'approvazione esplicita dell'operatore in `approvals.json`:
1. **Verifica delle ACL del firewall tra zone (dall'IT verso il firewall di confine OT):**
   - Verifichi da una normale postazione aziendale che il firewall di confine OT scarti i
     tentativi di connessione TCP non autorizzati verso le porte di controllo industriale
     (`:102`, `:502`, `:44818`, `:47808`).

## Tier 3: verifica della telemetria OT, fortemente limitata, durante una finestra di fermo

Richiede l'approvazione congiunta di amministratore + CISO + responsabile di impianto/
facility, la notifica al SOC e una finestra di manutenzione programmata:
1. **Verifica del rilevamento OT NDR e delle anomalie di protocollo:**
   - Riprodurre una cattura pcap sicura o eseguire un'interrogazione di stato HMI in sola
     lettura approvata dal fornitore per confermare che la soluzione OT Network Detection &
     Response (Nozomi, Claroty, Dragos, Defender for IoT) generi un allarme verso il SOC.

## Riferimenti ai framework

- **ISA/IEC 62443:** Zones and Conduits, Foundational Requirements (FR 1–7), Security Levels
  (SL 1–4)
- **NIST SP 800-82 Rev. 3:** Guide to Operational Technology (OT) Security e architettura di
  riferimento Purdue
- **MITRE ATT&CK for ICS:** `T0886` (Remote Services), `T0855` (Unauthorized Command
  Message), `T0866` (Exploitation of Remote Services)
- **CIS Controls v8 e NZISM:** Control 1 (Enterprise Asset Inventory), Control 12 (Network
  Infrastructure Management), Control 13 (Network Monitoring)

## Eseguirlo con Axoltek

**Solo metodologia, senza automazione integrata** per i controlli dei protocolli OT. Axoltek
non dispone di sonde Modbus, BACnet, S7comm, DNP3 o EtherNet/IP e non deve essere puntato
contro sottoreti OT con scansioni attive delle versioni (vedere la regola di sicurezza sopra).

In cosa Axoltek aiuta:

- **Tenere l'OT fuori dalla scansione.** Inserisca le sottoreti OT/ICS/BMS in `outOfScope`
  in `engagement/scope.json` tramite **01 · Ambito & incarico** (chiave dell'etichetta
  `gui.card_scope`, help id `scope`). Il fuori ambito prevale sempre, quindi la protezione
  rifiuta qualsiasi comando che le toccherebbe.
- **Individuare dal lato IT i dispositivi finiti nella rete sbagliata.** Una normale
  esecuzione Tier 1 (**Avvia valutazione sicurezza**, `gui.btn_run`, help id `run.controls`)
  sugli intervalli aziendali registra in `assets/inventory.json` le eventuali porte
  industriali o di gestione degli edifici esposte. Esamini quel file alla ricerca di `502`,
  `102`, `47808`, `44818`, `20000`, `4840`, `1883`/`8883`, `554` e `161`. Axoltek non genera
  un rilievo OT dedicato: scriva il rilievo a mano.
- **Mai toccare automaticamente.** I pianificatori di rimedio e degli anelli di patch
  classificano gli asset OT come da non toccare mai automaticamente: qualsiasi modifica
  richiede un'approvazione Tier 3.

**CLI.** `./tools/easy-run.ps1 -Tier 1` solo sugli intervalli IT. Non usi
`Invoke-SafeScan.ps1` contro indirizzi OT.

**Dove finiscono i risultati.** `assets/inventory.json`, `evidence/`, `activity-log.md`; i
rilievi scritti a mano vanno in `findings/`.

**Tier.** La revisione passiva è Tier 1, la verifica del confine è Tier 2 e qualsiasi
verifica della telemetria OT è Tier 3 con le approvazioni elencate sopra.

**Come verificare.** Confermi che gli intervalli OT compaiono in `outOfScope` in
`scope.json` e che `activity-log.md` non mostra alcun comando contro di essi.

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
