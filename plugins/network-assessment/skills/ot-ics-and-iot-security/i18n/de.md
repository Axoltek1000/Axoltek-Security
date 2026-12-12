<!-- translation: lang=de source=plugins/network-assessment/skills/ot-ics-and-iot-security/SKILL.md source-sha256=5c7088d05e6f status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# OT / ICS, intelligente Gebäude & IoT: Sicherheitslage

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

Betriebstechnik (OT), Gebäudeleittechnik (Klima/HVAC, Zutrittskontrolle, Videoüberwachung, USV, Aufzüge) und industrielle Steuerungssysteme (SPS/PLC, RTU, HMI) wachsen zunehmend mit den IT-Netzen des Unternehmens zusammen. Ältere OT-Protokolle (Modbus, BACnet, DNP3, S7comm, EtherNet/IP) haben jedoch keine eingebaute Authentifizierung, und empfindliche eingebettete TCP/IP-Stacks können abstürzen oder Maschinen stören, wenn sie aggressiven Port- oder Schwachstellenscans ausgesetzt werden.

**Voraussetzungen:** `scope-and-authorization` ist bestanden, und Sie arbeiten nach dem `safety-ruleset`. **KRITISCHE SICHERHEITSREGEL:** Aktives Versionsscanning (`nmap -sV`, `-O`, `--script vuln`) gegen OT/ICS/SCADA-Subnetze ist **streng verboten**, es sei denn, es ist ausdrücklich im Umfang enthalten und im Rahmen einer Tier-3-Änderungskontrolle während eines geplanten Anlagenstillstands genehmigt.

## Tier 1 — Passive, nicht eingreifende Prüfung von Architektur und Segmentierung
1. **Prüfung der IT/OT-Grenze und der Segmentierung nach dem Purdue-Modell:**
   - Prüfen Sie Firewall-Regeln, Router-ACLs und VLAN-Tabellen zwischen Unternehmens-IT (Purdue-Ebenen 4/5), der industriellen DMZ (Ebene 3.5), der Überwachungsebene (Ebene 3) und den Steuerungs-/Feldgeräten (Ebenen 0–2).
   - Stellen Sie sicher, dass aus OT/BMS-Subnetzen **keine direkte eingehende oder ausgehende Internetverbindung** besteht und dass alle Telemetrieflüsse von IT zu OT über eine gehärtete Datendiode, einen Jump-Host oder einen Broker in der industriellen DMZ laufen.
2. **Passive Erkennung und Erkennung von „Durchsickern“ ins Unternehmens-LAN:**
   - Prüfen Sie vom Unternehmens-IT-Netz aus (ohne die OT-Subnetze direkt abzufragen) ARP-Caches, DHCP-Leases, mDNS/SSDP-Broadcasts und Switch-MAC-Tabellen (OUI-Herstellerabfrage), um OT/IoT-Geräte zu finden, die versehentlich an normale Unternehmens-/Benutzer-VLANs angeschlossen sind.
   - Ermitteln Sie offene Industrie- und Gebäudeleittechnik-Ports, die von IT-Arbeitsplätzen aus erreichbar sind: Modbus TCP (`:502`), Siemens S7comm (`:102`), BACnet/IP (`:47808` UDP), EtherNet/IP (`:44818`), DNP3 (`:20000`), OPC UA (`:4840`), MQTT (`:1883/:8883`), RTSP-Kameras (`:554`) und SNMPv1/v2c (`:161`).
3. **Fernzugriff von Dienstleistern und Engineering-Arbeitsplätze:**
   - Prüfen Sie, wie externe Dienstleister für Klima, Aufzüge oder Fertigung sich verbinden (markieren Sie gemeinsam genutzte TeamViewer-/AnyDesk-Konten oder nicht überwachte VPN-Konten; fordern Sie phishing-resistente MFA sowie Just-in-Time-Sitzungsaufzeichnung über einen PAM-Bastion-Host).

## Tier 2 — Vom Operator genehmigte Grenzprüfung
Erfordert die ausdrückliche Genehmigung des Operators in `approvals.json`:
1. **Prüfung der zonenübergreifenden Firewall-ACLs (von der IT in Richtung OT-Grenzfirewall):**
   - Prüfen Sie von einem normalen Unternehmensarbeitsplatz aus, dass die OT-Grenzfirewall unerlaubte TCP-Verbindungsversuche zu industriellen Steuerungsports (`:102`, `:502`, `:44818`, `:47808`) verwirft.

## Tier 3 — Stark eingeschränkte Prüfung der OT-Telemetrie im Wartungsfenster
Erfordert die doppelte Freigabe durch Admin + CISO + Anlagen-/Facility-Manager, eine Benachrichtigung des SOC und ein geplantes Wartungsfenster:
1. **Prüfung von OT-NDR und Protokoll-Anomalieerkennung:**
   - Spielen Sie eine sichere pcap-Datei ab oder führen Sie eine vom Hersteller freigegebene, rein lesende HMI-Statusabfrage aus, um zu bestätigen, dass die OT-Netzwerkerkennung (Nozomi, Claroty, Dragos, Defender for IoT) das SOC alarmiert.

## Referenzen zu Rahmenwerken
- **ISA/IEC 62443:** Zonen und Conduits, grundlegende Anforderungen (FR 1–7), Sicherheitsstufen (SL 1–4)
- **NIST SP 800-82 Rev. 3:** Leitfaden zur OT-Sicherheit und Purdue-Referenzarchitektur
- **MITRE ATT&CK for ICS:** `T0886` (Remote Services), `T0855` (Unauthorized Command Message), `T0866` (Exploitation of Remote Services)
- **CIS Controls v8 & NZISM:** Control 1 (Inventar der Unternehmens-Assets), Control 12 (Verwaltung der Netzwerkinfrastruktur), Control 13 (Netzwerküberwachung)

## Mit Axoltek ausführen

**Nur Methodik, keine eingebaute Automatisierung** für OT-Protokollprüfungen. Axoltek hat keine Modbus-, BACnet-, S7comm-, DNP3- oder EtherNet/IP-Prüfungen und darf nicht mit aktivem Versionsscanning auf OT-Subnetze gerichtet werden (siehe Sicherheitsregel oben).

Wobei Axoltek hilft:

- **OT aus dem Scan heraushalten.** Tragen Sie OT/ICS/BMS-Subnetze unter `outOfScope` in `engagement/scope.json` ein, über **01 · Geltungsbereich & Auftrag** (Label-Schlüssel `gui.card_scope`, Hilfe-ID `scope`). „Außerhalb des Umfangs“ hat immer Vorrang, daher lehnt der Schutzmechanismus jeden Befehl ab, der diese Bereiche berühren würde.
- **Durchsickern von der IT-Seite aus erkennen.** Ein normaler Tier-1-Lauf (**Sicherheitsbewertung starten**, `gui.btn_run`, Hilfe-ID `run.controls`) auf den Unternehmensbereichen erfasst offene Industrie- oder Gebäudeleittechnik-Ports in `assets/inventory.json`. Prüfen Sie diese Datei auf `502`, `102`, `47808`, `44818`, `20000`, `4840`, `1883`/`8883`, `554` und `161`. Axoltek erzeugt dafür keinen eigenen OT-Befund: Schreiben Sie den Befund von Hand.
- **Niemals automatisch eingreifen.** Die Planer für Behebung und Patch-Ringe stufen OT-Assets als „niemals automatisch ändern“ ein: Jede Änderung daran braucht eine Tier-3-Genehmigung.

**CLI.** `./tools/easy-run.ps1 -Tier 1` nur auf den IT-Bereichen. Verwenden Sie `Invoke-SafeScan.ps1` nicht gegen OT-Adressen.

**Wo die Ergebnisse landen.** `assets/inventory.json`, `evidence/`, `activity-log.md`; Ihre von Hand geschriebenen Befunde gehören nach `findings/`.

**Tier.** Passive Prüfung ist Tier 1, Grenzprüfung ist Tier 2, und jede Prüfung der OT-Telemetrie ist Tier 3 mit den oben genannten Freigaben.

**So prüfen Sie das Ergebnis.** Bestätigen Sie, dass die OT-Bereiche unter `outOfScope` in `scope.json` stehen und dass `activity-log.md` keinen Befehl gegen sie zeigt.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Geltungsbereich & Auftrag |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Geltungsbereich & Auftrag |
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Starten, Notaus und Neu beginnen |
<!-- labels:end -->
