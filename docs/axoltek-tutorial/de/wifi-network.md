<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# WLAN und Netzwerkwerkzeuge

[Zurück zum Inhaltsverzeichnis](index.md)

Sprachen: [English](../en/wifi-network.md) · [Español](../es/wifi-network.md) · [Français](../fr/wifi-network.md) · [Deutsch](../de/wifi-network.md) · [Italiano](../it/wifi-network.md) · [Português](../pt/wifi-network.md) · [日本語](../ja/wifi-network.md) · [한국어](../ko/wifi-network.md) · [简体中文](../zh-Hans/wifi-network.md) · [繁體中文](../zh-Hant/wifi-network.md)

Menü 1 prüft das WLAN in Ihrer Umgebung und überwacht, sobald das Gerät in Ihrem eigenen Netz ist, dieses Netz auf Eindringlinge.

Im Bluetooth-Modus startet das Gerät bei jedem WLAN-Eintrag zuerst im Normalmodus neu (etwa 10 s). LAN-Werkzeuge, Netzwerkdiagnose und WireGuard warten danach bis zu 20 s, bis das gespeicherte WLAN verbunden ist.

<!-- feature: wifi-scan -->
## Zugangspunkte scannen und prüfen

**Wo zu finden:** `1. [Wi] Wi-Fi/Network` > `1. Scan & Inspect APs`

<!-- section: what -->
### Was es tut

Listet die WLAN-Netze in Ihrer Umgebung auf (drei Durchgänge, aktiv und passiv, bis zu etwa 12 s) und bewertet jedes: offen, altes WEP/WPA, nur WPA2, versteckt oder starkes Signal, das nach außen dringt.

<!-- section: when -->
### Wann man es nutzt

Um die Sicherheit Ihres eigenen WLANs zu prüfen oder zu sehen, was Außenstehende von der Straße aus sehen.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Es hört nur die Ankündigungen der Netze; es verbindet sich nie. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 1. Wi-Fi, markieren Sie 1. Scan & Inspect APs und drücken Sie das Rad.
2. Warten Sie, bis der Scan fertig ist (bis zu etwa 12 s; er endet, sobald die Durchgänge abgeschlossen sind).
3. Drehen Sie das Rad, um die Netze durchzugehen, die riskantesten zuerst.
4. Drücken Sie das Rad oder OK, um zu beenden.

![Zugangspunkte scannen und prüfen: der Menüeintrag, hervorgehoben](../images/wifi-scan-menu.png)

![Zugangspunkte scannen und prüfen: die Liste der Netze (Namen maskiert)](../images/wifi-scan-run.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Jede Karte zeigt den Schweregrad (CRIT, HIGH, MED, LOW oder PASS), Kanal und Signal, die Schwäche (WEAK) und die Abhilfe (FIX), zum Beispiel „Enable WPA3-SAE/PMF“. Auf den Bildschirmfotos sind Netzwerknamen als WiFi-01 maskiert.

<!-- section: next -->
### Wie es weitergeht

Beheben Sie zuerst das schwächste Netz an Ihrem Router. Der Sprachbefehl „scan network“ startet denselben Scan.

<!-- feature: wifi-sniff -->
## Probe- und EAPOL-Mithören

**Wo zu finden:** `1. [Wi] Wi-Fi/Network` > `2. Probe/EAPOL Sniff`

<!-- section: what -->
### Was es tut

Hört 120 Sekunden lang den WLAN-Verkehr mit und zählt Probe-Anfragen (Telefone, die bekannte Netze suchen), EAPOL-Handshakes (Geräte, die sich anmelden) und Deauthentifizierungs-Rahmen.

<!-- section: when -->
### Wann man es nutzt

Um zu sehen, wie gesprächig die Geräte in der Umgebung sind, oder ob jemand Geräte aus dem WLAN wirft.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Es empfängt nur, zählt aber auch Rahmen von Telefonen Unbeteiligter. Erfassen Sie nur, was der Test braucht. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 1. Wi-Fi, markieren Sie 2. Probe/EAPOL Sniff und drücken Sie das Rad.
2. Beobachten Sie den Countdown (120 s). Drehen Sie das Rad für +60 s oder drücken Sie BACK zum vorzeitigen Stoppen.
3. Zeile 2 sagt, ob es durch die Kanäle 1-13 springt oder auf einem Kanal bleibt (zum Beispiel, während das Gerät mit einem WLAN verbunden ist).
4. Lesen Sie die Abschlusskarte und drücken Sie das Rad oder OK.

![Probe- und EAPOL-Mithören: der Menüeintrag, hervorgehoben](../images/wifi-sniff-menu.png)

![Probe- und EAPOL-Mithören: der Laufbildschirm während der Arbeit](../images/wifi-sniff-run.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Anzahl der Probes, EAPOL-, Deauth- und Beacon-Rahmen. Null Rahmen, nicht einmal Beacons, bedeutet einen sehr ruhigen Ort oder einen WLAN-Empfangsfehler. Rot angezeigte Deauth-Rahmen bedeuten, dass möglicherweise ein Netz angegriffen wird.

<!-- section: next -->
### Wie es weitergeht

Sehen Sie Deauth-Rahmen in Ihrem eigenen Netz, aktivieren Sie Protected Management Frames (802.11w) am Router.

<!-- feature: wifi-portal -->
## Captive-Portal-Sensibilisierungstest

**Wo zu finden:** `1. [Wi] Wi-Fi/Network` > `3. Captive Portal AP`

<!-- section: what -->
### Was es tut

Startet einen falschen Gäste-WLAN-Hotspot mit Anmeldeseite, um zu prüfen, ob Menschen unbekannten Netzen beitreten. Es zählt Seitenaufrufe und Zustimmungen; es fragt nie nach Passwörtern und speichert keine.

<!-- section: when -->
### Wann man es nutzt

Nur bei einer geplanten Mitarbeiterschulung auf dem eigenen Gelände und mit Erlaubnis.

<!-- section: safe -->
### Ist es sicher und erlaubt?

> **SENDET.** Es sendet ein WLAN-Netz, dem echte Menschen beitreten können. Nutzen Sie es nur mit Einwilligung und schalten Sie es direkt danach aus. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 1. Wi-Fi, markieren Sie 3. Captive Portal AP und drücken Sie das Rad. Eine Einstellungsliste öffnet sich; noch wird nichts gesendet.
2. Optional: Drehen Sie zu 2. Tpl und drücken Sie, um das Seitendesign zu wechseln.
3. Drehen Sie zu 1. [START Captive Portal] und drücken Sie das Rad, um es zu starten. Achtung: Auch 3. Preset, 4. CloneAP oder 5. Custom SSID starten den Hotspot mit diesem Namen.
4. Wählen Sie am Ende 1. [STOP Portal AP] und dann 6. [Back to Menu].

![Captive-Portal-Sensibilisierungstest: der Menüeintrag, hervorgehoben](../images/wifi-portal-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Die Kopfzeile zeigt PORTAL ON mit V (Aufrufe) und C (Personen, die zugestimmt haben). Hohe Zahlen bedeuten, dass das Personal geschult werden sollte.

<!-- section: next -->
### Wie es weitergeht

Stoppen Sie das Portal, löschen Sie nicht benötigte Zählungen und klären Sie das Personal über unbekannte WLANs auf.

<!-- feature: wifi-wids -->
## Deauth-WIDS-Prüfung

**Wo zu finden:** `1. [Wi] Wi-Fi/Network` > `4. Deauth WIDS Check`

<!-- section: what -->
### Was es tut

Ein 60-Sekunden-Mithörer wie beim Probe- und EAPOL-Mithören, ausgerichtet auf Deauthentifizierungsangriffe (ein einfacher drahtloser Einbruchsmelder).

<!-- section: when -->
### Wann man es nutzt

Wenn das WLAN ohne erkennbaren Grund immer wieder abbricht.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Es empfängt nur; das Gerät sendet nie Deauthentifizierungs-Rahmen. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 1. Wi-Fi, markieren Sie 4. Deauth WIDS Check und drücken Sie das Rad.
2. Lassen Sie es 60 s laufen (drehen für +30 s, BACK zum Stoppen).
3. Lesen Sie die Abschlusskarte.

![Deauth-WIDS-Prüfung: der Menüeintrag, hervorgehoben](../images/wifi-wids-menu.png)

![Deauth-WIDS-Prüfung: der Laufbildschirm während der Arbeit](../images/wifi-wids-run.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„Deauth/WIDS Alerts“ über null (rot) bedeutet, dass in der Nähe Deauthentifizierungs-Rahmen gesehen wurden.

<!-- section: next -->
### Wie es weitergeht

Wiederholen Sie die Prüfung nahe am Zugangspunkt; bleiben die Warnungen, aktivieren Sie 802.11w am Router und informieren Sie den Netzbetreiber.

<!-- feature: wifi-tripwire -->
## Netzwerkfalle (LAN-Tripwire)

**Wo zu finden:** `1. [Wi] Wi-Fi/Network` > `5. LAN Tripwire`

<!-- section: what -->
### Was es tut

Öffnet Köder-Dienstports (etwa SSH, SMB, RDP) auf der eigenen Adresse des Geräts in Ihrem Netz. Niemand sollte sich je damit verbinden, daher ist jede Verbindung ein Alarm.

<!-- section: when -->
### Wann man es nutzt

Als günstiger Frühwarnsensor im Heim- oder Büronetz.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Es lauscht nur auf dem Gerät selbst und verbindet sich nie nach außen. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Verbinden Sie sich zuerst mit Ihrem WLAN: 9. Settings > 1. Connect Local WiFi.
2. Öffnen Sie 1. Wi-Fi, markieren Sie 5. LAN Tripwire und drücken Sie das Rad.
3. Drücken Sie das Rad zum Scharf- oder Unscharfschalten. Drehen Sie das Rad, um durch die Treffer zu blättern.
4. Drücken Sie OK/BACK (oder halten Sie das Rad), um zu beenden; die Falle läuft im Hintergrund weiter. Im Bluetooth-Modus startet das Gerät zuerst im Normalmodus neu und wartet auf das gespeicherte WLAN.

![Netzwerkfalle (LAN-Tripwire): der Menüeintrag, hervorgehoben](../images/wifi-tripwire-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Jeder Treffer zeigt Uhrzeit, Adresse des Besuchers und Port sowie die ersten gesendeten Bytes („peek“). Jeder Treffer bedeutet, dass etwas Ihr Netz abtastet.

<!-- section: next -->
### Wie es weitergeht

Suchen Sie das Gerät mit dieser Adresse. Der Alarmdienst der GUI kann diese Meldungen auf Ihr Telefon schicken.

<!-- feature: wifi-baseline -->
## Netz-Grundbestand festlegen

**Wo zu finden:** `1. [Wi] Wi-Fi/Network` > `6. Set LAN Baseline`

<!-- section: what -->
### Was es tut

Durchsucht Ihr Netz schonend (etwa 17 Anfragen pro Sekunde, bis zu 45 s lang) und speichert die Liste der jetzt vorhandenen Geräte. Der Durchlauf kann früher fertig sein; das gilt als abgeschlossen. Die Neugeräte-Überwachung vergleicht damit.

<!-- section: when -->
### Wann man es nutzt

Einmal, wenn Sie wissen, dass alle Geräte im Netz Ihnen gehören.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Es fragt nur „Wer ist da?“; es meldet sich nie bei den Geräten an und scannt sie nicht. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Verbinden Sie sich zuerst mit Ihrem WLAN (9. Settings > 1).
2. Öffnen Sie 1. Wi-Fi, markieren Sie 6. Set LAN Baseline und drücken Sie das Rad.
3. Drücken Sie das Rad, um zu durchsuchen und zu speichern. Das ersetzt einen alten Grundbestand.
4. Warten Sie auf den Fortschrittsbalken und drücken Sie dann OK/BACK zum Beenden (OK während der Suche bricht sie ab).

![Netz-Grundbestand festlegen: der Menüeintrag, hervorgehoben](../images/wifi-baseline-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„Saved baseline: N devs“ ist die Anzahl der gespeicherten Geräte.

<!-- section: next -->
### Wie es weitergeht

Schalten Sie 7. New-Device Watch ein.

<!-- feature: wifi-watch -->
## Neugeräte-Überwachung

**Wo zu finden:** `1. [Wi] Wi-Fi/Network` > `7. New-Device Watch`

<!-- section: what -->
### Was es tut

Alle paar Minuten (Standard 10) durchsucht es das Netz und meldet neue Geräte, eine geänderte Router-Adresse (ein Zeichen für ARP-Spoofing), verdächtige DNS-Antworten und Änderungen bei Captive Portals.

<!-- section: when -->
### Wann man es nutzt

Zu Hause oder in einem kleinen Büro, wo Sie wissen, welche Geräte dazugehören.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Dieselbe schonende Suche wie beim Grundbestand; es scannt nie Ports. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Legen Sie zuerst einen Grundbestand fest (6. Set LAN Baseline).
2. Öffnen Sie 1. Wi-Fi, markieren Sie 7. New-Device Watch und drücken Sie das Rad.
3. Drücken Sie das Rad, um die Überwachung ein- oder auszuschalten. Drehen Sie, um durch die Meldungen zu blättern.
4. Drücken Sie OK/BACK zum Beenden; die Überwachung läuft weiter.

![Neugeräte-Überwachung: der Menüeintrag, hervorgehoben](../images/wifi-watch-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„Base“ und „Now“ zeigen, wie viele Geräte erwartet und wie viele gesehen werden. DNS:HIJACK? oder Net:PORTAL in Rot brauchen Aufmerksamkeit. Telefone mit zufälligen Adressen können jeden Tag neu wirken.

<!-- section: next -->
### Wie es weitergeht

Prüfen Sie unbekannte Geräte in 8. Show LAN Devices und an Ihrem Router.

<!-- feature: wifi-devices -->
## Geräte im Netz anzeigen

**Wo zu finden:** `1. [Wi] Wi-Fi/Network` > `8. Show LAN Devices`

<!-- section: what -->
### Was es tut

Listet die im Netz gefundenen Geräte mit Adresse und Hardware-Kennung auf. Der Durchlauf dauert bis zu 45 s und kann früher fertig sein (abgeschlossen). Auf den Bildschirmfotos sind Adressen und Hardware-Kennungen maskiert.

<!-- section: when -->
### Wann man es nutzt

Um zu sehen, was gerade in Ihrem Netz ist.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Reine Leseliste; Drücken des Rads startet dieselbe schonende Suche wie beim Grundbestand. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 1. Wi-Fi, markieren Sie 8. Show LAN Devices und drücken Sie das Rad.
2. Drehen Sie zum Blättern. Drücken Sie das Rad, um erneut zu suchen.
3. Drücken Sie OK/BACK zum Beenden.

![Geräte im Netz anzeigen: der Menüeintrag, hervorgehoben](../images/wifi-devices-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Ein rotes * kennzeichnet ein Gerät, das nicht im Grundbestand ist. Ein r kennzeichnet eine zufällige (private) Adresse, typisch für Telefone. Der Router erscheint grün.

<!-- section: next -->
### Wie es weitergeht

Ordnen Sie jedes *-Gerät zu. Ist eines unbekannt, ändern Sie das WLAN-Passwort.

<!-- feature: wifi-diag -->
## Netzwerkdiagnose

**Wo zu finden:** `1. [Wi] Wi-Fi/Network` > `9. Net Diagnostics`

<!-- section: what -->
### Was es tut

Ein Netzwerktester für die Hosentasche: WLAN-Verbindungsdaten, IP/Gateway/DNS, Ping, DNS-Abfrage, Prüfung eines TCP-Ports sowie Latenz und Geschwindigkeit. Ein Lauf dauert höchstens 50 s; die GUI reagiert weiter und kann ihn stoppen.

<!-- section: when -->
### Wann man es nutzt

Wenn „das Internet langsam ist“ oder ein Gerät einen Server nicht erreicht.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Jeder Test betrifft nur ein Ziel und nur auf Ihren Wunsch. Es ist kein Portscanner. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Verbinden Sie sich zuerst mit einem WLAN (9. Settings > 1).
2. Öffnen Sie 1. Wi-Fi, markieren Sie 9. Net Diagnostics und drücken Sie das Rad.
3. Drehen Sie zu einem Test und drücken Sie das Rad, um ihn auszuführen. Mit Target> und Port> ändern Sie das Testziel.
4. Drücken Sie OK/BACK (oder wählen Sie [Back]) zum Beenden.

![Netzwerkdiagnose: der Menüeintrag, hervorgehoben](../images/wifi-diag-menu.png)

![Netzwerkdiagnose: der Laufbildschirm während der Arbeit](../images/wifi-diag-run.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

PING OK oder PING FAILED, DNS OK oder DNS FAILED und die Zeiten. Ein fehlgeschlagener Ping zum Gateway deutet auf das WLAN; ein erfolgreicher Ping mit fehlgeschlagenem DNS deutet auf DNS.

<!-- section: next -->
### Wie es weitergeht

Beheben Sie die erste Ebene, die versagt (WLAN, dann Router, dann DNS, dann Server).

<!-- feature: wifi-wireguard -->
## WireGuard-VPN

**Wo zu finden:** `1. [Wi] Wi-Fi/Network` > `10. WireGuard VPN`

<!-- section: what -->
### Was es tut

Verbindet das Gerät mit Ihrem eigenen WireGuard-VPN-Server, damit sein Verkehr in unsicheren Netzen durch Ihr VPN läuft.

<!-- section: when -->
### Wann man es nutzt

In öffentlichen WLANs oder um von außen ins Heimnetz zu kommen.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Die Schlüssel lassen sich nur per USB-Kabel aus der GUI laden und werden nie angezeigt oder zurückgegeben. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Laden Sie die VPN-Einstellungen aus der GUI per USB (Reiter Wireless > WireGuard VPN).
2. Öffnen Sie am Gerät 1. Wi-Fi > 10. WireGuard VPN.
3. Wählen Sie Connect VPN und drücken Sie das Rad. Status / Details zeigt den Zustand.
4. Wählen Sie am Ende Disconnect VPN; OK/BACK beendet.

![WireGuard-VPN: der Menüeintrag, hervorgehoben](../images/wifi-wireguard-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Der Titel zeigt UP bei bestehender Verbindung, READY wenn eingerichtet, aber aus, und NO CFG, wenn keine Einstellungen geladen sind.

<!-- section: next -->
### Wie es weitergeht

Schalten Sie Auto-connect nur ein, wenn Sie das VPN bei jeder WLAN-Verbindung wollen.

<!-- feature: wifi-travel -->
## Reiserouter

**Wo zu finden:** `1. [Wi] Wi-Fi/Network` > `11. Travel Router`

<!-- section: what -->
### Was es tut

Teilt das WLAN, mit dem das Gerät verbunden ist (zum Beispiel im Hotel), als eigenen geschützten Hotspot, sodass Laptop und Telefon nur das Gerät sehen. Er schaltet sich nach einem Timer ab (Standard 60 Minuten).

<!-- section: when -->
### Wann man es nutzt

Auf Reisen, um eigene Geräte aus einem geteilten Netz herauszuhalten.

<!-- section: safe -->
### Ist es sicher und erlaubt?

> **SENDET.** Es sendet einen WLAN-Hotspot. Nutzen Sie ihn nur für Ihre eigenen Geräte. Das Passwort steht nur auf dem Gerätebildschirm. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Verbinden Sie sich zuerst mit dem vorgelagerten WLAN (9. Settings > 1).
2. Öffnen Sie 1. Wi-Fi, markieren Sie 11. Travel Router und drücken Sie das Rad.
3. Wählen Sie Start Hotspot. Mit Show SSID + Password lesen Sie die Daten am Gerät ab.
4. Wählen Sie am Ende Stop Hotspot. [Back] lässt ihn im Hintergrund weiterlaufen.

![Reiserouter: der Menüeintrag, hervorgehoben](../images/wifi-travel-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Die Statuszeile zeigt, wie viele Geräte verbunden sind und wann er abschaltet. Solange er läuft, ist der Kopplungs-Hotspot des Geräts aus: Nutzen Sie für die GUI das USB-Kabel.

<!-- section: next -->
### Wie es weitergeht

Stoppen Sie den Hotspot, wenn Sie gehen. Nutzen Sie New Password, bevor Sie ihn mit einer neuen Gruppe teilen.

---

Diese Anleitung ist Teil von Axoltek und steht wie die übrige Dokumentation unter der Lizenz Apache-2.0 (siehe REUSE.toml). Die Bildschirmfotos stammen von einem echten Gerät im Datenschutzmodus, daher sind Adressen, Netzwerknamen und Codes maskiert; sie gelten für alle Sprachen.
