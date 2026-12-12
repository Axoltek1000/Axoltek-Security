<!-- translation: lang=de source=plugins/resilience-and-response/skills/alerting-and-approved-auto-response/SKILL.md source-sha256=1cf5dd0ef97b status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Alarmierung und genehmigte automatische Reaktion (Alerting and Approved Auto-Response)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Ein Alarm, den niemand sieht, ist verschwendet, und eine automatische Sperre, die das Büro-Gateway lahmlegt, ist schlimmer als der Angriff. Dieser Skill richtet einen kleinen Alarmdienst ein, der die richtigen Personen schnell informiert, zwei von ihnen eine Reaktion vom Telefon aus genehmigen lässt und nur in einem einzigen, eng begrenzten und umkehrbaren Fall selbst handelt, den eine namentlich benannte Person eingeschaltet hat.

**Voraussetzungen:** Die Scope-Prüfung ist bestanden, der Auftragsordner existiert, und Sie arbeiten nach `safety-ruleset`. Status lesen, das Audit-Protokoll prüfen und eine Testbenachrichtigung senden ist Stufe 1 (Tier 1). Den Dienst so zu betreiben, dass er Alarme empfängt, ist Stufe 2 (Tier 2; er lauscht im Netzwerk und sendet Nachrichten). Jede Eindämmung eines echten Assets ist Stufe 3 (Tier 3) und läuft über `containment-and-dfir`.

## So funktioniert es

- **Eingang.** SIEM- und Canary-Quellen signieren jede Anfrage (HMAC mit Zeitstempel und Nonce); das Handgerät signiert mit seinem eigenen Geräteschlüssel. Unsignierte, wiederholte, zu große oder fehlerhafte Anfragen werden abgelehnt. Es gelten Ratenbegrenzungen.
- **Benachrichtigungen** enthalten genau fünf Felder: Kurz-ID des Auftrags, Schweregrad, Ereignisklasse, Paket-ID und einen Link. Hostnamen, Benutzernamen, IP-Adressen und Köderwerte können niemals einen Kanal eines Dritten erreichen. SMTP verwendet immer STARTTLS.
- **Genehmigungen.** Ein Eindämmungsvorschlag wird zu einem Paket mit SHA-256. Jede genehmigende Person erhält einen eigenen Einmal-Link (standardmäßig 2 Stunden, nie länger als das 4-Stunden-Paket). Das Öffnen des Links zeigt nur eine Bestätigungsseite; zum Genehmigen müssen der eigene Name eingetippt und ein Grund angegeben werden, und drei Fehlversuche machen den Link ungültig. Zwei verschiedene benannte Personen setzen das Paket auf APPROVED; danach entscheiden die Eindämmungsschranken, und höchstens wird ein Ausführungspaket geschrieben, das eine Person auslöst.
- **Vier-Augen-Prinzip beim Start.** Der Dienst startet nicht, wenn die Genehmigenden nicht zwei verschiedene reale Personen sind oder sich einen Kanal teilen.
- **Automatische Reaktion auf Köder (standardmäßig aus).** Nur wenn eine benannte Person sie mit Namen und Datum in `scope.json` oder `alerting.json` aktiviert hat. Sie kann nur zwei Dinge tun: das im Täuschungsregister benannte Köderobjekt deaktivieren (niemals ein im Alarm genanntes Konto oder einen Host) und eine externe Quelladresse für 1 Stunde sperren, einmal verlängerbar, nie über 2 Stunden hinaus. Gateways, DNS-Server, Domänencontroller, Hosts, die nie berührt werden dürfen, Netze der Genehmigenden sowie private und Loopback-Adressen werden nie gesperrt. Abgelaufene Sperren werden entfernt und die Entfernung wird geprüft; eine nicht bestätigte Entfernung löst einen dringenden Alarm aus, bis eine Person sie bestätigt.
- **Audit.** Jedes Ereignis kommt in ein per Hash verkettetes Protokoll, dessen Kopf im Nachweis-Manifest verankert ist; Änderungen oder Löschungen werden so erkannt.

## Befunde festhalten

Halten Sie Lücken in der Bereitschaft in `engagement/findings/` fest (Schema von `risk-scoring`): Alarme ohne Weg zu einer Person, nur eine genehmigende Person, Genehmigende, die sich ein Telefon oder einen Kanal teilen, keine Testbenachrichtigung bei der letzten Übung. Framework-Bezüge: NIST CSF 2.0 DE.AE / RS.CO, CIS Control 17. Eine Benachrichtigung, deren Eingang Sie gesehen haben, ist bestätigt; eine, von der nur angenommen wird, dass sie funktioniert, ist `candidate`.

## Schutzregeln

- Schalten Sie niemals selbst die Live-Ausführung (`execution.live`) oder die automatische Reaktion auf Köder ein. Beides braucht die Entscheidung einer benannten Person, festgehalten mit Name und Datum.
- Erfinden Sie niemals Namen von Genehmigenden, und lassen Sie niemals eine Person beide Genehmigungsplätze belegen.
- Geheimnisse (SIEM-HMAC-Secrets, ntfy-Tokens, Webhook-URLs, der Geräteschlüssel) bleiben in Umgebungsvariablen, die über `*Env`-Schlüssel benannt sind, oder im von Git ignorierten Auftragsordner. Bitten Sie die Person nie, sie in den Chat einzufügen, und wiederholen Sie niemals einen Geräteschlüssel, den das Werkzeug ausgegeben hat.
- Binden Sie an Loopback, es sei denn, die Person braucht ausdrücklich eine Bindung im LAN und hat `service.allowNonLoopbackBind` auf true gesetzt.
- Kombinieren Sie mit `deception-and-canary-tokens` (was die Köder sind) und `containment-and-dfir` (was ein genehmigtes Paket tut).

## Ausführen mit Axoltek

**Weg über die GUI.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS) und öffnen Sie den Bereich **„Alarme und Genehmigungen“** (`dev28.alert_title`, Hilfe-ID `rf.alerting`) in der Karte **„WLAN-, Netzwerk- & Funkwerkzeuge“** (`dev28.card_title`, Hilfe-ID `rf.v28`).

1. Drücken Sie **„Aktualisieren“** (`dev28.refresh`). Der Bereich zeigt, ob der Dienst läuft, seine Adresse, verknüpfte Geräte, Genehmigende und ob Probelauf (Dry Run) oder Live-Betrieb.
2. Die Plattform startet den Dienst nie für Sie. Kopieren Sie den angezeigten Startbefehl (**„Kopieren“**, `dev28.copy`) und führen Sie ihn in einem Terminal aus.
3. Wenn das Handgerät per USB gekoppelt ist, erzeugt **„Gerät mit dem Alarmdienst verknüpfen“** (`dev28.alert_link`) den Geräteschlüssel und übergibt ihn über das Kabel an das Gerät. **„Testereignis senden“** (`dev28.alert_test`) prüft den Weg von Anfang bis Ende.
4. **„Eindämmungsanfragen, die auf zwei Genehmiger warten“** (`dev28.alert_pending`) listet offene Pakete. Genehmigungslinks werden hier nie angezeigt; sie gehen nur an das Telefon der jeweiligen genehmigenden Person.
5. **„Automatische Reaktion, wenn ein Köder berührt wird“** (`dev28.alert_decoy`) ist nur lesbar.

**CLI.** Kopieren Sie zuerst `data/alerting/alerting.template.json` nach `engagement/alerting.json` und ersetzen Sie jeden Wert `REPLACE` durch echte Namen und lange zufällige Topics. Dann aus dem Ordner `tools`:

| Aufgabe | Befehl |
|---|---|
| Konfiguration, Zustimmungen, Sperren und Pakete prüfen | `python -m axoltek.alerting status --engagement ../engagement` |
| Eine Testbenachrichtigung an alle (oder einen) Kanal senden | `python -m axoltek.alerting test-notify --engagement ../engagement --channel ntfy-approver-1` |
| Den Dienst starten (standardmäßig Loopback) | `python -m axoltek.alerting serve --engagement ../engagement` |
| Bindung im LAN (braucht zusätzlich die Zustimmung in der Konfiguration) | ergänzen Sie `--bind <address> --port 8711` |
| Abgelaufene Sperren sofort entfernen | `python -m axoltek.alerting sweep --engagement ../engagement` |
| Das Audit-Protokoll prüfen | `python -m axoltek.alerting verify --engagement ../engagement` |
| Eine Person bestätigt eine nicht bestätigte Entfernung einer Sperre | `python -m axoltek.alerting confirm-removal --engagement ../engagement --block-id <id> --by "<full name>" --note "<what you checked>"` |
| Einen Geräteschlüssel ohne GUI erzeugen | `python -m axoltek.alerting provision-device --engagement ../engagement --label handheld` |

`provision-device` gibt den Schlüssel einmal aus. Bevorzugen Sie die Schaltfläche in der GUI, die den Schlüssel direkt an das Gerät übergibt. Wenn Sie den Befehl verwenden, gibt die Person den Schlüssel über die gekoppelte serielle Verbindung an das Gerät weiter; er darf weder in den Chat eingefügt noch anderswo gespeichert werden.

**Wo die Ergebnisse landen.** `engagement/alerting.json` (Konfiguration und Geräteschlüssel, von Git ignoriert), `engagement/alerts/packages/<PKG-ID>.json`, `engagement/alerts/approvals/tokens.json` (nur Hashes der Links), `engagement/alerts/state/blocks.json`, `engagement/alerts/audit.jsonl` sowie Audit-Anker in `engagement/evidence/evidence-manifest.jsonl`.

**Stufe.** Stufe 1 für `status`, `verify` und `test-notify`. Stufe 2, um den Dienst zu betreiben. Stufe 3 mit zwei benannten Genehmigenden für alles, was ein echtes Asset eindämmt. Die automatische Reaktion auf Köder ist die einzige automatische Aktion und nur nach Zustimmung einer benannten Person.

**So prüfen Sie das Ergebnis.** `status` zeigt `execution_live: false` und `decoy_auto_response: false`, sofern niemand sie bewusst geändert hat, und listet die Gründe auf. `serve` beendet sich mit Code 2 und erklärt den Grund, wenn das Vier-Augen-Prinzip verletzt ist. `verify` liefert `"ok": true`. `test-notify` liefert `ok` für jeden Kanal, und die Genehmigenden bestätigen, dass die Nachricht angekommen ist.

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `dev28.alert_title` | Alerts and approvals | Alarme und Genehmigungen |
| `help.rf.alerting.title` | Alerts and approvals | Alarme und Genehmigungen |
| `dev28.card_title` | Wi-Fi, network & radio tools | WLAN-, Netzwerk- & Funkwerkzeuge |
| `help.rf.v28.title` | Wi-Fi, network and radio tools | WLAN-, Netzwerk- und Funkwerkzeuge |
| `dev28.refresh` | Refresh | Aktualisieren |
| `dev28.copy` | Copy | Kopieren |
| `dev28.alert_link` | Link device to alert service | Gerät mit dem Alarmdienst verknüpfen |
| `dev28.alert_test` | Send test event | Testereignis senden |
| `dev28.alert_pending` | Containment requests waiting for two approvers | Eindämmungsanfragen, die auf zwei Genehmiger warten |
| `dev28.alert_decoy` | Automatic response when a decoy is touched | Automatische Reaktion, wenn ein Köder berührt wird |
<!-- labels:end -->
