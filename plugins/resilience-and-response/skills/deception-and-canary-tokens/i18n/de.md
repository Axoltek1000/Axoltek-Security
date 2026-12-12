<!-- translation: lang=de source=plugins/resilience-and-response/skills/deception-and-canary-tokens/SKILL.md source-sha256=ab34fa08c965 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Täuschung und Canary-Tokens (Deception and Canary Tokens)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Ein Köder, den niemand mit legitimen Absichten je benutzt, ist einer der günstigsten und zuverlässigsten Alarme überhaupt: Wird er berührt, stimmt etwas nicht. Köder geraten aber auch leicht in Vergessenheit, und ein vergessenes falsches Administratorkonto ist ein echtes Risiko. Dieser Skill hält jeden Köder an der kurzen Leine: geplant mit einer verantwortlichen Person, genehmigt, auf Alarmauslösung geprüft und rechtzeitig mit Nachweis entfernt.

**Voraussetzungen:** Die Scope-Prüfung ist bestanden, die Orte für Köder sind in `engagement/scope.md` benannt, und Sie arbeiten nach `safety-ruleset`. Planen, das Register lesen und nach abgelaufenen Ködern suchen ist Stufe 1 (Tier 1; nur Dateien). Einen Köder in einem echten Verzeichnisdienst, Cloud-Konto, einer Datenbank oder Dateifreigabe einzurichten verändert die Umgebung und ist daher Stufe 3 (Tier 3): `scope.tier3Governance` ist aktiviert und für die Aufgabe liegt eine doppelt signierte Genehmigung (zwei verschiedene, namentlich genannte Personen) vor.

## Token-Typen

| Typ | Was es ist | Alarm, den Sie sehen sollten |
|---|---|---|
| `canary_cloud_key` | ein Zugriffsschlüssel mit einer Alles-verweigern-Grenze (AWS oder Azure) | jede Verwendung des Schlüssels in CloudTrail bzw. in Anmeldeprotokollen |
| `honey_spn` | ein Dienstkonto mit einem SPN, den niemand nutzt | eine Kerberos-Ticketanforderung dafür (Ereignis 4769) |
| `decoy_tier0_account` | ein falsches, privilegiert wirkendes Konto, dem jede Art der Anmeldung verweigert wird | jede Abfrage oder jeder Anmeldeversuch |
| `canary_file` | eine verlockende Datei, die nur eine Markierung enthält | ein Lese-Audit-Ereignis (4663 unter Windows) |
| `canary_db_row` | ein falscher Datensatz in einer echten Tabelle | jede Abfrage, die ihn zurückgibt |
| `decoy_url` | ein Pfad, auf den nichts verlinkt | jede Anfrage danach |

Parameter werden gegen strenge Muster geprüft, bevor sie in einen Plan gelangen, damit ein bösartiger Wert keine zusätzlichen Befehle einschleusen kann. Orte auf öffentlichem Hosting (öffentliche Repositorys, Paste-Seiten, Paketverzeichnisse) werden abgelehnt.

## Lebenszyklus

1. **Planen:** Typ, Parameter, verantwortliche Person, genehmigende Person, Alarmweg, Lebensdauer (Standard 90 Tage, feste Obergrenze 180 Tage). Axoltek schreibt einen Plan mit Schritten zum Einrichten, Überwachen, Prüfen, Stilllegen und Prüfen der Stilllegung, den ein Mensch durchsieht.
2. **Einrichten (Stufe 3):** Eine Person führt die Einrichtungsschritte aus und hält das anschließend fest. Das Festhalten wird ohne Governance für Stufe 3 und eine gültige, doppelt signierte Genehmigung abgelehnt.
3. **Prüfen:** Lösen Sie den Köder gefahrlos so aus, wie es der Plan beschreibt, und halten Sie den Alarm als Nachweis fest. Ein Köder, der keinen Alarm ausgelöst hat, ist ein Befund zur Erkennung, kein Erfolg.
4. **Durchsicht (Sweep):** Alles, was abgelaufen ist, wird mit deutlichen Warnungen als `expired` gekennzeichnet. Das Ablaufdatum kann nie nachträglich verlängert werden; abgelaufene Köder können nicht erneut eingerichtet oder geprüft werden.
5. **Stilllegen:** Eine Person führt die Stilllegungsschritte aus und bestätigt dann mit einem Nachweis, dass das Objekt nicht mehr existiert.

Geheimnisse (Schlüsselmaterial von Canary-Keys, Passwörter von Honey-SPNs) werden auf dem eigenen Computer des Betreibers erzeugt, wenn er den Plan ausführt, und nie in den Plan oder das Register geschrieben. Bitten Sie die Person niemals, sie in den Chat einzufügen.

## Befunde festhalten

Halten Sie in `engagement/findings/` (Schema von `risk-scoring`) fest: Köder, die keinen Alarm ausgelöst haben (Erkennungslücke), abgelaufene Köder, die noch vorhanden sind, und Köder ohne verantwortliche Person. Framework-Bezüge: Täuschungstechniken aus MITRE D3FEND, NIST CSF 2.0 DE.CM, CIS Control 13. Ein Alarm, den Sie selbst haben auslösen sehen, ist bestätigt; „das SIEM sollte es erkennen“ ist `candidate` (potenziell).

## Schutzregeln

- Richten Sie niemals einen Köder ohne die Genehmigung für Stufe 3 ein und niemals an einem Ort, den der Scope nicht abdeckt. Verwenden Sie niemals das Konto einer echten Person als Köder.
- Jeder Köder hat ein Ablaufdatum, eine verantwortliche Person und einen Stilllegungsschritt. Führen Sie die Durchsicht bei jedem Statustermin aus.
- Köder dürfen keinen echten Zugriff gewähren. Ein Canary-Key erhält eine Alles-verweigern-Grenze; einem Köderkonto wird über die Gruppenrichtlinie für Tier 0 jede Art der Anmeldung verweigert.
- Eine automatische Reaktion beim Berühren eines Köders ist ausgeschaltet, sofern sie nicht eine namentlich genannte Person eingeschaltet hat (siehe `alerting-and-approved-auto-response`).
- Kombinieren Sie mit `detection-and-logging-coverage` (erreicht der Alarm einen Menschen?) und `incident-response-readiness`.

## Ausführen mit Axoltek

**Weg über die GUI.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS).

- Canary-Aufgaben der Stufe 3 (zum Beispiel die Canaries für Identität, Cloud, Datenbank und Web) wählen Sie in **„02 · Ausführungsstufe & Governance“** (`gui.card_tier`, Hilfe-ID `tier.tier3`), die nach der Freigabe durch zwei Personen fragt. Wenn eine solche Aufgabe läuft, plant Axoltek nur das passende Honeytoken; es richtet es nie ein.
- Der Bereich **„LAN Tripwire (Netzwerk-Stolperdraht)“** (`dev28.trip_title`, Hilfe-ID `rf.tripwire`) in der Karte **„WLAN-, Netzwerk- & Funkwerkzeuge“** (`dev28.card_title`, Hilfe-ID `rf.v28`) schärft Köder-Ports auf dem gekoppelten Axoltek-Handgerät. Er hört nur zu und hält fest, wer sich verbindet.
- Die **automatische Reaktion beim Berühren eines Köders** wird nur lesend im Bereich **„Alarme und Genehmigungen“** (`dev28.alert_title`, Hilfe-ID `rf.alerting`) angezeigt.

Eine Karte für das Register gibt es noch nicht; verwenden Sie die CLI.

**CLI.** Aus dem Ordner `tools` ausführen. Beachten Sie, dass `--engagement` **vor** dem Befehl steht:

| Aufgabe | Befehl |
|---|---|
| Ein Token planen | `python -m axoltek.deception --engagement ../engagement plan --type canary_file --params "{\"os\": \"linux\", \"path\": \"/srv/finance/old-credentials.txt\"}" --owner "<owner full name>" --approver "<approver full name>" --alert-route "siem:soc" --days 60` |
| Festhalten, dass eine Person es eingerichtet hat (Stufe 3) | `python -m axoltek.deception --engagement ../engagement deployed --id DC-XXXXXXXX --by "<name>" --task T3-IAM-CANARY-01` |
| Festhalten, dass der Alarm ausgelöst hat | `python -m axoltek.deception --engagement ../engagement verify --id DC-XXXXXXXX --evidence alert-evidence.json --by "<name>"` |
| Abgelaufene Tokens finden | `python -m axoltek.deception --engagement ../engagement sweep` |
| Stilllegung beginnen und dann bestätigen, dass es weg ist | `... retire --id DC-XXXXXXXX --by "<name>"`, dann `... confirm-retired --id DC-XXXXXXXX --evidence gone-evidence.json --by "<name>"` |
| Das Register anzeigen | `python -m axoltek.deception --engagement ../engagement status` |
| Das Token hinter einer Aufgabe der Stufe 3 zusammenfassen | `python -m axoltek.deception --engagement ../engagement task-hook --task T3-CLOUD-CANARY-01` |

Typen: `canary_cloud_key`, `honey_spn`, `decoy_tier0_account`, `canary_file`, `canary_db_row`, `decoy_url`. In `--params` brauchen Windows-Pfade innerhalb von JSON doppelte Backslashes. Nachweisdateien sind kleine JSON-Objekte, die Sie selbst schreiben (was Sie getan haben, wann, was Sie gesehen haben). Exit-Code 3 bedeutet, dass ein Schritt im Lebenszyklus abgelehnt wurde; der Grund steht in der Ausgabe.

**Wo die Ergebnisse landen.** `engagement/deception/deception-register.json` (jedes Token und seine Historie), `engagement/deception/plans/<id>.md` und `.json` (die geprüften Schritte) und `engagement/deception/engagement-canary.json` (der eigene Canary-Wert des Engagements).

**Stufe.** Stufe 1 zum Planen, Durchsehen und Lesen. Stufe 3 mit doppelt signierter Genehmigung zum Einrichten.

**So prüfen Sie das Ergebnis.** `status` zeigt jedes Token als `planned`, `deployed`, `verified`, `verification_failed`, `expired`, `retire_pending` oder `retired`. Am Ende des Engagements muss jedes Token `retired` sein, und `sweep` darf keine Warnungen melden.

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Ausführungsstufe & Governance |
| `help.tier.tier3.title` | Tier 3 dual approval | Doppelte Freigabe für Stufe 3 |
| `dev28.trip_title` | LAN Tripwire (network canary) | LAN Tripwire (Netzwerk-Stolperdraht) |
| `help.rf.tripwire.title` | Network tripwire | Netzwerk-Stolperdraht |
| `dev28.card_title` | Wi-Fi, network & radio tools | WLAN-, Netzwerk- & Funkwerkzeuge |
| `help.rf.v28.title` | Wi-Fi, network and radio tools | WLAN-, Netzwerk- und Funkwerkzeuge |
| `dev28.alert_title` | Alerts and approvals | Alarme und Genehmigungen |
| `help.rf.alerting.title` | Alerts and approvals | Alarme und Genehmigungen |
<!-- labels:end -->
