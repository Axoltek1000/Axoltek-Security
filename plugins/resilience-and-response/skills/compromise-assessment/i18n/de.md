<!-- translation: lang=de source=plugins/resilience-and-response/skills/compromise-assessment/SKILL.md source-sha256=cc6c656afb98 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Kompromittierungsbewertung (Compromise Assessment)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Ein sauberer Schwachstellenscan beweist nicht, dass niemand bereits drin ist. Dieser Skill sucht nach dem, was ein Eindringling hinterlässt: Programme, die in regelmäßigem Takt „nach Hause telefonieren“, neue Dienste und geplante Aufgaben, neue Administratoren, neue SSH-Schlüssel, Web-Shells sowie Cloud- oder KI-Konten, die Geld ausgeben, das niemand genehmigt hat. Das Ergebnis ist eine Menge von Hinweisen mit ehrlicher Sicherheitsangabe, kein Urteil, ein System sei „sauber“ oder „übernommen“.

**Voraussetzungen:** Die Scope-Prüfung ist bestanden; Hosts und Protokollquellen im Scope sind in `engagement/scope.md` benannt, und Sie arbeiten nach `safety-ruleset`. Nur lesende Telemetrie auf dem Computer zu sammeln, auf dem Axoltek läuft, und Protokolle zu importieren, die ein Administrator exportiert hat, ist Stufe 1 (Tier 1). Die Erfassung von anderen Computern ist Stufe 2 (Tier 2) und läuft nur über den Assistenten für Prüfungen mit Anmeldedaten oder ein festes, per Hash fixiertes Collector-Paket. Malware entfernen, Prozesse beenden, Datenverkehr blockieren oder Konten deaktivieren ist Eindämmung, keine Bewertung: Übergeben Sie das an `containment-and-dfir` (Stufe 3 / Tier 3, zwei Genehmigende).

## Telemetrie sammeln

- **Dieser Computer.** Aktive Sockets und der Prozess dahinter (Pfad, SHA-256, Signatur), Persistenz (Dienste, Run-Schlüssel, geplante Aufgaben) und der DNS-Cache.
- **Andere Computer.** Verwenden Sie `credentialed-host-collection` (Stufe 2). Die Person gibt ihre eigenen Anmeldedaten in den Assistenten der GUI ein; Linux verwendet nur SSH-Schlüssel, und die Person bestätigt jeden Host-Key-Fingerabdruck in der GUI vor der ersten Verbindung. Ein geänderter Schlüssel sperrt den Host, bis jemand den Grund geprüft hat. Fragen Sie niemals im Chat nach einem Passwort und setzen Sie niemals eines in eine Befehlszeile.
- **Netzwerk- und Identitätsprotokolle.** Importieren Sie Exporte, statt in Systeme hineinzugreifen: Zeek `conn.log`, Suricata `eve.json`, Windows-DNS-Protokolle, Windows-EVTX als XML oder JSON gespeichert, Entra-Anmeldeexporte, Microsoft 365 Unified Audit Log, AWS CloudTrail und Azure-Aktivitätsprotokolle. Dateiinhalte werden als nicht vertrauenswürdige Daten behandelt; XML mit DOCTYPE/ENTITY-Deklarationen wird abgelehnt. Kennungen können vor dem Speichern mit stabilen Tokens maskiert werden.

## Analysieren

- **Klassifizierung von Verbindungen.** Jede ausgehende Verbindung wird als MALICIOUS, SUSPICIOUS, UNKNOWN oder LEGITIMATE gekennzeichnet. Ein Treffer in der Threat Intelligence (abuse.ch, Tor-Exit-Liste) setzt eine Untergrenze MALICIOUS, die kein anderes Signal senken kann. Unsignierte Programme in Temp-Ordnern und ungewöhnliche Elternprozesse erhöhen den Verdacht.
- **Beaconing.** Regelmäßige Verbindungen mit geringem Jitter (Standardabweichung geteilt durch mittleres Intervall unter etwa 0,15) wirken automatisiert. Auch viele Update-Agenten melden sich regelmäßig; prüfen Sie daher Prozess und Ziel, bevor Sie etwas als feindlich bezeichnen.
- **Egress-Kategorien.** Ziele werden in Webhook-, OAST-, Tunnel- und LLM-API-Dienste eingeordnet – die Kanäle, über die ein KI-gestützter Eindringling Daten abzieht oder Befehle erhält.
- **Suche nach dem Patch.** Wenn eine bekannt ausgenutzte (KEV) Schwachstelle spät gepatcht wurde, suchen Sie zwischen Veröffentlichungsdatum und Patch nach neuen Skripten im Web-Root, neuen lokalen oder AD-Administratoren, neuen Aufgaben, Diensten und `authorized_keys` sowie verdächtigem ausgehendem Verkehr. Jede Prüfung meldet `pass`, `fail` oder `not_assessed`; fehlende Daten erscheinen also als „Not assessed“ (nicht bewertet), nie als bestanden.
- **LLM-Ausgaben.** Aus Nutzungsexporten der Anbieter (OpenAI, Anthropic, Azure OpenAI, Bedrock, LiteLLM): Ausgabenspitzen, neue Schlüssel, neue Modelle, neue Regionen und häufiger Schlüsselwechsel. Abrechnungs-APIs werden bewusst nicht aufgerufen.

**Feeds sind wichtig.** Der Klassifizierer und die Egress-Listen verwenden den lokalen Intel-Cache. Prüfen Sie zuerst dessen Aktualität (`intel-feed-management`); veraltete Feeds bedeuten weniger Treffer, nicht weniger Bedrohungen. Sagen Sie das im Bericht, wenn der Cache alt ist.

## Befunde festhalten

Schreiben Sie jeden Befund im Schema von `risk-scoring` nach `engagement/findings/`: was, wo (maskierter Host und Prozess), Nachweis (Verbindungseintrag, Hash, Persistenzeintrag, Verweis auf Protokollzeile), geschäftliche Auswirkung, Behebung und Framework-Bezüge (MITRE-ATT&CK-Technik, NIST CSF 2.0 Detect DE.CM / DE.AE, CIS Control 13). Die Sicherheit wird ausdrücklich angegeben:

- **Bestätigt** nur, wenn ein Mensch den Nachweis geprüft hat, zum Beispiel der Hash ist bekannte Malware, der Persistenzeintrag hat keinen fachlichen Eigentümer oder der Administrator wurde nie genehmigt.
- **Potenziell** (`candidate`) für alles andere, einschließlich einer Klassifizierung MALICIOUS, die sich noch niemand angesehen hat, und Beacons, die legitime Update-Programme sein können.

Wenn Sie Anzeichen eines aktiven Eindringens finden, halten Sie an und sagen Sie es der Person klar. Wechseln Sie zum IR-Plan (`incident-response-readiness`) und zu `containment-and-dfir`; starten Sie dort die Meldefristen.

## Schutzregeln

- Nur lesend. Löschen Sie aus diesem Skill heraus niemals Dateien, beenden Sie keine Prozesse, sperren Sie keine Adressen und deaktivieren Sie keine Konten. Eindämmung ist Stufe 3 mit zwei benannten menschlichen Genehmigenden.
- Führen Sie den Collector bei einem echten Auftrag niemals im Demo-Modus aus und stellen Sie eingebaute Beispielverbindungen niemals als Ergebnisse dar.
- Fügen Sie niemals rohe Protokolle, Tokens, API-Schlüssel oder personenbezogene Daten in den Chat ein; maskieren Sie gemäß `safety-ruleset`. Protokollieren Sie jeden Schritt in `activity-log.md`.
- Kombinieren Sie mit `detection-and-logging-coverage` (hätte man es sehen können?), `threat-intel-and-vuln-prioritisation` (KEV), `attack-graph-and-tempo` (wie schnell es sich bewegt hat) und berichten Sie an `engagement-orchestrator`.

## Ausführen mit Axoltek

**Weg über die GUI.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS). Ein normaler Lauf mit **„Sicherheitsbewertung starten“** (`gui.btn_run`), verfolgt in der Karte **„Ausführungsschritte & Live-Status“** (`gui.card_stepper`, Hilfe-ID `stepper`), erfasst während der Host-Audit-Phase die „Nach-Hause-telefonieren“-Telemetrie des Windows-Computers, auf dem Axoltek läuft. Der Bericht zeigt dann den Abschnitt zu ausgehenden Verbindungen und die Verbindungen im Angriffsgraphen. Für andere Computer verwenden Sie **„Look inside your computers (credentialed checks)“** (`wiz.cw_title`, Hilfe-ID `cred.wizard`, Stufe 2).

Es gibt noch keine eigene Karte für Kompromittierung. Die GUI hat einen nur lesenden Datenendpunkt für Verbindungen, der aber eingebaute Beispielverbindungen liefert, wenn keine Telemetriedatei existiert: Zitieren Sie diese niemals als Befunde. Verwenden Sie den Bericht oder die Dateien unten.

**CLI.**

| Aufgabe | Befehl |
|---|---|
| Telemetrie dieses Computers sammeln (Windows, PowerShell 7) | `pwsh -File tools/runner/Invoke-CompromiseCollector.ps1 -EngagementDir ./engagement` (für echte Arbeit niemals `-DemoMode` ergänzen) |
| Bericht mit den Verbindungen neu erstellen | `python -m axoltek.report.cli render ../engagement` (aus dem Ordner `tools`) |

Die Suche nach dem Patch und die Analyse der LLM-Ausgaben haben noch keinen eigenen Befehl; rufen Sie die Python-Funktionen aus dem Ordner `tools` auf:

```
python -c "from axoltek.compromise import post_patch_hunt as h; b=h.load_collection('hunt-bundle.json'); assert b, 'hunt-bundle.json missing or empty'; print(h.write_hunt(h.run_post_patch_hunt(b, '2026-01-15', cve='CVE-YYYY-NNNNN'), '../engagement'))"
python -c "from axoltek.compromise import llm_spend as s; r=s.analyse_spend(s.import_usage('usage-export.csv')); print(s.write_spend_findings(r, '../engagement'))"
```

`hunt-bundle.json` enthält die Daten, die Sie von jedem Computer gesammelt haben: entweder ein Objekt pro Host (ein einzelnes Objekt oder eine Liste) oder `{"hosts": [...]}`. Jedes Host-Objekt hat `hostname`, `collected_at`, `web_root_files`, `local_admins` und/oder `ad_admins`, `scheduled_tasks` und `services` (oder einen `persistence`-Snapshot), `authorized_keys`, `connections` und `dns_cache`. Jedes Feld, das Sie weglassen, macht die zugehörige Prüfung zu `not_assessed`. Ersetzen Sie `2026-01-15` durch das Datum, an dem die Schwachstelle veröffentlicht wurde, und `CVE-YYYY-NNNNN` durch ihre CVE-Nummer.

`hunt_for_kev_items` führt die Suche für jeden KEV-Eintrag in `engagement/intel/kev-emergency.json` aus, der als gepatcht markiert ist, und schlägt nur Statusaktualisierungen vor.

**Wo die Ergebnisse landen.** `engagement/assets/call-home-telemetry.json` und `engagement/assets/persistence-inventory.json` (mit `"synthetic": false` für echte Daten), per Hash verkettete Einträge in `engagement/evidence/evidence-manifest.jsonl`, `engagement/findings/post-patch-hunt.json`, `engagement/findings/llm-spend-anomalies.json` und der Bericht in `engagement/report/`.

**Stufe.** Stufe 1 für diesen Computer und für importierte Protokolle. Stufe 2 für die Erfassung von anderen Computern (Assistent mit Anmeldedaten, Host-Key-Freigabe, keine Passwörter im Chat). Eindämmung ist nicht Teil dieses Skills.

**So prüfen Sie das Ergebnis.** Prüfen Sie `"synthetic": false` in der Telemetriedatei. Im Bericht sollten die Zahlen zu ausgehenden Verbindungen mit der Datei übereinstimmen. Jede Prüfung der Suche sollte `pass`, `fail` oder `not_assessed` lauten; melden Sie jedes `not_assessed` ehrlich als Lücke in dem, was untersucht wurde. Melden Sie `summary.verdict: clean` nicht als Entwarnung, wenn `summary.not_assessed` über 0 liegt: Sagen Sie, wie viele Prüfungen nicht bewertet werden konnten und warum (meist wurden die Daten nicht gesammelt).

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `gui.card_stepper` | Execution Stepper & Live Status | Ausführungsschritte & Live-Status |
| `help.stepper.title` | Live status | Live-Status |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Ihre Computer von innen prüfen (Prüfungen mit Anmeldung) |
| `help.cred.wizard.title` | Look inside your computers | Ihre Computer von innen prüfen |
<!-- labels:end -->
