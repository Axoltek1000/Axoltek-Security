<!-- translation: lang=de source=plugins/resilience-and-response/skills/containment-and-dfir/SKILL.md source-sha256=5a39401bfd43 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Eindämmung und DFIR (Containment and DFIR)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Wenn etwas schiefläuft, handeln Menschen schnell und machen dabei Dinge kaputt: Sie isolieren den Domänencontroller, löschen Nachweise oder verpassen eine gesetzliche Frist. Dieser Skill gibt den Einsatzkräften geprüfte, parametrisierte Schritte, einen Plan für die forensische Sicherung und die Meldefristen, und er hält fest, wer was entschieden hat. Er bereitet vor und dokumentiert; die Schritte führen Menschen aus.

**Voraussetzungen:** Die Scope-Prüfung ist bestanden, der Vorfall oder die Übung ist in `engagement/scope.md` benannt, und Sie arbeiten nach `safety-ruleset`. Pläne, Triage-Pakete, Chain-of-Custody-Einträge und Fristen zu erstellen ist Stufe 1 (Tier 1; nur Dateien im Auftragsordner). Eine Velociraptor-Sammlung auf Produktivsystemen auszuführen ist Stufe 2 (Tier 2), abgestimmt mit dem Blue Team. Einen Eindämmungsschritt tatsächlich auszuführen ist Stufe 3 (Tier 3).

## Eindämmungs-Runbooks und ihre Prüfschranken

Die Runbooks decken ab: ein AD-Konto deaktivieren, ein Entra-Konto deaktivieren, Entra-Sitzungen widerrufen, einen AWS-Zugriffsschlüssel deaktivieren, ein Gerät in Defender, CrowdStrike oder SentinelOne isolieren und eine Egress-Kategorie sperren. Eine Eindämmungsanfrage ist eine kleine JSON-Datei, die **von einem Menschen** geschrieben wird. Sie wird im Code gegen diese Schranken geprüft:

1. **Niemals durch KI-Ausgaben ausgelöst.** Die Herkunft der Anfrage muss `human` oder `operator` sein. Sie, der Assistent, sind eine KI: Sie dürfen das Format erklären oder das Beispiel zeigen, aber die Person trägt Ziel, Signale, Ticket und Genehmigungen selbst ein und speichert die Datei. Schreiben Sie niemals `"origin": "human"` in ihrem Namen und erfinden Sie niemals Namen von Genehmigenden.
2. **Nie anzutastende Assets werden abgelehnt**, ganz gleich, was die Genehmigungen sagen: Domänencontroller, Backup-Server, Hypervisoren, OT und alles in `scope.neverTouchAssets`. Diese zu isolieren kann mehr Schaden anrichten als der Angreifer.
3. **Nachweis:** mindestens zwei unabhängige Signale von verschiedenen Detektoren oder ein namentlich genannter menschlicher Auslöser.
4. **Governance für Stufe 3:** `scope.tier3Governance` ist aktiviert, das SOC ist informiert, und es gibt ein echtes Change-Ticket.
5. **Vier-Augen-Prinzip:** zwei verschiedene, namentlich genannte Genehmigende; jede Genehmigung ist höchstens 4 Stunden alt.
6. **Ausdrückliche Anforderung:** Ohne `--execute` ist das Ergebnis immer ein Probelauf (Dry Run).

Selbst wenn alle Schranken bestanden sind, schreibt Axoltek nur ein Ausführungspaket, das an einen SHA-256-Hash gebunden ist. Es führt niemals einen Befehl aus und ruft keine API auf; ein Mensch setzt es um.

## DFIR-Triage und Chain of Custody

- Das Triage-Paket listet Velociraptor-Artefakte pro Betriebssystem in der Reihenfolge „flüchtig zuerst“ nach RFC 3227 (Arbeitsspeicher und Netzwerkzustand vor der Festplatte). Der Betreiber führt sie auf seinem eigenen Velociraptor-Server aus; Axoltek sammelt nichts. Die Artefaktnamen folgen der Velociraptor-Referenz; gleichen Sie sie mit Ihrer Serverversion ab.
- Die Checkliste zur Protokollaufbewahrung fragt, ob die Protokolle, die eine Untersuchung braucht, vorhanden sind, lange genug aufbewahrt werden und nicht verändert werden können.
- Jede Übergabe von Nachweisen ist ein Custody-Ereignis (von, an, Zweck, UTC-Zeit, Aufbewahrungsort, optional SHA-256), das an das per Hash verkettete Nachweismanifest angehängt wird.

## Fristen für Meldungen von Datenschutzverletzungen

Aus Daten, die die Person angibt (`aware_at`, `suspected_at`, `believed_at` und was bereits gemeldet wurde), berechnet Axoltek Planungsfristen für den NZ Privacy Act 2020 (s 114, so bald wie praktisch möglich; ein internes 72-Stunden-Ziel wird als Orientierung angezeigt), das australische NDB-System (30 Tage zur Bewertung, danach so bald wie praktisch möglich) und die DSGVO (GDPR; 72 Stunden bis zur Aufsichtsbehörde). Jedes Ergebnis trägt den Hinweis „verify with legal counsel“ (mit Rechtsberatung prüfen). Es entscheidet nicht, ob eine Verletzung meldepflichtig ist. Vorlagen liegen in `docs/templates/`.

## Befunde festhalten

Lücken, die bei der Vorbereitung auffallen (kein Runbook-Verantwortlicher, keine zweite genehmigende Person, Protokolle nicht aufbewahrt, kein Custody-Prozess), kommen im Schema von `risk-scoring` nach `engagement/findings/`, mit Phase nach NIST SP 800-61, NIST CSF 2.0 Respond/Recover, CIS Control 17 und NZISM-Bezügen. Eine Lücke, die Sie durch Ausprobieren des Prozesses bestätigt haben, ist bestätigt; eine, die nur aus einem Interview stammt, ist `candidate` (potenziell).

## Schutzregeln

- Führen Sie aus diesem Skill heraus niemals einen Eindämmungsschritt aus, und übergeben Sie `--execute` nur, wenn die Person ein Ausführungspaket verlangt und die Genehmigungen ihre eigenen sind.
- Tasten Sie die Klasse der nie anzutastenden Assets niemals an. Zerstören oder verändern Sie niemals Nachweise.
- Fragen Sie im Chat niemals nach Passwörtern für EDR, SIEM, Cloud oder Verzeichnisdienste. Namen der Genehmigenden und Ticketnummern gibt die Person selbst ein.
- Behandeln Sie die Meldefristen als Planungshilfe; sagen Sie der Person, dass sie diese mit einer Rechtsberatung bestätigen soll.
- Kombinieren Sie mit `incident-response-readiness`, `compromise-assessment` und `alerting-and-approved-auto-response` (Genehmigungslinks für dieselben Pakete).

## Ausführen mit Axoltek

**Weg über die GUI.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS). Der Bereich **„Alarme und Genehmigungen“** (`dev28.alert_title`, Hilfe-ID `rf.alerting`) in der Karte **„WLAN-, Netzwerk- & Funkwerkzeuge“** (`dev28.card_title`, Hilfe-ID `rf.v28`) listet Eindämmungsanfragen, die auf zwei Genehmigende warten. Genehmigungslinks gehen nur an das eigene Telefon jeder genehmigenden Person und werden nie in der GUI angezeigt. Es gibt bewusst keine Schaltfläche in der GUI, die eine Eindämmung startet. Runbooks, DFIR-Pakete, Custody und Fristen laufen über die CLI.

**CLI.** Aus dem Ordner `tools` ausführen (der Auftragsordner liegt daneben):

| Aufgabe | Befehl |
|---|---|
| Runbooks und ihre Parameter auflisten | `python -m axoltek.response runbooks` |
| Eine von einem Menschen geschriebene Anfrage prüfen (Probelauf) | `python -m axoltek.response contain --engagement ../engagement --request request.json` |
| Ein Ausführungspaket anfordern (alle Schranken müssen bestehen) | `--execute` ergänzen |
| Das DFIR-Triage-Paket erstellen | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |
| Bereits bekannte Fakten zur Aufbewahrung ergänzen | `--retention retention-facts.json` ergänzen |
| Eine Custody-Übergabe festhalten | `python -m axoltek.response custody --engagement ../engagement --path evidence/disk-01.e01 --from "<collector full name>" --to "<receiver full name>" --purpose "Forensic analysis" --storage "Locked evidence safe" --sha256 <hash>` |
| Meldefristen | `python -m axoltek.response timers --facts facts.json --regimes nz,au,gdpr` |

Eine Beispielanfrage mit erfundenen Werten liegt unter `tools/axoltek/tests/fixtures/respond/containment-request.sample.json`. Custody braucht echte, namentlich genannte Personen (Platzhalter werden abgelehnt). `--path` ist immer ein Pfad relativ zum Auftragsordner und innerhalb davon (für Nachweise, die woanders liegen, verwenden Sie einen Platzhalterpfad wie `evidence/offsite/disk-01.e01`, der sie benennt). Wenn die Datei nicht im Ordner liegt, geben Sie `--sha256` als 64 hexadezimale Kleinbuchstaben an. Exit-Code 3 bedeutet, dass die Anfrage oder der Custody-Eintrag abgelehnt wurde; die JSON-Ausgabe nennt den Grund.

**Wo die Ergebnisse landen.** `engagement/response/runbooks/<runbook>-<time>.md` (die ausgefüllten Schritte), `engagement/response/decisions/decision-<time>.json` (jede Entscheidung, abgelehnt oder nicht), `engagement/response/approved/<runbook>-<time>.json` (nur wenn alle Schranken bestanden sind), `engagement/response/dfir-triage-pack.json` und `.md`, `engagement/response/log-retention-assessment.json`, `engagement/response/custody-log.jsonl` sowie Custody-Einträge in `engagement/evidence/evidence-manifest.jsonl`. Fristen werden nur auf dem Bildschirm ausgegeben.

**Stufe.** Stufe 1 zum Erstellen und Festhalten. Stufe 2, um eine Velociraptor-Sammlung auszuführen. Stufe 3 mit zwei namentlich genannten Genehmigenden, um einen Eindämmungsschritt auszuführen.

**So prüfen Sie das Ergebnis.** Lesen Sie das Feld `decision`: `DRY_RUN`, `REFUSED` oder `EXECUTION_PACKAGE_APPROVED`, wobei `gate_failures` und `hard_refusals` jeden Grund auflisten. Eine Anfrage gegen ein nie anzutastendes Asset muss `REFUSED` zurückgeben. Öffnen Sie das ausgefüllte Runbook und prüfen Sie die Vorab-Prüfung, den Rollback und die Nachprüfung, bevor jemand es verwendet.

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
<!-- labels:end -->
