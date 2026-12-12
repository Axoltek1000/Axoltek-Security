<!-- translation: lang=de source=plugins/governance-and-compliance/skills/privacy-dsar-pii-retention/SKILL.md source-sha256=946919c9a2dd status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Datenschutz: Inventar personenbezogener Daten, Betroffenenanfragen und Aufbewahrung (Privacy: PII Inventory, Data-Subject Requests and Retention)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Eine Bewertung sammelt personenbezogene Daten: Hostnamen wie den Laptop-Namen einer Person, Benutzernamen, Mitglieder von Administratorgruppen, E-Mail-Adressen und IP-Adressen. Nach dem NZ Privacy Act 2020 und der DSGVO (GDPR) sind das personenbezogene Daten, und wer die Bewertung durchführt, muss sorgsam damit umgehen. Dieser Skill hilft bei drei Aufgaben, **ausschließlich im Auftragsordner**:

1. **Inventar**: welche personenbezogenen Daten im Ordner liegen und wie sensibel sie sind.
2. **Betroffenenanfragen**: die Daten einer Person finden und auf Wunsch löschen.
3. **Aufbewahrung**: Rohdaten löschen, wenn die Aufbewahrungsfrist endet, und das festhalten.

Er entscheidet nicht, ob eine Organisation ein Datenschutzgesetz einhält, und er ist keine Rechtsberatung. Bei einer echten Anfrage einer Person entscheidet die oder der Datenschutzbeauftragte der Organisation, was herausgegeben oder gelöscht wird und bis wann (NZ: in der Regel innerhalb von 20 Arbeitstagen; DSGVO: in der Regel ein Monat).

## Bevor Sie beginnen

- Bestätigen Sie, um welchen Auftragsordner es geht und dass die Person mit diesen Daten umgehen darf.
- Arbeiten Sie zuerst mit einer **Kopie**, wenn die Person unsicher ist. Löschung und Aufbewahrung verändern Dateien und können nicht rückgängig gemacht werden.
- Die Befehle geben Anzahlen und Dateinamen aus, nicht die personenbezogenen Daten selbst. Geben Sie keine rohen personenbezogenen Werte im Chat aus. Möchte die Person nicht, dass Sie die Kennung einer Person überhaupt sehen, lassen Sie sie die Befehle in ihrem eigenen Terminal ausführen.

Für diese Aufgaben gibt es **noch keinen Bereich in der GUI**. Sie laufen über die Befehlszeile. Führen Sie die Python-Befehle aus dem Ordner `tools/` aus (der Import-Wurzel für Python) oder setzen Sie `PYTHONPATH=tools` vom Stammverzeichnis des Repositorys aus.

## 1. Inventar personenbezogener Daten (nur lesend)

```
python -c "import json,sys; from axoltek.compliance import PiiClassifier; r=PiiClassifier().scan_engagement(sys.argv[1]); print(json.dumps({k: r[k] for k in ('total_pii_records','tier_counts','category_counts')}, indent=2))" <engagement>
```

| Stufe | Was gefunden wird |
|---|---|
| `TIER_1_CRITICAL` | API-Schlüssel und Tokens, Werte im Stil `password=`, Zahlungskartennummern |
| `TIER_2_HIGH` | E-Mail-Adressen, Nummern im Stil des neuseeländischen National Health Index (NHI) |
| `TIER_3_OPERATIONAL` | IP-Adressen, MAC-Adressen |

Seien Sie ehrlich zu den Grenzen: Es ist ein Musterabgleich. Er findet **keine** Namen von Personen, Benutzernamen oder Hostnamen, er kann andere Codes mit NHI- oder Kartennummern verwechseln, und er überspringt `.log`- und `.tsv`-Dateien. Nutzen Sie ihn als Ausgangspunkt, nicht als Beweis, dass ein Ordner sauber ist. Jeder Treffer in `TIER_1_CRITICAL` bedeutet, dass ein Geheimnis im Klartext gespeichert sein könnte: Sagen Sie es der Person und folgen Sie dem Skill `secrets-and-exposure-scanning`.

## 2. Betroffenenanfrage (DSAR)

**Zuerst suchen (nur lesend).** Die Suche listet, welche Dateien die Person erwähnen und wie oft:

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).search_subject(sys.argv[2]); print(json.dumps({'files_scanned': r.get('files_scanned'), 'total_matches': r.get('total_matches'), 'files': [[h['file'], h['match_count']] for h in r.get('hits', [])], 'error': r.get('error')}, indent=2))" <engagement> "<identifier>"
```

Verwenden Sie die genaueste Kennung, die Sie haben (vollständige E-Mail-Adresse, vollständiger Benutzername). Die Suche ist ein Textabgleich ohne Beachtung der Groß- und Kleinschreibung mit mindestens 3 Zeichen; ein kurzes oder häufiges Wort passt daher auch innerhalb anderer Wörter. Sie liest nur Textdateien (`.md`, `.json`, `.jsonl`, `.txt`, `.html`, `.xml`, `.yml`, `.yaml`, `.csv`, `.tsv`, `.log`); Paketmitschnitte und andere Binärdateien werden nicht durchsucht und müssen von Hand geprüft werden.

**Löschen nur bei einer bestätigten Anfrage.** Das verändert Dateien direkt. Holen Sie ein klares „Los“ der Person ein (Stufe 2 / Tier 2: es verändert Daten), und zeigen Sie ihr zuerst das Suchergebnis.

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).erase_subject(sys.argv[2], operator=sys.argv[3]); print(json.dumps({k: r.get(k) for k in ('ok','status','receipt_id','modified_files_count','total_redactions','failed_files','log_file','message')}, indent=2))" <engagement> "<identifier>" "<operator id>"
```

Was es tut: Es ersetzt jeden Treffer durch `[REDACTED-DSAR]` und hängt einen Beleg an `assets/dsar-erasure-log.json` an (Beleg-ID, Zeit, Betreiber, Grund, geänderte Dateien, `complete` oder `partial`). Der Beleg speichert einen SHA-256-Hash der Kennung, nicht die Kennung selbst. Der Hash verwendet ein festes Salt; wer die Kennung bereits kennt, kann also bestätigen, dass genau sie gelöscht wurde. Behandeln Sie das Protokoll daher ebenfalls als personenbezogene Daten.

Warnen Sie die Person vor dem Löschen:

- **Es bricht die Fingerabdrücke der Nachweise.** Geänderte Nachweisdateien erscheinen in einem späteren Nachweispaket für Prüfer als TAMPERED. Erstellen Sie jedes noch benötigte Nachweispaket vorher und vermerken Sie die Löschung (Beleg-ID) in den Notizen zum Engagement.
- **Steuerdateien.** Trifft die Suche `scope.json`, `approvals.json` oder `activity-log.md`, verändert das Löschen den Erlaubnisdatensatz und macht Signaturen des Betreibers ungültig (`scope.json.sig`). Halten Sie an und fragen Sie die Person, wie sie mit diesen Dateien umgehen möchte; oft ist die richtige Antwort, den Erlaubnisdatensatz zu behalten und zu dokumentieren, warum. **Der Löschbefehl kann keine Dateien überspringen. Er schreibt jede Datei neu, die die Suche gefunden hat.** Trifft die Suche `scope.json`, `scope.json.sig`, `approvals.json` oder `activity-log.md` und möchte die Person den Erlaubnisdatensatz behalten, führen Sie den Löschbefehl **nicht** aus. Schwärzen Sie die anderen aufgeführten Dateien von Hand (oder in einer Kopie) und halten Sie die Entscheidung und die Änderungen in den Notizen zum Engagement fest.
- **Teilergebnisse.** `status: partial` listet Dateien, die nicht neu geschrieben werden konnten (kein UTF-8- bzw. UTF-16-Text). Diese müssen von Hand gelöscht werden.
- **Kopien an anderen Orten.** Versendete Berichte, Nachweispakete für Prüfer, Abschlusspakete, Backups und der Verlauf von Cloud-Synchronisierungen liegen außerhalb des Ordners. Listen Sie sie für die Person auf, damit sie sich darum kümmert.

## 3. Durchsetzung der Aufbewahrung

Die Aufbewahrungsfrist wird beim Anlegen eines Engagements festgehalten (`tools/new-engagement.ps1 -RetentionDays <n>`, Standard 90, schreibt `retention.json`).

```powershell
# Dry run (the default): shows each engagement, days left, and what would be deleted
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder with engagements>

# Enforce: only after the user confirms (Tier 2: it deletes files)
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder> -DryRun:$false -Operator "<operator id>"
```

`-EngagementsDir` kann ein einzelner Auftragsordner oder ein Ordner mit Engagements sein. Das Skript braucht `uv` im PATH (es führt Python über die per Hash fixierte Laufzeitumgebung des Projekts aus). Halten Sie `-Operator` und den Ordnerpfad frei von Apostrophen.

Was die Durchsetzung tut, damit Sie es wahrheitsgemäß erklären können:

- Sie löscht nur rohe Mitschnittdateien in `evidence/` und `assets/`: `*.pcap`, `*.cap`, `*.dmp`, `*.raw` und Namen, die `unmasked` enthalten. Befunde, Berichte, das Aktivitätsprotokoll und der Rest des Ordners bleiben. Um das ganze Engagement zu entfernen, verwenden Sie das Abschlussverfahren (`tools/new-engagement.ps1 -Archive ... -DestroyAfterArchive`, siehe den Leitfaden zum Umgang mit Daten).
- Sie schreibt `retention-destruction-record.json`: was gelöscht wurde, welche Dateien nicht gelöscht werden konnten, und SHA-256-Hashes des behaltenen Berichts, des Nachweismanifests und des Scopes. Das Feld `tombstone_signature` ist ein einfacher SHA-256-Fingerabdruck, **keine** kryptografische Signatur; beschreiben Sie es nicht als signiert.
- Das Löschen einer Datei ist ein logisches Löschen. Papierkorb, Versionsverlauf in der Cloud, Reste auf SSDs und Backups brauchen weiterhin die manuellen Schritte aus dem Leitfaden zum Umgang mit Daten.

**Bekannte Einschränkung (sagen Sie es der Person).** Das Skript liest das Vernichtungsdatum aus `scope.json` (`retention.destroyBy`, `retention.retentionDays` oder `destroyBy`). Es liest **noch nicht** `retention.json`, wohin `new-engagement.ps1` es schreibt. Hat `scope.json` kein Datum, verwendet das Skript `createdAt` / `startDate` oder sonst die letzte Änderungszeit des Ordners, jeweils plus 90 Tage. Bei diesem Rückgriff auf die Ordnerzeit verschiebt sich das Datum jedes Mal nach vorn, wenn im obersten Ordner des Engagements eine Datei hinzugefügt oder entfernt wird; ein Engagement kann so unbegrenzt ACTIVE bleiben, und ein Probelauf kann ein späteres Datum zeigen als gestern. Bis das Skript `retention.json` liest, fügen Sie entweder `"retention": {"destroyBy": "<date from retention.json>"}` zu `scope.json` hinzu (das ändert `scope.json`, die Signatur des Betreibers muss also neu erstellt werden) oder verfolgen das Datum von Hand. Vergleichen Sie vor dem Durchsetzen immer die Daten des Probelaufs mit `retention.json`. So prüfen Sie das Datum eines Engagements direkt:

```
python -c "import json,sys; from axoltek.compliance import check_engagement_expiry; print(json.dumps(check_engagement_expiry(sys.argv[1]), indent=2))" <engagement>
```

## Ausführen mit Axoltek

**Weg über die GUI.** Noch keiner; nur Befehlszeile (siehe oben). Das Nachweispaket für Prüfer in der GUI (Skill `auditor-evidence-pack`) lässt Nachweisdateien standardmäßig weg; so bleiben personenbezogene Daten aus dem heraus, was Sie versenden.

**Befehlszeile.** `./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder>` führt die Aufbewahrungsprüfung aus. Ohne `-DryRun:$false` ist es nur ein Probelauf: Er listet jedes Engagement, die verbleibenden Tage und wie viele Dateien gelöscht würden, und löscht nichts. Das Skript braucht PowerShell 7 und `uv` (siehe Abschnitt 3).

**Wo die Ergebnisse landen.** Inventar und Suche geben nur auf dem Bildschirm aus. Die Löschung schreibt `<engagement>/assets/dsar-erasure-log.json` (oder ein neues, datiertes Protokoll, falls das alte nicht lesbar ist). Die Aufbewahrung schreibt `<engagement>/retention-destruction-record.json`.

**Stufe.** Inventar, Suche und der Probelauf der Aufbewahrung sind Stufe 1 (Tier 1; nur lesend, lokal). Löschung und Durchsetzung der Aufbewahrung verändern oder löschen lokale Daten; behandeln Sie sie daher als Stufe 2 (Tier 2): Zeigen Sie genau, was sich ändern wird, und warten Sie auf ein ausdrückliches „Los“. Nichts davon berührt das Netzwerk oder ein Ziel.

**So prüfen Sie das Ergebnis.** Führen Sie nach der Löschung die Suche erneut aus: Sie sollte nichts finden. Öffnen Sie nach der Durchsetzung `retention-destruction-record.json` und bestätigen Sie, dass `purge_failures` leer ist.

## Regeln

- Nur Engagement-Daten. Durchsuchen, kopieren oder löschen Sie mit diesen Werkzeugen niemals Daten auf den Systemen des Kunden.
- Geben Sie im Chat Anzahlen und Dateinamen aus, niemals rohe personenbezogene Daten.
- Löschung und Durchsetzung brauchen eine ausdrückliche Bestätigung, nach einer Suche oder einem Probelauf.
- Beschreiben Sie die Ausgabe niemals als rechtliche Compliance-Entscheidung.
- Vorlagen für die Unterlagen: `docs/templates/dpia_template.md`, `docs/templates/gdpr_art30_record.md` und `docs/templates/nz_privacy_act_breach_procedure.md`.

Mehr Details: `docs/DATA-HANDLING.md` (Abschnitte 2, 4 und 5) und `docs/LEGAL.md`.

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
<!-- labels:end -->
