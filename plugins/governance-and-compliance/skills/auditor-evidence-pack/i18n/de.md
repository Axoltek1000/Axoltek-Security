<!-- translation: lang=de source=plugins/governance-and-compliance/skills/auditor-evidence-pack/SKILL.md source-sha256=b7fcf1caff08 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Nachweispaket für Prüfer (Auditor Evidence Pack)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Das Paket fasst alles, was ein Prüfer üblicherweise anfordert, in einer ZIP-Datei zusammen, mit einem Fingerabdruck (SHA-256) jeder Datei, sodass jede spätere Änderung erkannt werden kann. Es ist **manipulationserkennend** (tamper-evident), nicht „manipulationssicher“, „forensisch einwandfrei“ oder „gerichtsverwertbar“. Verwenden Sie diese Wörter niemals.

Das Paket hilft einem Prüfer, seine eigene Arbeit zu planen. Es ist **kein** Prüfurteil, keine Zertifizierung, keine Attestierung, kein SOC 2-Bericht, kein ASV-Scan, keine QSA-Bewertung und keine Erklärung zur Anwendbarkeit (Statement of Applicability). Sagen Sie das der Person klar, bevor sie es versendet.

## Bevor Sie es erstellen

1. **Zuerst der Bericht.** Das Paket verwendet `report/report-model.json`. Fehlt die Datei, erstellt das Paket das Modell selbst; wenn Sie aber zuerst den Bericht erzeugen (siehe den Skill `compliance-framework-mapping`), kann die Person die Befunde prüfen, bevor irgendetwas ihren Computer verlässt.
2. **Rahmenwerke.** Matrix und Bereitschaftsblätter decken die für den Bericht gewählten Rahmenwerke ab. Wurden keine gewählt, greift das Paket auf das Organisationsprofil zurück oder auf ISO 27001 + SOC 2 + PCI DSS + NIST CSF.
3. **Personenbezogene Daten.** Fragen Sie, ob der Prüfer die Nachweisdateien wirklich braucht. Nachweise können Namen, Adressen und Kontonamen enthalten. Standardmäßig werden sie weggelassen; das Paket listet trotzdem ihre Fingerabdrücke. Schließen Sie sie nur ein, wenn der Prüfer sie braucht und die Person sie weitergeben darf.
4. **Signieren (optional).** Eine Signatur belegt, welcher Betreiberschlüssel das Paket erzeugt hat. Dafür ist der Ed25519-Schlüssel des Betreibers nötig. Die Passphrase gibt die Person in der GUI ein, oder sie wird der Befehlszeile über die Umgebungsvariable `AXOLTEK_KEY_PASSPHRASE` oder `--passphrase-stdin` übergeben. Bitten Sie die Person niemals, eine Passphrase oder ein Passwort in den Chat zu schreiben, und setzen Sie niemals eines in eine Befehlszeile.

## Was enthalten ist

| Eintrag | Was es ist |
|---|---|
| `README.html` / `README.md` | Was das Paket ist und was nicht; Sprachhinweis („English is the reference version“, die englische Fassung ist maßgeblich) |
| `00-pack-manifest.json` | Jede Datei mit SHA-256 und Größe, Versionen von Katalog und Zuordnungstabelle, Datum der Feeds, Sprache, Maskierungsmodus, `pack_sha256` |
| `00-pack-manifest.json.sig` | Nur wenn signiert: Ed25519-Signatur über das Manifest |
| `01-scope-and-authorization/` | Zusammenfassung des Erlaubnisdatensatzes, Zusammenfassung des Scopes, Testzeitraum und Stufen |
| `02-methodology.html` / `.md` | Wie die Prüfungen durchgeführt wurden, Feeds und ihr Datum, Erklärung zur KI-Nutzung |
| `03-limitations.md` | Was ein Scan nicht bewerten kann, Lücken in der Abdeckung, Hinweise zu ASV / QSA / CPA |
| `04-control-evidence-matrix.csv` / `.json` / `.html` | Kontrolle, Status, Grundlage (direkt oder geerbt), Prüfungen, Befunde, Fingerabdruck des Nachweises und Prüfergebnis |
| `05-readiness/<framework>.csv` / `.html` | Bereitschaftsblatt im Stil einer Erklärung zur Anwendbarkeit, mit leeren Spalten, die die Organisation selbst ausfüllt |
| `06-findings.csv`, `06-unmapped-findings.csv` | Befunde und Befunde ohne Zuordnung zu einer Kontrolle |
| `07-evidence-verification.json` | Neu berechneter Hash jeder Nachweisdatei (VERIFIED, MISSING, TAMPERED oder REJECTED) und der Durchlauf der Hash-Kette |
| `08-chain-of-custody.md` / `.json` | Wer das Paket wann erzeugt hat, plus ein leeres Übergabeprotokoll |
| `09-attributions-and-notices.md` | Quellenangaben zu Rahmenwerken und Datenquellen, Apache-2.0-Hinweis |
| `report-model.json` | Die Berichtsdaten, maskiert |
| `evidence/` | Nur wenn Nachweisdateien eingeschlossen wurden |

Identitäten werden maskiert, sofern `reporting.credentialDisclosure` des Engagements nicht `full` ist. Im maskierten Modus wird das rohe Nachweismanifest weggelassen; stattdessen sind eine maskierte Kopie und das Ergebnis der Kettenprüfung enthalten. Die README sagt das.

## Ausführen mit Axoltek

**Weg über die GUI.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS), wählen Sie das Engagement und gehen Sie zur Karte **„04 · Ergebnisse & Executive-Hub“** (Beschriftungsschlüssel `gui.card_deliverables`, Hilfe-ID `deliverables`). Unter **„Nachweispaket für Prüfer“** (`wiz.pack_title`, Hilfe-ID `auditorpack`):

1. Wählen Sie die **„Sprache des Pakets“** (`wiz.pack_lang`). Kontroll-IDs und Quellenangaben bleiben auf Englisch.
2. Haken Sie **„Nachweisdateien einschließen“** (`wiz.pack_evidence`) nur an, wenn der Prüfer sie braucht. Beim Anhaken erscheint eine Warnung zu personenbezogenen Daten.
3. Haken Sie optional **„Paket mit meinem Betreiberschlüssel signieren“** (`wiz.pack_sign`) an und geben Sie die Passphrase des Schlüssels in das Feld ein, falls der Schlüssel eine hat.
4. Klicken Sie auf **„Nachweispaket für Prüfer erstellen“** (`wiz.pack_build`) und dann auf **„Paket herunterladen“** (`wiz.pack_download`).

**CLI.** Aus dem Ordner `tools/` ausführen (der Import-Wurzel für Python) oder `PYTHONPATH=tools` vom Stammverzeichnis des Repositorys aus setzen.

| Aufgabe | Befehl |
|---|---|
| Das Paket erstellen | `python -m axoltek.report.cli auditor-pack <engagement>` |
| Rahmenwerke und Sprache wählen | `--frameworks ISO-27001-2022,SOC2-TSC --lang fr` ergänzen (für Deutsch `--lang de`) |
| Zusätzlich entpackt schreiben | `--dir <engagement>/report/auditor-pack-review` ergänzen (neuer oder leerer Ordner) |
| Nachweisdateien einschließen | `--include-evidence` ergänzen (siehe Warnung zu personenbezogenen Daten oben) |
| Das unterschriebene Erlaubnisdokument einschließen | `--include-authorization-doc` ergänzen |
| Signieren | `--sign --signing-key <operator key PEM>` ergänzen; Passphrase aus `AXOLTEK_KEY_PASSPHRASE` oder `--passphrase-stdin` |

`python -m axoltek.report.auditor_pack <engagement>` akzeptiert dieselben Optionen.

**Wo die Ergebnisse landen.** Standardmäßig `<engagement>/report/auditor-evidence-pack.zip` (die GUI nennt es `auditor-pack-<UTC time>.zip`). Innerhalb des Engagements darf ein ZIP nur unter `report/` liegen und niemals unter `evidence/`. Der Befehl gibt den `pack_sha256` des Pakets aus.

**Stufe.** Stufe 1 (Tier 1). Das Erstellen liest lokale Engagement-Dateien und schreibt nur das Paket. Es berührt nie das Netzwerk oder ein Ziel.

## Ein Paket prüfen (vor dem Versand und auf Seiten des Prüfers)

Einen eigenen Befehl gibt es noch nicht; verwenden Sie die Python-Hilfsfunktion (aus `tools/`):

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1]), indent=2))" <pack.zip or folder>
```

Um auch die signierende Person zu prüfen, übergeben Sie die Datei mit dem öffentlichen Schlüssel des Betreibers als zweites Argument:

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1], public_key=sys.argv[2]), indent=2))" <pack.zip> <operator.pub>
```

Lesen Sie das Ergebnis in einfachen Worten:

- `ok: true` und `pack_sha256_ok: true`: Jede aufgeführte Datei stimmt überein, nichts wurde hinzugefügt oder entfernt, und die Angaben im Manifest sind unverändert.
- `mismatched`, `missing` oder `unlisted` nicht leer: Das Paket wurde nach dem Erstellen verändert. Verlassen Sie sich nicht darauf; erstellen Sie es neu.
- `signature: valid` mit `key_trusted: true`: signiert mit dem Schlüssel, den Sie angegeben haben.
- `signature: valid-embedded-key-unverified`: Das Manifest passt zu dem Schlüssel in der Signaturdatei. Das belegt die Unversehrtheit, **nicht** wer signiert hat. Vergleichen Sie den `key_fingerprint` über einen separaten Kanal (Telefon, persönlich) mit dem Betreiber.
- `signature: absent`: Das Paket wurde ohne Signatur erstellt (der Standard). Das ist in Ordnung; die Unversehrtheit beruht auf dem `pack_sha256`, den Sie dem Prüfer über einen separaten Kanal schicken.
- `signature: missing` oder `invalid`: Behandeln Sie das Paket als nicht vertrauenswürdig.

## Übergabe

1. Geben Sie dem Prüfer das ZIP und über einen **anderen Kanal** dessen `pack_sha256` (und, falls signiert, den Fingerabdruck des Betreiberschlüssels).
2. Halten Sie die Übergabe fest (herausgegeben von, erhalten von, Datum, Methode, SHA-256 des Pakets) und verwenden Sie dafür das leere Übergabeprotokoll in `08-chain-of-custody.md` als Vorlage. Bewahren Sie diesen Eintrag **außerhalb** des Pakets auf: Wird eine Datei im Paket bearbeitet, ändern sich ihre Fingerabdrücke, und das Paket besteht die Prüfung nicht mehr.
3. Das ZIP ist **nicht verschlüsselt**. Verlässt es die Organisation, verschlüsseln Sie es (zum Beispiel als 7-Zip-Archiv mit AES-256 oder über das sichere Portal des Prüfers) und senden Sie das Archivpasswort über einen separaten Kanal.
4. Erinnern Sie den Prüfer daran, dass die Spalten zu Anwendbarkeit, Begründung und Umsetzungsstand in den Bereitschaftsblättern von der Organisation auszufüllen sind.

## Regeln

- Verwenden Sie nur „manipulationserkennend“ (tamper-evident). Behaupten Sie niemals Zertifizierung, Compliance oder ein Prüfurteil.
- Nachweisdateien bleiben draußen, sofern die Person nicht bestätigt, dass der Prüfer sie braucht.
- Fordern Sie niemals eine Passphrase oder ein Passwort im Chat an und verarbeiten Sie keines dort.
- Maschinell übersetzte Pakete sagen, dass die englische Fassung maßgeblich ist; behalten Sie diesen Hinweis bei, wenn Sie zusammenfassen.
- Was die Status in der Matrix bedeuten, beschreibt der Skill `compliance-framework-mapping`.

Mehr Details: `docs/COMPLIANCE.md` (Abschnitt 5) und `docs/DATA-HANDLING.md` (Abschnitt 6.4).

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
| `wiz.pack_title` | Findings pack for an auditor | Befundpaket für Prüfer |
| `help.auditorpack.title` | Auditor evidence pack | Nachweispaket für Prüfer |
| `wiz.pack_lang` | Language of the pack | Sprache des Pakets |
| `wiz.pack_evidence` | Include the evidence files | Nachweisdateien einschließen |
| `wiz.pack_sign` | Sign the pack with my operator key | Paket mit meinem Betreiberschlüssel signieren |
| `wiz.pack_build` | Build auditor evidence pack | Nachweispaket für Prüfer erstellen |
| `wiz.pack_download` | Download the pack | Paket herunterladen |
<!-- labels:end -->
