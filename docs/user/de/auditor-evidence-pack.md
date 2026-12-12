<!-- translation: lang=de source=docs/user/en/auditor-evidence-pack.md source-sha256=11594c482f8e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Das Nachweispaket für Prüfer

[Zurück zum Inhaltsverzeichnis](index.md)

*Bildschirmfotos werden gerade ergänzt. Bis dahin werden die Bilder auf dieser Seite möglicherweise nicht angezeigt.*

<!-- section: what-it-is -->
## Worum es geht

Das Nachweispaket für Prüfer ist eine einzige ZIP-Datei, die Sie einem Prüfer, einem Kunden oder
einem Versicherer übergeben können. Es enthält:

- den Geltungsbereich und den schriftlichen Erlaubnisnachweis;
- wie die Prüfungen durchgeführt wurden und wo ihre Grenzen liegen;
- die Befunde, zugeordnet zu den von Ihnen gewählten Rahmenwerken;
- Bereitschaftsblätter, die Sie selbst ausfüllen;
- einen Fingerabdruck (SHA-256) jeder Nachweisdatei, damit jede spätere Änderung erkannt werden
  kann.

Das Paket ist manipulationserkennend: Änderungen lassen sich erkennen, aber das Paket kann sie nicht
verhindern. Es ist kein Prüfungsurteil, keine Zertifizierung und keine Erklärung zur Anwendbarkeit
(Statement of Applicability).

<!-- section: before-you-build -->
## Bevor Sie es erstellen

1. Führen Sie eine Bewertung durch, damit es einen Bericht zum Verpacken gibt.
2. Wählen Sie unter **Rahmenwerke im Bericht** die Rahmenwerke, die für
   Ihren Prüfer wichtig sind. Siehe [Rahmenwerke im Bericht](compliance-frameworks.md).
3. Wenn Sie Prüfungen mit Anmeldung verwendet haben, vergewissern Sie sich, dass der schriftliche
   Erlaubnisnachweis vollständig ist.

<!-- section: build -->
## Das Paket erstellen

1. Öffnen Sie die Karte **04 · Ergebnisse & Executive-Hub** und suchen Sie **Nachweispaket für Prüfer**.
2. Wählen Sie die **Sprache des Pakets**.
3. Entscheiden Sie, ob Sie **Nachweisdateien einschließen** ankreuzen
   (siehe nächsten Abschnitt). Standardmäßig ist es ausgeschaltet.
4. Optional: Kreuzen Sie **Paket mit meinem Betreiberschlüssel signieren** an. Wenn Ihr Schlüssel eine Passphrase hat, geben Sie sie in das
   Feld für die Passphrase des Signaturschlüssels ein (nur nötig, wenn Ihr Schlüssel eine hat).
5. Drücken Sie **Nachweispaket für Prüfer erstellen**. Das Erstellen kann eine
   Minute dauern.
6. Wenn das Paket fertig ist, zeigt die Seite seinen Dateinamen, die Anzahl der Dateien und seinen
   SHA-256-Fingerabdruck. Drücken Sie **Paket herunterladen**.

Das Paket wird außerdem im Ordner `report` des Auftrags als `auditor-evidence-pack.zip`
gespeichert.

![Die Optionen für das Nachweispaket in der Karte Ergebnisse](../../../tools/axoltek/tutorial/img/de/auditor-pack.png)

<!-- section: evidence-files -->
## Nachweisdateien und personenbezogene Daten

Die Rohdateien mit Nachweisen können personenbezogene Daten enthalten: Namen, Adressen und
Kontonamen. Lassen Sie **Nachweisdateien einschließen** ohne Häkchen, es sei denn, Ihr Prüfer braucht
sie und Sie dürfen sie weitergeben. Wenn Sie das Häkchen setzen, bittet die Seite Sie um eine
Bestätigung.

Auch ohne die Nachweisdateien listet das Paket jede Datei mit ihrem Fingerabdruck und dem Ergebnis
der Integritätsprüfung auf. So kann der Prüfer sehen, dass die Nachweise existieren und nicht
verändert wurden.

<!-- section: inside -->
## Was enthalten ist

| Teil | Wofür er gedacht ist |
|---|---|
| `README` | Was das Paket ist und was nicht, und welche Sprache maßgeblich ist. |
| `00-pack-manifest.json` | Jede Datei im Paket mit ihrem SHA-256-Fingerabdruck. |
| `01-scope-and-authorization` | Der Geltungsbereich und der schriftliche Erlaubnisnachweis. |
| `02-methodology` | Wie die Prüfungen durchgeführt wurden und welche Datenquellen verwendet wurden. |
| `03-limitations.md` | Was die Bewertung nicht sehen konnte. |
| `04-control-evidence-matrix` | Jede Kontrolle, ihr Status sowie die Befunde und Nachweise dahinter. |
| `05-readiness` | Bereitschaftsblätter pro Rahmenwerk, mit leeren Spalten, die Sie selbst ausfüllen. |
| `06-findings.csv` | Alle Befunde in einer Tabelle. |
| `07-evidence-verification.json` | Das Ergebnis der erneuten Prüfung jeder Nachweisdatei. |
| `08-chain-of-custody` | Wer das Paket wann erstellt hat, und eine Tabelle, um jede Übergabe festzuhalten. |
| `09-attributions-and-notices.md` | Quellen, Lizenzen und Quellenangaben. |

Die Bereitschaftsblätter ähneln einer Erklärung zur Anwendbarkeit (Statement of Applicability), sind
aber keine. Ob eine Kontrolle zutrifft, warum und wie sie umgesetzt wird, entscheidet Ihre
Organisation.

<!-- section: signing -->
## Signieren

Beim Signieren wird eine digitale Signatur mit Ihrem Betreiberschlüssel hinzugefügt. Jeder mit Ihrem
öffentlichen Schlüssel kann dann prüfen, dass das Paket von Ihnen stammt und nicht verändert wurde.
Ohne Signatur können Sie und Ihr Prüfer Kopien trotzdem anhand des SHA-256-Fingerabdrucks
vergleichen, der nach dem Erstellen angezeigt wird.

<!-- section: hand-over -->
## Die Übergabe

1. Senden Sie den nach dem Erstellen angezeigten Fingerabdruck auf einem anderen Weg als das Paket
   an Ihren Prüfer, zum Beispiel telefonisch oder in einer separaten Nachricht.
2. Senden Sie das Paket über einen sicheren Kanal. Es beschreibt Schwachstellen in Ihrem Netzwerk.
3. Füllen Sie jedes Mal, wenn das Paket den Besitzer wechselt, eine Zeile der Übergabetabelle im
   Nachweis der Beweiskette (Chain of Custody) aus.

<!-- section: limits -->
## Grenzen

- Das Paket zeigt, was Axoltek an den jeweiligen Prüfdaten geprüft hat. Es zeigt nichts, was nicht
  geprüft wurde.
- Überschriften und Spaltennamen folgen der gewählten Sprache. Kontrollnummern, Quellenangaben und
  der Lizenzhinweis bleiben auf Englisch. Die englische Fassung ist maßgeblich.
- Tabellenzellen sind gegen Formeln geschützt, sodass sich die Dateien sicher in Excel und ähnlichen
  Programmen öffnen lassen.
