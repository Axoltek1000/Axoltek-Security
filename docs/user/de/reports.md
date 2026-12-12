<!-- translation: lang=de source=docs/user/en/reports.md source-sha256=8c11038bc3da status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Ihre Berichte lesen

[Zurück zum Inhaltsverzeichnis](index.md)

*Bildschirmfotos werden gerade ergänzt. Bis dahin werden die Bilder auf dieser Seite möglicherweise nicht angezeigt.*

<!-- section: where -->
## Wo Sie sie finden

Öffnen Sie nach einem Lauf die Karte **04 · Ergebnisse & Executive-Hub**. Das Datum des neuesten
Berichts steht oben auf der Karte. Jede Schaltfläche öffnet einen Bericht in einem neuen Browser-Tab.
Die Dateien liegen außerdem im Ordner `report` des Auftrags.

![Die Karte Ergebnisse mit ihren Berichtsschaltflächen](../../../tools/axoltek/tutorial/img/de/deliverables-card.png)

<!-- section: dashboard -->
## Interaktives HTML-Dashboard

Beginnen Sie hier. Das Dashboard hat eine Ansicht **Management** für Führungskräfte und eine Ansicht
**Technisch** für IT-Mitarbeitende. Es zeigt:

- wie ausgereift Ihre Sicherheit ist, Bereich für Bereich, verglichen mit gängigen Rahmenwerken;
- die wichtigsten Befunde zuerst, jeweils als Karte mit Schweregrad, Bedeutung und Behebung;
- einen Angriffsgraphen: wie sich ein Angreifer von einer Schwachstelle zur nächsten bewegen könnte.

<!-- section: technical -->
## Technischer Markdown-Bericht

Der vollständige schriftliche Bericht: jeder Befund, die Liste der gefundenen Geräte und Dienste,
mögliche Angriffspfade und Erkennungsregeln für Ihre Sicherheitsüberwachung. Er ist lang. Geben Sie
ihn der Person, die die Korrekturen durchführen wird.

<!-- section: remediation -->
## Maßnahmenplan

Der **Maßnahmenplan (Stufe 1 & 2)** listet die Korrekturen nach Priorität auf. Jede Korrektur hat
leicht verständliche Schritte. Für manche Korrekturen gibt es zusätzlich einen unterstützten Befehl,
den Sie prüfen, bevor er ausgeführt wird; nichts wird ohne Ihre Genehmigung ausgeführt.

![Der Maßnahmenplan mit Korrekturen nach Priorität](../../../tools/axoltek/tutorial/img/de/report-remediation.png)

<!-- section: badges -->
## Bestätigte, wahrscheinliche und potenzielle Befunde

Wenn Sie [Prüfungen mit Anmeldung](credentialed-collection.md) verwendet haben, tragen
Schwachstellenbefunde eine Kennzeichnung (im Bericht vorerst auf Englisch):

- **Bestätigt (mit Anmeldung)**: Axoltek hat die installierte Software gelesen, und eine
  Korrektur fehlt. Beheben Sie diese zuerst.
- **Wahrscheinlich (Version mit Anmeldung ermittelt)**: Axoltek hat die installierte Version gelesen,
  konnte aber nicht sicher sein.
- **Potenziell (Versionsbanner)**: eine Vermutung von außen. Prüfen Sie sie oder führen
  Sie zur Bestätigung eine Prüfung mit Anmeldung durch.

Die Zusammenfassung **Von innen geprüft** zeigt, wie viele Computer
geprüft wurden, wie vielen Sicherheitsupdates fehlen und wie viele frühere Warnungen ausgeschlossen
wurden.

![Befundkarten mit den Kennzeichnungen Confirmed und Potential](../../../tools/axoltek/tutorial/img/de/report-badges.png)

<!-- section: ruled-out -->
## Durch Prüfung mit Anmeldung ausgeschlossen

Dieser Teil des Berichts (**Durch Prüfung mit Anmeldung ausgeschlossen**) listet Warnungen aus dem Scan von
außen auf, die eine Prüfung mit Anmeldung als falsch erwiesen hat: Der Hersteller hat sie auf diesem
Computer bereits behoben. Für jede Warnung zeigt er den Computer, die Schwachstellennummer (CVE),
was der Scan von außen vermutet hat, die installierte Version, die Version mit der Korrektur und die
Datenquelle mit ihrem Datum. Nichts wird versteckt; es wird nur hierher verschoben.

![Die Tabelle Durch Prüfung mit Anmeldung ausgeschlossen](../../../tools/axoltek/tutorial/img/de/report-ruled-out.png)

<!-- section: frameworks -->
## Rahmenwerk-Abschnitte

Wenn Sie Rahmenwerke gewählt haben, enthält der Bericht für jedes einen eigenen Abschnitt. Siehe
[Rahmenwerke im Bericht](compliance-frameworks.md). Denken Sie daran: Er zeigt, wie die Befunde mit
jedem Rahmenwerk zusammenhängen. Er ist keine Zertifizierung.

![Ein Rahmenwerk-Abschnitt des Berichts](../../../tools/axoltek/tutorial/img/de/report-framework.png)

<!-- section: audience -->
## Versionen für andere Leser

Die Karte **Abwehr KI-gestützter Angreifer** enthält **Berichtsversionen für Zielgruppen**. Kreuzen
Sie die Versionen an, die Sie brauchen, und drücken Sie **Ausgewählte Versionen erstellen**:

- **Geschäftsleitung**: eine einseitige Zusammenfassung;
- **Aufsicht / Prüfer**: die Fakten, nach denen ein Prüfer fragt;
- **Versicherer**: Antworten für einen Fragebogen zur Cyberversicherung;
- **IT-Administration**: eine Aufgabenliste für Montagmorgen.

Sie werden aus dem vorhandenen Bericht erstellt; führen Sie also zuerst eine Bewertung durch. Für ein
vollständiges Paket für einen Prüfer siehe [Das Nachweispaket für Prüfer](auditor-evidence-pack.md).

![Die Optionen für Berichtsversionen für Zielgruppen](../../../tools/axoltek/tutorial/img/de/audience-versions.png)

<!-- section: language -->
## Sprache des Berichts

Der Bericht verwendet die Sprache, die oben im Fenster ausgewählt war, als Sie den Lauf gestartet
haben. Überschriften, Beschriftungen und Erklärungen werden übersetzt. Die Details der Befunde
(Titel, Beschreibungen und Schritte zur Behebung) werden auf Englisch angezeigt, außer bei einigen
Standardprüfungen mit vorbereiteter Übersetzung, und der Bericht weist am Anfang darauf hin.
Übersetzter Text ist maschinell übersetzt: Im Zweifel ist der englische Wortlaut maßgeblich. Um den
Bericht in einer anderen Sprache zu erhalten, wählen Sie diese Sprache und starten die Bewertung
erneut.

<!-- section: compare -->
## Zwei Läufe vergleichen

Nachdem Sie Korrekturen vorgenommen haben, starten Sie die Bewertung erneut und öffnen
**Baseline-Diff & Validierung**. Dort sehen Sie, wie Sie die beiden Läufe vergleichen: was behoben
wurde, was neu ist und welche offenen Ports sich geändert haben.

<!-- section: sharing -->
## Berichte sicher weitergeben

- Berichte beschreiben Schwachstellen in Ihrem Netzwerk. Geben Sie sie nur an Personen weiter, die
  sie brauchen, und nur über einen sicheren Kanal.
- Wenn Sie einen Cloud-KI-Dienst verwendet haben, wurden die Befunde an das jeweilige Unternehmen
  gesendet.
- Die Ergebnisse sind eine Momentaufnahme vom Tag des Laufs. Sie sind keine Rechtsberatung und keine
  Zertifizierung.
