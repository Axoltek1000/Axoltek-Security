<!-- translation: lang=de source=docs/user/en/compliance-frameworks.md source-sha256=8cae0a8dfc37 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Rahmenwerke im Bericht

[Zurück zum Inhaltsverzeichnis](index.md)

*Bildschirmfotos werden gerade ergänzt. Bis dahin werden die Bilder auf dieser Seite möglicherweise nicht angezeigt.*

<!-- section: what-it-is -->
## Was es tut

Viele Organisationen folgen einem Sicherheits- oder Datenschutz-Rahmenwerk, etwa ISO 27001, SOC 2,
PCI DSS oder einem Datenschutzgesetz. Ein Rahmenwerk ist eine Liste von „Kontrollen“
(Sicherheitsmaßnahmen): Dinge, die eine Organisation tun sollte, zum Beispiel Software aktuell
halten.

Axoltek kann zeigen, wie seine Befunde mit den Kontrollen der von Ihnen gewählten Rahmenwerke
zusammenhängen. Ein fehlendes Windows-Update hängt zum Beispiel mit den Kontrollen zum Umgang mit
technischen Schwachstellen zusammen. Das hilft Ihnen, die Ergebnisse einem Prüfer, einem Kunden oder
Ihrem Vorstand zu erklären.

<!-- section: not-certification -->
## Was es nicht bedeutet

Diese Zuordnung ist **keine** Zertifizierung, kein Audit, keine Bestätigung (Attestierung) und kein
Urteil über die Einhaltung von Vorgaben. Ein Scan sieht nur technische Tatsachen. Viele Kontrollen
betreffen Richtlinien, Schulungen, Verträge oder physische Sicherheit, die ein Scan nicht sehen
kann. Nur ein akkreditierter Prüfer kann eine Organisation zertifizieren.

Die Namen der Kontrollen in Axoltek sind kurze Beschreibungen in unseren eigenen Worten, neben der
offiziellen Kontrollnummer. Sie sind nicht der offizielle Text der Norm. Um den offiziellen Text zu
lesen, verwenden Sie Ihr eigenes Exemplar der Norm.

<!-- section: choose -->
## Die Rahmenwerke auswählen

1. Öffnen Sie die Karte **04 · Ergebnisse & Executive-Hub**.
2. Suchen Sie **Rahmenwerke im Bericht**. Kreuzen Sie unter **Einzubeziehende Rahmenwerke** die Rahmenwerke an, die Sie brauchen. Wenn Sie ein
   Organisationsprofil gewählt haben, sind einige Rahmenwerke bereits vorgeschlagen.
3. Drücken Sie **Auswahl der Rahmenwerke speichern**. Die Auswahl wird in der
   Geltungsbereichsdatei des Auftrags gespeichert.
4. Starten Sie die Bewertung oder erstellen Sie die Berichte neu. Der Bericht enthält nun für jedes
   gewählte Rahmenwerk einen eigenen Abschnitt.

Wenn die Liste leer ist, drücken Sie **Liste neu laden**.

![Die Liste der Rahmenwerke in der Karte Ergebnisse](../../../tools/axoltek/tutorial/img/de/frameworks-selector.png)

<!-- section: which -->
## Welche Rahmenwerke verfügbar sind

Die Liste im Fenster zeigt jedes Rahmenwerk, das diese Version kennt. Dazu gehören:

- **ISO/IEC 27001:2022**: alle 93 Kontrollen aus Anhang A sowie Verweise auf die
  Managementabschnitte 4 bis 10;
- **SOC 2 Trust Services Criteria**: alle 61 Kriterien;
- **PCI DSS v4.0.1**: die 12 Anforderungen und ihre Unteranforderungen, für Organisationen, die
  Kartenzahlungen annehmen;
- **Datenschutzgesetze**: zum Beispiel der neuseeländische Privacy Act 2020, die EU-DSGVO und das
  mexikanische Datenschutzgesetz (LFPDPPP);
- weitere Rahmenwerke wie das NIST Cybersecurity Framework 2.0, die CIS Controls und die
  Essential Eight.

<!-- section: read-section -->
## Einen Rahmenwerk-Abschnitt lesen

Jeder Rahmenwerk-Abschnitt beginnt mit **Bitte zuerst lesen**, der die Grenzen
der Zuordnung erklärt. Danach zeigt er für jede Kontrolle:

- die Kontrollnummer und unsere kurze Beschreibung;
- ob der Scan damit zusammenhängende Probleme gefunden hat, und den höchsten Schweregrad;
- die Befunde und Prüfungen hinter diesem Ergebnis.

Nur direkte Nachweise aus einer Prüfung bestimmen den Status einer Kontrolle. Wenn nichts geprüft
wurde, sagt der Bericht das, statt zu raten.

<!-- section: outside-scan -->
## Kontrollen außerhalb des technischen Scans

Der Teil **Kontrollen außerhalb des technischen Scans** listet
die Kontrollen auf, die ein Scan nicht zeigen kann, etwa Mitarbeiterschulungen oder
Lieferantenverträge. Ihre Organisation belegt diese mit Dokumenten, Aufzeichnungen oder Gesprächen.
Sie sind keine Mängel; sie brauchen einfach andere Nachweise.

Der Teil **Punkte in dieser Referenzliste, die noch zu prüfen sind** (im Bericht vorerst auf
Englisch) kennzeichnet Verweise, die wir noch mit der neuesten offiziellen Fassung abgleichen
müssen, zum Beispiel jüngste Änderungen an einem Gesetz.

<!-- section: translations -->
## Sprachen

Abschnittsüberschriften und Erklärungen folgen der Sprache des Berichts. Kontrollnummern bleiben
unverändert. In dieser Version sind unsere kurzen Kontrollbeschreibungen in jeder Sprache auf
Englisch; übersetzte Beschreibungen sind geplant. Wenn eine Übersetzung und der englische Text
voneinander abweichen, ist der englische Text maßgeblich.
