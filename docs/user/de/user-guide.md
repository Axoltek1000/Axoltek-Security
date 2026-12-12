<!-- translation: lang=de source=docs/user/en/user-guide.md source-sha256=018a9d5d7031 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Das Axoltek-Fenster verwenden

[Zurück zum Inhaltsverzeichnis](index.md)

*Bildschirmfotos werden gerade ergänzt. Bis dahin werden die Bilder auf dieser Seite möglicherweise nicht angezeigt.*

Diese Seite führt Sie vom ersten Start bis zu Ihrem ersten Bericht. Die Namen der Karten sind
**fett** gedruckt, genau so, wie sie im Fenster erscheinen.

<!-- section: before-you-start -->
## Bevor Sie beginnen

- Installieren Sie Axoltek wie in der [Installationsanleitung](install.md) beschrieben. Der
  [Schnellstart](quickstart.md) enthält dieselben Schritte für alle, die lieber mit der Befehlszeile
  arbeiten.
- Vergewissern Sie sich, dass Sie das Netzwerk prüfen dürfen. Bei Ihrem eigenen Heimnetz ist das der
  Fall. Bei einem Unternehmen holen Sie zuerst die schriftliche Erlaubnis des Eigentümers ein.
- Schließen Sie andere Programme, die viel Netzwerkverkehr erzeugen. Ein Scan kann je nach Größe des
  Netzwerks und gewähltem Geschwindigkeitsprofil einige Minuten bis eine Stunde dauern.

<!-- section: open-gui -->
## Das Fenster öffnen

Unter Windows doppelklicken Sie im Axoltek-Ordner auf `easy-gui.bat`. Unter macOS oder Linux führen
Sie im Axoltek-Ordner `./easy-gui.sh` aus. Ein kleines Konsolenfenster öffnet sich, danach zeigt Ihr
Webbrowser das Axoltek-Fenster. Es läuft nur auf Ihrem eigenen Computer; es ist keine Website im
Internet.

`easy-run.bat` (bzw. `./easy-run.sh` unter macOS oder Linux) öffnet dasselbe Fenster. Alles wird im
Fenster eingegeben: der Name der genehmigenden Person, was getestet wird, die Nie-anfassen-Liste, das
Testfenster und die Bestätigungen für Stufe 3. Sie müssen nie eine Datei öffnen oder bearbeiten. Vor
einem Lauf zeigt die Liste **Bereit zum Start?**, was noch fehlt, und ihre Schaltfläche **Beheben**
bringt Sie an die richtige Stelle. Der reine Text-Konsolenläufer ist nur für fortgeschrittene Nutzung
gedacht (`easy-run.bat --console`).

Der Browser öffnet Axoltek über einen privaten Anmeldelink. Jeder Link funktioniert nur einmal und
verfällt nach 5 Minuten; jeder andere Browser sieht eine gesperrte Seite. Wenn Sie einen neuen Link
brauchen, drücken Sie im Konsolenfenster die Eingabetaste und öffnen den angezeigten Link. Lassen Sie
das Konsolenfenster geöffnet, solange Sie Axoltek verwenden.

Wenn Axoltek für diesen Ordner bereits läuft, bricht ein zweiter Start ab und teilt Ihnen mit, wo
die laufende Instanz zu finden ist.

<!-- section: setup-wizard -->
## Der Einrichtungsassistent (erster Start)

Wenn Sie Axoltek zum ersten Mal öffnen, erscheint der **Einrichtungsassistent**. Sie können ihn
jederzeit über die Schaltfläche **Einrichtungsassistent** oben im Fenster erneut öffnen.

1. **0. Zulässige Nutzung (erforderlich).** Lesen Sie die kurzen Regeln. Setzen Sie das Häkchen bei
   **Ich habe die Richtlinie zur zulässigen Nutzung gelesen und verpflichte mich, sie einzuhalten.**
   und drücken Sie dann **Akzeptieren und fortfahren**. Erst nach Ihrer Zustimmung funktioniert alles
   andere.
2. **1. System-Hardware & lokale Stufe.** Axoltek betrachtet den Arbeitsspeicher und die Grafikkarte
   Ihres Computers, um vorzuschlagen, welche lokalen KI-Modelle er ausführen kann. Sie müssen nichts
   ändern.
3. **2. Verifizierter Anbieterstatus.** Zeigt, welche KI-Helfer verfügbar sind. KI ist optional. Wenn
   Sie eine private KI auf Ihrem eigenen Computer möchten, zeigt der Assistent, wie Sie Ollama
   installieren.
4. **3. Zuständigkeit & KI-Modell-Richtlinienprofil.** Wählen Sie die Regeln, die an Ihrem Standort
   gelten, damit nur geeignete KI-Modelle vorgeschlagen werden.
5. **4. Empfohlene Modelle (pro Rolle).** Optional. Lädt ein vorgeschlagenes lokales KI-Modell erst
   herunter, nachdem Sie zugestimmt haben.
6. Drücken Sie **Konfiguration anwenden** oder **Schließen**, um die optionalen Teile zu überspringen.

![Der erste Schritt des Einrichtungsassistenten: die Regeln zur zulässigen Nutzung](../../../tools/axoltek/tutorial/img/de/setup-wizard-aup.png)

<!-- section: language -->
## Ihre Sprache wählen

Verwenden Sie die Sprachliste oben im Fenster. Das Fenster wechselt sofort die Sprache. Berichte,
die Sie danach erstellen, verwenden dieselbe Sprache für ihre Überschriften und Beschriftungen.

![Die Sprachliste oben im Fenster](../../../tools/axoltek/tutorial/img/de/language-select.png)

<!-- section: start-guide -->
## „Wo fange ich an?“

Der Bereich **Wo fange ich an?** oben listet häufige Ziele auf, zum Beispiel **Mein Heim- oder
Kleinbüro-Netzwerk prüfen** oder **Ergebnisse mit Geschäftsleitung, Prüfer oder Versicherer
teilen**. Zu jedem Ziel steht, welche Karten Sie in welcher Reihenfolge verwenden und welche Karten
Sie ignorieren können. Sie brauchen nur wenige Karten.

Die Schaltfläche **Geführte Tour** oben im Fenster zeigt denselben Ablauf als kurze Diashow.

![Der Bereich „Wo fange ich an?“ mit seiner Liste von Zielen](../../../tools/axoltek/tutorial/img/de/start-guide.png)

<!-- section: scope -->
## Schritt 1: Geltungsbereich & Auftrag

Die Karte **01 · Geltungsbereich & Auftrag** hält fest, was Sie prüfen und wer es erlaubt hat.

1. Füllen Sie das Feld **Name der bewerteten Organisation / Umgebung** aus, zum Beispiel den Namen Ihres
   Unternehmens oder „Heimnetz“.
2. Geben Sie **Name & Titel des autorisierten Genehmigers** ein: die Person, die die Prüfung erlaubt
   hat. Bei Ihrem eigenen Zuhause sind das Sie selbst.
3. Kontakt-E-Mail und Adresse sind optional.
4. Setzen Sie das Häkchen bei **Ich bestätige, dass ich autorisiert bin, die oben genannte
   Organisation / Umgebung zu bewerten, und akzeptiere die Einsatzregeln für diese Bewertung.**
5. Drücken Sie **Autorisierung anwenden**. Die Karte zeigt nun, dass der Geltungsbereich autorisiert
   ist.

Axoltek findet Ihr Netzwerk selbst. Bei einem großen Netzwerk können Sie unter **Scan auf ein
Subnetz beschränken (optional)** einen Adressbereich eingeben. Ein eingegebener Bereich wird nie
sofort gescannt: Er erscheint unter **Ausstehende Vorschläge zum Geltungsbereich**, und Sie müssen
ihn zuerst annehmen. Nichts erweitert den Geltungsbereich automatisch.

![Die Karte Geltungsbereich & Auftrag mit gesetztem Autorisierungshäkchen](../../../tools/axoltek/tutorial/img/de/scope-card.png)

<!-- section: tier -->
## Schritt 2: Ausführungsstufe

Die Karte **02 · Ausführungsstufe & Governance** legt fest, wie weit die Prüfung gehen darf.

- **Stufe 1 (Autonomer schreibgeschützter Posture-Scan)** schaut nur. Sie findet Geräte und bekannte
  Schwachstellen, ohne einzudringen. Wählen Sie Stufe 1 für Ihren ersten Lauf.
- **Stufe 2 (Kontrollierte aktive Validierung)** fügt praktische Tests hinzu, aber nur die Aufgaben,
  die Sie ankreuzen. Sie wird auch für die Prüfungen mit Anmeldung benötigt, die unter
  [In Ihre Computer hineinschauen](credentialed-collection.md) beschrieben sind.
- **Stufe 3 (Abschließende Härtung & Purple-Team-Review)** erfordert die Freigabe durch zwei
  verschiedene Personen und ist für formelle Prüfungen gedacht.

**Nur Plan (Probelauf)** zeigt, was ausgeführt würde, ohne etwas anzurühren. Dabei entsteht kein
Bericht.

![Die Karte Ausführungsstufe mit ausgewählter Stufe 1](../../../tools/axoltek/tutorial/img/de/tier-card.png)

<!-- section: credentialed -->
## Optional: in Ihre Computer hineinschauen

Ein normaler Scan betrachtet Ihre Computer von außen, so wie ein Besucher. Wenn Axoltek sich
anmelden und installierte Updates, Software und Sicherheitseinstellungen lesen soll, verwenden Sie
die Karte **„Look inside your computers (credentialed checks)“** (In Ihre Computer hineinschauen).
Sie hat eine eigene Anleitung in fünf Schritten:
[In Ihre Computer hineinschauen](credentialed-collection.md). Bei einem Heimnetz können Sie sie
überspringen.

<!-- section: ai -->
## Optional: KI-Erklärungen

Die Karte **03 · KI-Synthese & CLI-Sitzungen** kann dem Bericht leicht verständliche Erklärungen
hinzufügen.

- **Keine** verwendet keine KI. Der Bericht ist trotzdem vollständig.
- **Lokales Ollama** verwendet ein privates KI-Modell auf Ihrem eigenen Computer. Nichts verlässt
  Ihren Computer.
- Die Cloud-Optionen (Anthropic Claude, Google Gemini, OpenAI ChatGPT) senden Befunde, etwa
  Computernamen und Kontonamen, an das jeweilige Unternehmen. Sie funktionieren erst, nachdem Sie das
  Einwilligungsfeld angekreuzt und **Diesen Anbieter für den Auftrag genehmigen** gedrückt haben. Ihr
  API-Schlüssel wird nie gespeichert.

Auf derselben Karte befindet sich das **Scan-Geschwindigkeitsprofil**. **Standard** wird empfohlen.
**Schnell** ist schneller, überspringt aber einige Prüfungen. **Tief** ist am gründlichsten und am
langsamsten.

<!-- section: run -->
## Schritt 3: Die Bewertung starten

Drücken Sie **Sicherheitsbewertung starten**. Bleiben Sie während des Laufs in der Nähe: Axoltek
bittet Sie möglicherweise, einen riskanteren Schritt zu genehmigen, und eine Anfrage, die niemand
innerhalb von 5 Minuten beantwortet, wird sicher übersprungen.

- **Notaus** beendet den Lauf sofort und schließt die Scan-Programme. Außerdem bleibt ein STOP-Flag
  zurück, das neue Läufe blockiert, bis Sie es in der Karte Geltungsbereich & Auftrag löschen.
- **Neu beginnen** löscht alle bisherigen Läufe, Befunde, Nachweise und Einstellungen. Verwenden Sie
  es nur, wenn Sie wirklich von vorn anfangen möchten.

![Die Schaltflächen zum Starten und das Geschwindigkeitsprofil](../../../tools/axoltek/tutorial/img/de/run-controls.png)

<!-- section: watch -->
## Schritt 4: Den Fortschritt verfolgen

Die Karte **Ausführungsschritte & Live-Status** zeigt die aktuelle Phase, einen Timer und ein
Live-Protokoll. Wenn der Lauf endet, zeigt eine Zusammenfassung, wie viele Befunde es gibt, welche
Aktionen der Sicherheitswächter blockiert hat und ob es Warnungen gibt.

![Die Live-Status-Karte während eines Laufs](../../../tools/axoltek/tutorial/img/de/stepper-live.png)

<!-- section: adaptive-defence -->
## Optional: adaptive Abwehr

Aktivieren Sie **Adaptive Abwehr (Stufe 1, automatische sichere Prüfungen)** direkt über der
Startschaltfläche, damit die Helfer von Axoltek den Ergebnissen des Scans nachgehen. Sie arbeiten mit
festen Regeln und ohne KI, außer Sie wählen in der Abwehrkonsole ein geprüftes KI-Modell auf diesem
Computer (siehe unten). Selbstständig führen sie nur sichere Prüfungen ohne Änderungen
aus und schreiben Plandateien; alles Riskantere erscheint als Empfehlung, über die eine Person
entscheidet. Der Schalter ist standardmäßig aus und wird für den nächsten Lauf nicht gespeichert.

Öffnen Sie den Reiter **03 · Abwehrkonsole (adaptive Abwehr)**, um sie zu beobachten:

- **Was gerade passiert** ist eine Live-Liste. Drücken Sie bei einer Zeile auf **Warum?**, um den Grund
  und die Nachweise zu sehen.
- **Erledigt und nachgewiesen** zeigt die ausgeführten Prüfungen und was eine zweite Prüfung ergab.
- **Prüfprotokoll** zeigt, ob das Aktivitätsprotokoll noch unverändert ist.
- **Pausieren** lässt den laufenden Schritt fertig werden und startet nichts Neues; **Fortsetzen**
  macht weiter. Die rote Schaltfläche **STOP** beendet sofort den ganzen Lauf, wie der Notaus.

Der Bericht erhält einen Abschnitt **Adaptive Abwehr** mit denselben Schritten, Runde für Runde. Die
Fassungen für Vorstand, Versicherer und Aufsicht lassen diese Details weg.

**Optional: ein lokales KI-Modell.** Die Karte **KI-Einstellungen der Abwehr** im selben Reiter ist
standardmäßig aus. Öffnen Sie zuerst **Ein KI-Modell prüfen**, wählen Sie ein Modell, das auf diesem
Computer bereits installiert ist, und drücken Sie **Dieses Modell prüfen** (dabei werden nur erfundene
Beispieldaten verwendet und nichts heruntergeladen). Nur ein Modell, das für eine Aufgabe bestanden hat,
kann für diese Aufgabe gewählt werden. Die KI bringt dann nur die eigenen sicheren Schritte von Axoltek
in eine Reihenfolge und schreibt kurze Notizen auf Englisch; jede Zeile der Live-Liste zeigt, ob die KI
oder eine feste Regel sie gewählt hat. **KI schreibt eigene Prüfskripte** bleibt bei der Geschwindigkeit
Schonend ausgegraut und funktioniert bei Standard oder Schnell nur, solange Sie an der App sind: Wenn Sie
sie schließen, ausblenden oder 10 Minuten nicht benutzen, läuft kein von der KI geschriebenes Skript.

![Die Abwehrkonsole mit der Live-Liste](../../../tools/axoltek/tutorial/img/de/defence-console.png)

Damit ein Modell, das jede Aufgabe besteht, die adaptive Abwehr auf diesem Computer standardmäßig einschaltet, setzen Sie vor **Dieses Modell prüfen** ein Häkchen bei **Diese Prüfung auch als KI-Freigabeprüfung auf diesem Computer verwenden**. Dieses Ergebnis ist bis zur Schlüsseleinrichtung durch den Eigentümer nur durch eine Prüfsumme geschützt, nicht durch eine Signatur.

![KI-Einstellungen der Abwehr / Ein KI-Modell prüfen](../../../tools/axoltek/tutorial/img/de/defence-ai-settings.png)

**Braucht Ihr OK.** Schritte mit mehr Risiko (Stufe 2 und Stufe 3) laufen nie von selbst: Jeder wird zu einer
Karte in der Liste **Braucht Ihr OK** auf derselben Registerkarte. Eine Karte sagt, was passiert, warum, was
passiert, wenn Sie Nein sagen, wie man es rückgängig macht und wer zustimmen muss. Geben Sie Ihren vollständigen
Namen ein und drücken Sie dann **Freigeben**, **Überspringen** oder **Ablehnen**. Eine Karte, über die niemand
rechtzeitig entscheidet, wird übersprungen, und nichts wird ausgeführt. Einige Karten sind in dieser Version nur
Empfehlungen und haben keine Schaltfläche **Freigeben**. Ein Schritt der Stufe 3 braucht zwei verschiedene
Personen: Nachdem Sie ihn freigegeben haben, drücken Sie **Telefon-Link senden**. Ein einmaliger Link geht an das
eigene Telefon der zweiten Person, die dort mit ihrem eigenen Namen bestätigt; er wird nie in der App angezeigt.
Ohne eine zweite Person bleibt der Schritt eine Empfehlung. Freigegebene Schritte laufen während eines betreuten
Laufs oder wenn Sie **Freigegebene Schritte jetzt ausführen** drücken. Auf diese Weise laufen nur Schritte der Stufe 2. Schritte der Stufe 3 werden als freigegeben vermerkt; nur Eindämmungspläne laufen, wie unten unter **Live-Eindämmung** beschrieben.

![Karten unter Braucht Ihr OK](../../../tools/axoltek/tutorial/img/de/defence-approvals.png)

**Signierte Stufe-2-Richtlinie.** Wenn Sie immer wieder dieselbe risikoarme Prüfung der Stufe 2 freigeben, können
Sie sie mit der Karte **Signierte Stufe-2-Richtlinie** im Voraus erlauben. Wählen Sie, was passieren darf, auf
welchen Geräten, wie oft und für wie viele Tage (höchstens 30), drücken Sie **In einfachen Worten anzeigen** und
lesen Sie das Ergebnis. Geben Sie dann Ihren vollständigen Namen und die Passphrase Ihres Betreiberschlüssels ein
und drücken Sie **Richtlinie signieren und speichern**. Auch dann läuft nichts der Stufe 2, während Sie nicht an
der App sind, und **Richtlinie zurückziehen** schaltet sie jederzeit wieder ab.

![Signierte Stufe-2-Richtlinie](../../../tools/axoltek/tutorial/img/de/defence-policy-wizard.png)

**Wahrscheinliche nächste Schritte eines Angreifers.** Nach einem Lauf mit adaptiver Abwehr zeigt die Karte
**Wahrscheinliche nächste Schritte eines Angreifers** bis zu drei Wege, die ein Angreifer anhand der Funde der
Prüfung am wahrscheinlichsten nehmen könnte. Jeder Weg ist als **Vorhersage** markiert: Er ist aus den Funden
abgeleitet und nicht tatsächlich passiert. Zu jedem Weg sehen Sie seine Angriffsphasen, ob er offen ist, gerade
geschlossen wird oder geschlossen ist, und was Axoltek dagegen tut. **Schwachstellen, die mehrere Wege gemeinsam
haben** nennt die Stellen, an denen eine einzige Korrektur mehr als einen Weg schließt. **Abdeckung jeder
Angriffsphase** zeigt für jede Phase eines Angriffs, wie viele Erkennungen, Härtungsschritte und Köder sie abdecken;
eine Lücke bedeutet, dass diese Phase noch durch nichts abgedeckt ist.

![Wahrscheinliche nächste Schritte eines Angreifers und die Abdeckung der Angriffsphasen](../../../tools/axoltek/tutorial/img/de/defence-routes.png)

**Überwachungsmodus.** Der Überwachungsmodus ist standardmäßig aus. Um ihn zu nutzen, stellen Sie in der Karte
**Überwachungsmodus** die **Adaptive Abwehr** auf **Pro Lauf und zwischen den Läufen überwachen**, drücken dann
**Überwachung starten** und bestätigen. Solange die App geöffnet ist, schaut er alle 15 Minuten kurz nach, prüft
einmal am Tag die Geräte im Umfang mit sicheren, nur lesenden Prüfungen und macht aus allem Weiteren eine Karte unter
**Braucht Ihr OK**. Er ändert nie selbst etwas. Die Anzeige **Überwacht** zeigt sein letztes Lebenszeichen; antwortet
er nicht mehr, zeigt die Anzeige das an und die App beendet ihn. **Überwachung beenden** beendet ihn jederzeit,
ebenso **STOP** und der Not-Aus. Unter **Weiter überwachen, wenn die App geschlossen ist** geben Sie Ihren vollen
Namen ein, drücken **Windows-Aufgabe einrichten** und bestätigen: Die Aufgabe führt nur leichte Prüfungen aus, als
Sie und ohne gespeichertes Passwort, und **Windows-Aufgabe entfernen** nimmt sie wieder weg. **Was die Überwachung
bemerkt hat** listet Anzeichen automatisierter Angriffe auf. Eine vorgeschlagene Bremsdatei für einen Webserver
können Sie zur Prüfung herunterladen; die App wendet sie nie an.

![Die Karte Überwachungsmodus](../../../tools/axoltek/tutorial/img/de/defence-watch.png)

**Warnungen und zweite Person.** Ein Schritt der Stufe Tier 3 braucht eine zweite Person, die auf ihrem eigenen
Telefon bestätigt. Geben Sie unter **Warnungen und zweite Person** Ihren vollen Namen und den vollen Namen der
zweiten Person ein, drücken Sie jeweils **Speichern** und drücken Sie für jede Person **Telefon-Einrichtung anzeigen** und tragen Sie den dort gezeigten Server und das private Thema in der kostenlosen ntfy-App auf dem eigenen Telefon dieser Person ein. Aus Sicherheitsgründen wird der Code der zweiten Person nur einmal angezeigt, direkt nach dem Speichern: Muss ihr Telefon neu eingerichtet werden, drücken Sie **Neuen Code erstellen**, während die Person bei Ihnen ist. Es müssen zwei verschiedene Personen sein. Tragen Sie die **Adresse, über die Telefone
den Warndienst erreichen** ein und drücken Sie dann **Warndienst starten**. Er endet, wenn die App geschlossen wird
oder wenn Sie **Warndienst beenden** drücken; die App startet ihn nie von selbst.

![Warnungen und zweite Person](../../../tools/axoltek/tutorial/img/de/defence-alert-setup.png)

**Live-Eindämmung.** Axoltek kann eine kleine, feste Auswahl an Eindämmungsschritten in Ihren eigenen Systemen ausführen,
zum Beispiel ein Konto abschalten oder eine Adresse für eine festgelegte Zeit sperren. Richten Sie das im selben Tab ein:

1. Drücken Sie unter **Abwehr-Connectoren und Tresor** auf **Connector hinzufügen**, füllen Sie das Formular aus und drücken Sie **Connector speichern**. Geheimnisse
   werden verschlüsselt auf diesem Computer gespeichert und nie wieder angezeigt. **Verbindung testen** macht eine einzige Prüfung, die nur liest.
2. Wählen Sie unter **Was die aktive Abwehr tun darf (Geltungsbereich)** die erlaubten Arten von Aktionen und Adressen und drücken Sie **Berechtigungen im Geltungsbereich speichern**.
3. Drücken Sie unter **Freigebende Personen und ihre Geräte** für jede freigebende Person **Ein Gerät registrieren**. Der Registrierungslink geht nur an die Telefon-App dieser Person; dieser Computer zeigt nur einen 6-stelligen Kopplungscode. Auf dem eigenen Telefon öffnet die Person den Link, gibt den Kopplungscode und ihren vollständigen Namen ein und fügt dann den Schlüssel einer Authenticator-App hinzu. Niemand kann das an diesem Computer für eine andere Person tun. Halten Sie den Einrichtungscode des Warnkanals jeder freigebenden Person geheim: Wer ihn hat, könnte auch das erste Telefon dieser Person registrieren.
4. Geben Sie unter **Live-Modus** Ihren vollständigen Namen und LIVE ein und drücken Sie dann **Live-Modus einschalten**. Die Änderung
   wird festgehalten. **Live-Modus ausschalten** wirkt sofort. Bis dahin erstellt jeder Plan nur einen Bericht im Probelauf und ändert nichts.

![Abwehr-Connectoren und Tresor](../../../tools/axoltek/tutorial/img/de/defence-connectors.png)

![Freigebende Personen und ihre Geräte](../../../tools/axoltek/tutorial/img/de/defence-approver-devices.png)

![Live-Modus](../../../tools/axoltek/tutorial/img/de/defence-live-mode.png)

Wenn eine Warnung zu einem festen Ablauf passt, erscheint ein **Eindämmungsplan**, benannt nach der Art der Warnung. Beide freigebenden Personen treten dem **Krisenraum** mit dem Code ihres eigenen Telefons bei. Die erste Person drückt an diesem Computer **Mit meinem Gerätecode freigeben**; danach sendet **Telefonlink an die zweite freigebende Person senden** einen einmaligen Link an das eigene Telefon der zweiten Person, die dort den Plan liest und mit ihrem eigenen Code bestätigt. Wenn zwei verschiedene Personen auf zwei verschiedenen Telefonen freigegeben haben, drücken Sie **Freigegebenen Plan ausführen**. **Was passiert ist** zeigt jeden Schritt und seine Prüfung, und **Rückgängigmachen vorbereiten** erstellt einen neuen Plan, der wieder zwei Freigaben braucht. Die KI gibt nie frei und führt nie selbst einen Schritt aus.

![Krisenraum](../../../tools/axoltek/tutorial/img/de/defence-war-room.png)

![Was passiert ist](../../../tools/axoltek/tutorial/img/de/defence-timeline.png)

**Zwei Dinge heißen „Krisenraum“.** Die Karte **Krisenraum** unter **Eindämmungsplan** (oben) ist
das Treffen selbst: Beide freigebenden Personen treten mit dem Code von ihrem eigenen Telefon bei, und solange es
offen ist, kann ein Plan laufen. Die Karte **Krisenraum** weiter unten in der **Abwehrkonsole** ist der
**Live-Krisenraum**: der gemeinsame Bildschirm für einen Vorfall, auf dem Sie die Karten lesen, sich besprechen und
entscheiden. Sie nutzen beides: dem Treffen beitreten, dann im Live-Krisenraum entscheiden.

**Drei Schaltflächen senden etwas an ein Telefon, und jede hat genau eine Aufgabe.**

* **Ein Gerät registrieren** (Freigebende Personen und ihre Geräte) sendet einmalig den Registrierungslink einer Person, um ihr
  Telefon zu koppeln.
* **Die zweite freigebende Person per Telefon einladen** / **Telefonlink an die zweite freigebende Person senden** (das Treffen und der Plan) laden die zweite Person ein,
  beizutreten und diesen Plan zu bestätigen.
* **Krisenraum-Link an ein Telefon senden** (Live-Krisenraum) lässt die zweite Person den Live-Krisenraum auf ihrem Telefon oder
  Tablet sehen und nutzen. Der Link funktioniert nur auf ihrem eigenen registrierten Telefon, nur im selben Netzwerk,
  und endet, wenn der Krisenraum geschlossen wird.

**So nutzen Sie den Live-Krisenraum.**

1. Öffnen Sie den Reiter **Abwehrkonsole**. Lassen Sie in **Krisenraum** die Auswahl **Offen**
   stehen und geben Sie Ihren vollständigen Namen ein.
2. Drücken Sie auf den Vorfall. Die Schublade öffnet sich mit allen Karten dieses Vorfalls.
3. Lesen Sie die Karte von oben. Die Uhrzeile zählt die Minuten seit der ersten Warnung **aufwärts** und erinnert
   daran, dass Angreifer oft innerhalb von etwa 29 Minuten weiterziehen. Sie ist eine Erinnerung, kein Zeitschalter:
   Wenn die Zeit um ist, passiert nichts von selbst. Eine zweite Zeile sagt, wie lange das Treffen ohne Aktivität
   offen bleibt.
4. Lesen Sie **Was passiert**, **Mit Alltagsworten**, **Was Zustimmen bewirkt**,
   **Risiko, wenn wir jetzt handeln**, **Risiko, wenn wir warten** und **Lässt es sich rückgängig machen?**.
5. Um die zweite freigebende Person dazuzuholen, wählen Sie sie unter **Krisenraum-Link an ein Telefon senden** aus und drücken
   Sie die Schaltfläche.
6. Jede Person drückt auf ihrem eigenen Gerät **Zustimmen** oder **Ablehnen**, mit dem Code aus ihrer
   eigenen Authenticator-App. Nach dem ersten **Zustimmen** zeigt die Karte, dass eine zweite Person gebraucht
   wird, und die anderen freigebenden Personen bekommen eine kurze Nachricht (ohne Link, ohne Einzelheiten). Nichts
   läuft, bevor eine zweite, andere Person auf einem zweiten, anderen Gerät zugestimmt hat. **Ablehnen**
   stoppt den Plan und ändert nichts.
7. Wenn alles erledigt ist, geben Sie Ihren vollständigen Namen ein, setzen Sie das Häkchen und drücken Sie
   **Krisenraum schließen**. Die Telefonlinks funktionieren dann nicht mehr; die Aufzeichnung bleibt erhalten.

![Krisenraum: eine Karte in einfacher Sprache](../../../tools/axoltek/tutorial/img/de/warroom-card.png)

![Die Uhrzeile oben auf der Karte](../../../tools/axoltek/tutorial/img/de/warroom-countdown.png)

![Mit Alltagsworten](../../../tools/axoltek/tutorial/img/de/warroom-analogy.png)

![Krisenraum in Telefonbreite](../../../tools/axoltek/tutorial/img/de/warroom-phone.png)

**Die Arten von Karten.**

* **Ein Schutzschritt wird vorgeschlagen**: eine Karte mit **Zustimmen** und **Ablehnen**. Sie braucht zwei Personen.
* **Zur Prüfung durch eine Person** (Rat): Eine Prüfung hat etwas gefunden, das kein automatischer Schritt anfassen sollte,
  zum Beispiel ein Netzwerk-Tor, das verstummt ist. Die Karte zeigt **Was jetzt passiert** und
  worauf Sie schauen sollten; es gibt nichts freizugeben.
* **Achtet auf ein zweites Zeichen**: Bisher hat es nur eine Quelle gesehen. Axoltek beobachtet weiter und schlägt erst dann
  einen Schritt vor, wenn eine zweite, unabhängige Quelle zustimmt.
* **Von der lokalen KI umformuliert**: Der KI-Helfer hat die Karte in einfachere Worte gefasst. Fakten, Schritte und Ziele sind
  dieselben wie auf der ursprünglichen Karte; **Was hat die KI gesehen?** zeigt genau, was die KI bekommen hat.
* „Die Aufzeichnung des Krisenraums wurde außerhalb von Axoltek verändert. Aktualisierungen sind angehalten. Freigaben werden weiterhin getrennt geprüft.“ Die Aufzeichnung dieses Vorfalls passt nicht mehr zu ihrem Siegel (wie ein
  aufgerissenes Siegel auf einem Umschlag). Schließen Sie den Krisenraum und bitten Sie die Person, die diesen
  Computer betreut, zu prüfen, was sich geändert hat.

**Warnprüfungen.** Die Karte **Warnprüfungen** zeigt neun Prüfungen mit ihren verständlichen Namen, zum
Beispiel „Kopierte Anmeldung doppelt benutzt“ oder „Nicht freigegebene Fernsteuerungsprogramme“, und wie viele Befunde jede in den letzten 24 Stunden
hatte. Drücken Sie nach dem Import von Protokollen auf **Jetzt prüfen**. Unter **Empfindlichkeit**
können Sie Schwellenwerte ändern, die Fernsteuerungsprogramme ankreuzen, die Ihr Team wirklich nutzt (diese werden
nicht gemeldet), festlegen, ab wann alte Verbindungsgeheimnisse gemeldet werden, und Ihre eigene Liste riskanter
Treiber importieren. Geben Sie Ihren vollständigen Namen ein, bestätigen Sie und drücken Sie **Prüfeinstellungen speichern**.
Die Prüfungen suchen bekannte Muster in den Aufzeichnungen, die Sie ihnen gegeben haben: Sie können Angriffe
übersehen und Fehlalarme auslösen, wie ein Rauchmelder, der nicht jedes Feuer riecht und manchmal beim Toasten
anschlägt.

**Eigener Sicherheitscheck von Axoltek.** Axoltek kann selbst ein Ziel sein, wie das Schloss eines Tresors. Die Karte
**Eigener Sicherheitscheck von Axoltek** prüft, wie Axoltek auf diesem Computer eingerichtet ist: wem die Steuerfläche und der
Modellserver antworten, den Speicher für Verbindungsgeheimnisse, wie alt gespeicherte Geheimnisse sind und ob zwei
freigebende Personen und eine Vertretung bereit sind. Jede Zeile zeigt **In Ordnung** (OK),
**Bitte prüfen**, **Fehler** oder **Nicht geprüft**, mit dem, was
zu tun ist. Drücken Sie nach einer Änderung auf **Erneut prüfen**.

**KI-Helfer.** Die Karte **KI-Helfer** zeigt, welches lokale Modell zu diesem Computer passt (zum Beispiel
„ein Alltags-Computer (kleine KI-Modelle)“) und zu Ihrer KI-Richtlinie, und warum. Setzen Sie das Häkchen bei **Den KI-Helfer im Krisenraum verwenden**, wählen
Sie **Karten in einfacheren Worten umformulieren** und **Fragen beantworten**, geben Sie Ihren vollständigen Namen ein und drücken Sie
**Einstellungen des KI-Helfers speichern**. Der KI-Helfer läuft auf diesem Computer, erklärt und antwortet und gibt nie etwas frei und führt
nie etwas aus. Eine Antwort kann falsch sein: Sie ist gekennzeichnet, und Sie entscheiden. Enthält eine Antwort
einen Link, eine E-Mail-Adresse, eine Bitte um einen Code oder ein Passwort oder Text, der wie eine Anweisung
aussieht, zeigt Axoltek stattdessen die reinen Fakten. Ohne installiertes Modell behalten die Karten ihren
eingebauten Text.

![KI-Helfer](../../../tools/axoltek/tutorial/img/de/warroom-ai-helper.png)

**Wenn etwas nicht funktioniert.**

* *Der Telefonlink öffnet sich nicht*: Das Telefon muss im selben Netzwerk sein und das registrierte Telefon dieser
  Person sein. Links enden auch, wenn der Krisenraum geschlossen wird, die Person entfernt wird oder sie ablaufen.
  Senden Sie einen neuen Link.
* *Zustimmen wird abgelehnt*: Der Code aus der Authenticator-App ist vielleicht alt (warten Sie auf den nächsten),
  oder Sie sind dieselbe Person oder nutzen dasselbe Gerät wie bei der ersten Zustimmung. Eine zweite, andere Person
  auf einem anderen Gerät muss zustimmen.
* *Die Karte zeigt lange „Achtet auf ein zweites Zeichen“*: Nur eine Quelle hat es gesehen. Importieren Sie weitere Protokolle
  oder warten Sie auf eine zweite Warnung; wenn Sie sicher sind, können Sie auch selbst außerhalb von Axoltek
  handeln.
* *Der KI-Helfer meldet, dass kein Modell verfügbar ist*: Installieren Sie das vorgeschlagene Modell über die Karte
  **KI-Helfer**, oder arbeiten Sie ohne es weiter; alles funktioniert mit dem eingebauten Text.
* *Die Sicherheitsprüfung zeigt ein Problem*: Folgen Sie der Zeile darunter und drücken Sie dann
  **Erneut prüfen**.

**Protokolle importieren.** Wählen Sie unter **Protokolle importieren** eine Protokolldatei, die aus einer
Firewall, einem Webserver, Windows oder einem Cloud-Dienst exportiert wurde, lassen Sie **Automatisch erkennen**
stehen oder wählen Sie ihre Art und drücken Sie **Importieren**. Dateien bis 64 MB werden nur von den festen
Lesern von Axoltek gelesen: Nichts darin wird ausgeführt oder einer KI als Anweisung übergeben, und eine Datei, die
kein erkanntes Protokoll ist, wird abgelehnt. Der Überwachungsmodus und der nächste Lauf werten das Importierte aus.

![Protokolle importieren](../../../tools/axoltek/tutorial/img/de/defence-log-import.png)

**Schlüssel für den Korrekturkatalog.** Bevor Axoltek auf diesem Computer eine Korrektur ausführt, erstellen Sie
als Eigentümer Ihren eigenen Schlüssel und signieren die Liste der Korrekturen, die verwendet werden dürfen. Bis dahin
meldet die Karte **Schlüssel für den Korrekturkatalog**, dass sie auf Ihre Schlüsselzeremonie wartet, und Korrekturen
bleiben Pläne, Exporte und Tickets. Klicken Sie auf **Schritt 1: Liste der Korrekturen lesen** und lesen Sie jede
Korrektur mit Befehl, Prüfung vorher und nachher und Rückgängig-Schritt. Geben Sie dann Ihren vollständigen Namen
ein, tippen Sie zweimal eine Passphrase mit mindestens 12 Zeichen, bestätigen Sie, dass Sie die Liste gelesen haben,
und klicken Sie auf **Schlüssel erstellen und Liste signieren**. Die Karte zeigt dann den Fingerabdruck Ihres
Schlüssels. Bewahren Sie die Passphrase sicher auf, zum Beispiel in einem Passwortmanager: Axoltek speichert sie
nicht. Ändert sich die Liste später, lesen Sie sie erneut und signieren Sie sie erneut. **Schlüssel zurückziehen**
stoppt sofort jede Korrektur.

![Die Karte Schlüssel für den Korrekturkatalog](../../../tools/axoltek/tutorial/img/de/defence-ceremony.png)

**Ausgeführte Korrekturen.** Eine Korrektur aus Ihrer signierten Liste läuft nur auf diesem Computer, nur nach
Freigabe unter **Braucht Ihr OK** und nur, wenn Sie auf **Freigegebene Schritte jetzt ausführen** klicken.
**Ausgeführte Korrekturen** zeigt dann die Prüfung vorher, die Korrektur, die Prüfung nachher und, falls etwas schiefging,
das Rückgängigmachen, jeweils mit Ergebnis, wer freigegeben hat und ob die erneute Prüfung das Problem als behoben
erkannt hat. **Diese Korrektur rückgängig machen** macht selbst nichts rückgängig: Es entsteht eine neue Karte, die
wie die Korrektur selbst freigegeben werden muss.

![Ausgeführte Korrekturen](../../../tools/axoltek/tutorial/img/de/defence-exec.png)

**Reaktionsentwürfe.** Wenn zwei getrennte Warnungen auf dasselbe Gerät zeigen, entwirft Axoltek ein
Reaktionspaket für die zuständigen Personen: eine Anleitung zur Eindämmung, ein Paket für Ermittler und die Fristen
für die Meldung eines Vorfalls. Es wird erst freigegeben, wenn zwei verschiedene Personen unter **Braucht Ihr OK**
zustimmen. Axoltek trennt ein Gerät nie selbst vom Netz.

![Reaktionsentwürfe](../../../tools/axoltek/tutorial/img/de/defence-response.png)

**Köder.** Axoltek kann Köder vorschlagen, etwa eine falsche Datei oder ein falsches Konto, in der Nähe der Wege,
die ein Angreifer am ehesten nehmen würde. Ein Köder wird erst freigegeben, wenn zwei Personen zustimmen, und eine
Person platziert ihn: Klicken Sie danach auf **Ich habe ihn platziert**. Jeder Köder hat ein Enddatum, und
**Entfernen** nimmt ihn von der Liste.

![Köder](../../../tools/axoltek/tutorial/img/de/defence-decoys.png)

**Nachweisen, dass Erkennungen anschlagen.** **Beispielangriffe durchspielen** spielt einige erfundene Angriffe in
der App durch die Erkennungsregeln von Axoltek und zeigt für jede Angriffsphase, welche erkannt, teilweise erkannt
oder verpasst wurden. Dabei wird nichts über das Netzwerk gesendet.

![Nachweisen, dass Erkennungen anschlagen](../../../tools/axoltek/tutorial/img/de/defence-replay.png)

**Sicherheitsbox für Skripte.** Die KI-Hilfe ist standardmäßig aus. Wenn Sie sie einschalten, laufen Skripte, die
die KI zum Prüfen schreibt, nur, solange Sie die App benutzen. In dieser Version kann Axoltek KI-geschriebene Skripte
nicht in einer vom Betriebssystem durchgesetzten Box einschließen; sie laufen daher immer nur, solange Sie die App
benutzen. **Sicherheitsbox prüfen** zeigt, welche dieser Grenzen dieser Computer durchsetzen kann; derzeit lautet die
Antwort „Hier nicht verfügbar“, und an diesem Computer wird nichts geändert. **KI-Prüfskripte laufen lassen, wenn ich
nicht da bin** lässt sich erst nach einer bestandenen Prüfung ankreuzen und bleibt in dieser Version daher aus.

![Sicherheitsbox für Skripte](../../../tools/axoltek/tutorial/img/de/defence-sandbox.png)

Der Bericht zeigt außerdem den geschlossenen Kreislauf: was gefunden, freigegeben, erledigt, erneut geprüft wurde
und was noch offen ist, die Reaktionspakete, die Köder, die erkannten Beispielangriffe und den Zustand dieser
Schutzmaßnahmen. Jede Fassung des Berichts zeigt nur Zahlen, ohne Gerätenamen oder Adressen.

Der Bericht zeigt außerdem die wahrscheinlichen nächsten Schritte eines Angreifers (als Vorhersagen), die
Abdeckung jeder Angriffsphase, wie schnell die Abwehr reagiert hat und was die Überwachung bemerkt hat. Die
Fassungen für Vorstand, Versicherer und Aufsicht nennen zu jedem Weg nur die Angriffsphasen, ohne Gerätenamen oder
Adressen.

**Live-Eindämmung: was Sie erwarten können und wo die Grenzen liegen.** Ein Eindämmungsplan erscheint nur, wenn zwei verschiedene Erkennungssysteme aus der Detektorliste des Umfangs innerhalb von 24 Stunden signierte Warnungen derselben bekannten Art zum selben Konto, zur selben Adresse oder zum selben Gerät senden, oder wenn ein Beobachtungsdurchlauf der adaptiven Abwehr zwei unabhängige Signale findet. Eine Person gibt an diesem Computer mit dem Code ihres eigenen registrierten Telefons frei. Danach zeigt der Plan "Wartet auf die zweite freigebende Person", bis eine zweite, andere Person auf ihrem eigenen Telefon im selben Netzwerk freigibt. Nach fünf falschen Codes werden die Codes dieser Person 15 Minuten lang gesperrt; nach zehn entsperrt nur ein richtiger Code auf ihrem eigenen Telefon. Das Entfernen eines Anmeldenamens fragt zuerst nach, und der entfernte Name zählt 30 Tage lang weiter. Ablauf und Entfernen von Sperren sowie die Beobachtung von Gegenzügen laufen nur, solange der Warndienst auf diesem Computer läuft. Der Tresor für die Geheimnisse der Connectoren funktioniert nur unter Windows. Wird eine Geräteisolierung nicht rechtzeitig bestätigt, wird nichts von selbst rückgängig gemacht, und ein neuer Plan mit der Netzwerk-Ausweichlösung kann freigegeben werden.

Grenzen, die Sie kennen sollten: Zwei freigebende Personen, die sich absprechen, können alles im Umfang freigeben; wer das entsperrte Telefon einer freigebenden Person hält, kann als diese Person freigeben; ein Schritt, der bereits an einen entfernten Dienst gesendet wurde, wird dort auch nach STOP beendet; Änderungen am Auftragsordner durch denselben Windows-Benutzer werden erkannt, nicht verhindert; und die Beobachtung sieht nur, was jeder Connector lesen darf.

<!-- section: reports -->
## Schritt 5: Ihre Berichte öffnen

Wenn der Lauf beendet ist, öffnen Sie die Karte **04 · Ergebnisse & Executive-Hub**. Beginnen Sie
mit **Interaktives HTML-Dashboard** und **Maßnahmenplan (Stufe 1 & 2)**. Die Seite
[Ihre Berichte lesen](reports.md) erklärt jeden Bericht.

![Die Karte Ergebnisse nach einem Lauf](../../../tools/axoltek/tutorial/img/de/deliverables-card.png)

<!-- section: patch -->
## Die Updates dieses Computers prüfen

Die Karte **Patch- und Update-Status** prüft, wie aktuell der Computer ist, den Sie gerade verwenden.
Drücken Sie **Meinen Patch-Status jetzt prüfen**. Es wird nur gelesen; nichts wird installiert oder
geändert. Alles, was veraltet ist, wird Ihrem Bericht hinzugefügt.

<!-- section: run-again -->
## Beheben, dann erneut prüfen

1. Öffnen Sie den **Maßnahmenplan**. Er listet die Korrekturen nach Priorität auf, mit leicht
   verständlichen Schritten.
2. Führen Sie die Korrekturen durch oder bitten Sie Ihren IT-Dienstleister darum.
3. Drücken Sie erneut **Sicherheitsbewertung starten**.
4. Öffnen Sie **Baseline-Diff & Validierung**. Dort sehen Sie, wie Sie den neuen Lauf mit dem
   vorherigen vergleichen.

<!-- section: stop -->
## Wenn Sie fertig sind

Schließen Sie den Browser-Tab. Ihre Ergebnisse bleiben im Auftragsordner auf Ihrem Computer, bis
Sie sie löschen. Halten Sie diesen Ordner privat: Er beschreibt Ihr Netzwerk.
