<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> **Hinweis:** Dies ist eine maschinell unterstützte Zusammenfassung, keine vollständige Übersetzung. Maßgeblich ist
> die [englische `CONTRIBUTING.md`](../../../CONTRIBUTING.md). Lizenz-, CLA- und Markenbedingungen gelten nur in der
> englischen Fassung. Korrekturen von Muttersprachlerinnen und Muttersprachlern sind sehr willkommen:
> [So helfen Sie mit](../TRANSLATING.md).

# Mitwirken bei Axoltek (Zusammenfassung)

Beiträge sind willkommen. Weil Axoltek ein Sicherheitswerkzeug ist, muss jeder Beitrag die Sicherheitsregeln
einhalten, die automatisierten Tests bestehen und klar lizenziert sein.

## Wie Beiträge angenommen werden (durch Maintainer)

Das offizielle Repository wird von den Axoltek-Maintainern betreut. Wie Entscheidungen fallen, steht in
[`GOVERNANCE.md`](../../../GOVERNANCE.md).

- **Pull-Requests sind willkommen, zusammengeführt werden sie nur von Maintainern**, nach deren Ermessen.
  Maintainer können jeden Pull-Request ablehnen oder schließen und müssen das nicht begründen.
- **Große Änderungen zuerst besprechen.** Für eine neue Funktion, eine neue Abhängigkeit, eine Änderung an einer
  Sicherheitsfreigabe oder jede größere Änderung eröffnen Sie bitte zuerst ein Issue oder eine Diskussion. Kleine
  Korrekturen, Dokumentation und Übersetzungen können direkt als Pull-Request kommen.
- **Kein automatisches Zusammenführen.** Mitwirkende können weder Auto-Merge noch eine Merge-Queue auslösen. Jede
  Zusammenführung entscheidet ein Maintainer nach Prüfung und erfolgreicher CI.
- **Keine unbeaufsichtigte Automatisierung.** Automatisierte oder von Bots erzeugte Pull-Requests werden ohne
  Prüfung geschlossen. Dazu gehören Spiegel- oder Fork-Synchronisierungen, Massen-Refactorings, Abhängigkeits-Bots
  außer der projekteigenen Dependabot-Konfiguration und KI-Agenten, die unbeaufsichtigt Pull-Requests eröffnen.
  KI-gestützte Arbeit, die ein Mensch geprüft hat und unter eigenem Namen einreicht, ist in Ordnung.
- **Maintainer dürfen überarbeiten.** Angenommene Beiträge können bearbeitet, zusammengefasst oder neu committet
  werden. Ihre Urheberschaft bleibt über einen `Co-authored-by:`-Trailer erhalten.
- **Forks.** Sie dürfen das Repository unter der Apache License 2.0 forken (siehe [`LICENSE`](../../../LICENSE)). Wenn Sie
  eine geänderte Fassung verbreiten oder veröffentlichen, braucht sie einen eigenen Namen und muss die Markenmedien
  entfernen oder ersetzen ([`TRADEMARKS.md`](../../../TRADEMARKS.md)). Kein
  Fork, Spiegel oder Sync ist eine offizielle Quelle von Axoltek. Änderungen aus einem Fork kommen nur über einen
  normalen, geprüften Pull-Request zurück.

## Lizenzierung Ihres Beitrags: Apache-2.0, schlankes CLA und DCO-Sign-off

Axoltek steht unter der Apache License 2.0 (`Apache-2.0`, siehe [`LICENSE`](../../../LICENSE)): Alle dürfen es nutzen,
ändern und weitergeben, auch kommerziell. Bitte lesen Sie vorher [`DISCLAIMER.md`](../../../DISCLAIMER.md) (Projektstatus
und bekannte Einschränkungen). Für jeden Beitrag braucht es zwei Dinge:

1. **Contributor License Agreement (CLA), Version 2.0.** Lesen Sie [`CLA.md`](../../../CLA.md) (nur auf Englisch
   verbindlich); es ist kurz. Sie behalten das Urheberrecht an Ihrer Arbeit und räumen Axoltek eine weitreichende,
   dauerhafte Lizenz ein, einschließlich des Rechts, Unterlizenzen zu vergeben und den Beitrag in künftigen Versionen
   unter anderen Bedingungen zu veröffentlichen. Was unter Apache-2.0 veröffentlicht wurde, bleibt unter Apache-2.0
   verfügbar. Sie nehmen das CLA an, indem Sie das CLA-Kästchen in der Pull-Request-Vorlage ankreuzen. Ohne CLA kann
   nichts zusammengeführt werden.
2. **Developer Certificate of Origin (DCO).** Jeder Commit braucht eine Zeile `Signed-off-by:`. Damit bestätigen
   Sie, dass Sie die Änderung geschrieben haben oder sie unter der Projektlizenz einreichen dürfen:

   ```
   git commit -s -m "Fix scope guard edge case"
   ```

   Verwenden Sie einen Namen und eine E-Mail-Adresse, die öffentlich sein dürfen.

Fremdmaterial nur, wenn dessen Lizenz es erlaubt und es in
[`THIRD-PARTY-NOTICES.md`](../../../THIRD-PARTY-NOTICES.md) eingetragen wird. Kopieren Sie nie Text aus Normen
oder Standards. KI-gestützte Beiträge sind willkommen, wenn Sie jede Zeile geprüft und verstanden haben; geben Sie
im Pull-Request an, dass KI-Werkzeuge verwendet wurden.

## Sicherheitsregeln (Überblick)

- KI darf nie einen Geltungsbereich erteilen, erweitern oder fälschen; das tun nur Menschen.
- Korrekturen werden nie automatisch angewendet. Die einzige automatische Reaktion ist die dokumentierte,
  eng begrenzte Köder-Reaktion; sie darf nicht erweitert werden.
- Hypothesen und KI-Schlüsse bleiben von deterministischen Nachweisen getrennt.
- Keine Telemetrie an das Projekt; Daten verlassen den Computer nur über dokumentierte, freiwillig eingeschaltete
  Kanäle.
- Strikte Content Security Policy: keine externen Skript-CDNs oder Web-Schriftdienste.
- Keine übertriebenen Compliance-Aussagen: Schreiben Sie „Zuordnung“, „Nachweis“, „Vorbereitung“, nie, dass ein
  Bericht oder das Werkzeug jemanden eine Norm erfüllen lässt.

Die vollständigen Regeln, den Pull-Request-Ablauf und die Hinweise für Übersetzungen finden Sie in der maßgeblichen
englischen [`CONTRIBUTING.md`](../../../CONTRIBUTING.md). Verhaltenskodex:
[`CODE_OF_CONDUCT.md`](../../../CODE_OF_CONDUCT.md).
