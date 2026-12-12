<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> **Hinweis:** Dies ist eine maschinell unterstützte Zusammenfassung, keine vollständige Übersetzung. Maßgeblich ist
> die [englische `SECURITY.md`](../../../SECURITY.md). Korrekturen von Muttersprachlerinnen und Muttersprachlern
> sind sehr willkommen: [So helfen Sie mit](../TRANSLATING.md).

# Sicherheit: Schwachstellen melden (Zusammenfassung)

Wenn Sie in Axoltek ein Sicherheitsproblem finden (zum Beispiel eine Umgehung der Geltungsbereichsprüfung, eine
Schwäche bei der Anmeldung in der lokalen Oberfläche oder im Alarmdienst oder einen Weg, Freigaben zu umgehen),
melden Sie es bitte **vertraulich**, niemals in einem öffentlichen Issue.

## So melden Sie

- **Bevorzugt:** GitHub Private Vulnerability Reporting in diesem Repository (Reiter „Security“ >
  „Report a vulnerability“).
- **E-Mail:** `security@axoltek.net`.
- Nennen Sie die betroffene Datei, Version oder Commit, Schritte zum Nachvollziehen und die Auswirkung. Wenn
  möglich, schlagen Sie eine Lösung vor.
- Senden Sie **keine** echten Auftragsdaten, Zugangsdaten oder Angaben, die Kunden erkennbar machen; verwenden Sie
  erfundene oder geschwärzte Beispiele.

## Wie es weitergeht (Ziele, keine Garantien)

| Schritt | Ziel |
|---|---|
| Eingang Ihrer Meldung bestätigen | innerhalb von 5 Werktagen |
| Einordnung und Schweregrad (CVSS v3.1) | innerhalb von 10 Werktagen |
| Korrektur oder Abhilfe veröffentlicht | innerhalb von 90 Tagen oder zu einem mit Ihnen vereinbarten Termin |
| Öffentlicher Hinweis | mit der Korrektur, über ein GitHub Security Advisory (GHSA); eine CVE wird bei Bedarf über die CNA von GitHub beantragt |

Wenn wir ein Ziel verfehlen, sagen wir es Ihnen. Wir nennen Meldende im
Advisory, außer Sie möchten das nicht. Sicherheitskorrekturen gibt es für die neueste Version auf dem
Standard-Branch. Die Firmware des Geräts ist nicht Teil dieses Repositorys und nicht von dieser Richtlinie erfasst.

## Safe Harbour (Schutz für Forschung in gutem Glauben)

Wir werden keine rechtlichen Schritte gegen Sie einleiten oder unterstützen für Sicherheitsforschung in gutem
Glauben, die:

- an **Ihrer eigenen Installation** von Axoltek stattfindet (Ihr eigener Computer, Ihr Labor oder Ihr Gerät);
- dieser Richtlinie folgt und uns vor einer Veröffentlichung angemessen Zeit zur Behebung gibt;
- Verletzungen der Privatsphäre, Datenzerstörung und Dienstunterbrechungen vermeidet.

Wir können nur für dieses Projekt sprechen. **Wir können Sie nicht ermächtigen, Systeme zu testen, die anderen
gehören**, auch nicht die Axoltek-Installationen anderer Menschen, die Website axoltek.net, GitHub oder Dienste
Dritter. Dafür brauchen Sie die Erlaubnis der jeweiligen Eigentümer.

*Dies ist keine Rechtsberatung; maßgeblich ist die englische [`SECURITY.md`](../../../SECURITY.md).*
