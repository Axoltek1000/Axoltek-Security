<!-- translation: lang=de source=plugins/cloud-assessment/skills/external-exposure-and-ddos-resilience/SKILL.md source-sha256=e0786a7d1de3 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Externe Angriffsfläche und DDoS-Resilienz

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

Was zum Internet zeigt, sieht ein Angreifer zuerst. Dieser Skill erfasst die eigene externe Angriffsfläche der Organisation ohne Eingriff und bewertet dann, ob ihr Rand eine volumetrische Flut oder eine Flut auf Anwendungsebene *überstehen* würde — ausschließlich über eine Prüfung von Architektur und Konfiguration, nicht durch Erzeugen von Last.

**Voraussetzungen:** Die Umfangsprüfung ist bestanden, Domains/IP-Bereiche/Dienste im Umfang stehen in `engagement/scope.md`, und Sie arbeiten nach dem `safety-ruleset`. Passive Aufklärung und rein lesende Prüfung von Konfiguration/Architektur sind Tier 1 (autonom). Jede aktive Abfrage über die passive Aufklärung hinaus (Portscan, Abfrage von Diensten) ist Tier 2 (menschliche Genehmigung) und muss die Testrichtlinien des Anbieters beachten. **DDoS-Resilienz wird AUSSCHLIESSLICH durch Prüfung von Design und Konfiguration bewertet.** Einen Denial-of-Service-Angriff zu starten oder zu simulieren, Lasttests bis zum Ausfall oder jede echte Stress-/Flutprüfung gegen die Umgebung ist in jedem Tier verboten — ohne Ausnahme.

## Die externe Angriffsfläche erfassen (ohne Eingriff)

1. **Zuerst passive Erkennung.** OSINT, Certificate-Transparency-Protokolle, passives DNS, WHOIS und öffentliche Suche, um Domains, Subdomains und Hosts zu ermitteln — so kommen vergessene und Schatten-Assets ans Licht, ohne sie zu berühren.
2. **Offene Dienste.** Erfassen Sie aus passiven Quellen und Registern die aus dem Internet erreichbaren Dienste, Ports und Verwaltungsschnittstellen, die nicht öffentlich sein sollten. Ein aktiver Port-/Dienstscan zur Bestätigung ist Tier 2 — holen Sie die Genehmigung ein und beachten Sie die Testregeln von AWS/Azure/GCP (manche Scans erfordern eine vorherige Benachrichtigung des Anbieters).
3. **Lage von TLS/DNS/E-Mail.** TLS-Versionen, Cipher und Zertifikatshygiene; DNSSEC; und E-Mail-Authentifizierung — Ausrichtung und Richtlinie von SPF, DKIM und DMARC.

## DDoS-Resilienz bewerten (Architekturprüfung, kein Angriff)

Prüfen Sie das *Design*, belegt durch Konfiguration und Dokumentation:

- **Abfangen vor dem Ursprung.** Vorhandensein und Abdeckung eines CDN / WAF / verwalteten DDoS-Schutzdienstes (z. B. cloudnativer DDoS-Schutz, Scrubbing-Anbieter) vor den Ursprungsservern; Anycast-Verteilung.
- **Schutz des Ursprungs.** Verbergen des Ursprungs (Ursprungsserver nicht direkt auflösbar/routbar), IP-Positivliste (Allowlist) nur für CDN/Scrubber, und ob direkte Wege zum Ursprung durchsickern.
- **Elastizität und Reserven.** Richtlinien für automatische Skalierung, Kapazitätsreserven sowie Ratenbegrenzung und Verbindungsgrenzen auf Ebene 7.
- **Prozess.** Runbooks für Vorfälle, SLAs und Eskalationswege der Anbieter sowie getestetes Failover — Resilienz bedeutet Reagieren/Wiederherstellen, nicht nur Vorbeugen.

## Abwehr von Bots und auf Anwendungsebene bewerten

Abdeckung der WAF-Regeln, Ratenbegrenzung von Anfragen sowie Abwehr von Credential Stuffing und Scraping; Einsatz von CAPTCHA / JS-Challenges. Vermerken Sie vorhandene Kontrollen als ausgleichende Faktoren: Perimeter-Firewalls und ein Zero-Trust-Zugangsbroker (z. B. Zscaler) vor internen Anwendungen verringern die direkte Angriffsfläche und sollten angerechnet werden, wo sie wirklich greifen.

## Befunde erfassen

Schreiben Sie jeden Befund nach `engagement/findings/` im Schema von `risk-scoring`: was, wo (maskiertes Asset/maskierte Domain), Nachweis (passive Quelle oder Verweis auf Konfiguration/Architektur, niemals Angriffsausgabe), geschäftliche Auswirkung, Behebung und Bezüge zu Rahmenwerken — NZISM; CIS Controls v8 12 (Network Infrastructure Management) und 13 (Network Monitoring and Defense); NIST CSF 2.0 Protect/Detect/Respond/Recover (Resilienz); NZ PSR. Entfernen Sie Duplikate nach Grundursache und markieren Sie ungeprüfte Punkte als `candidate` (plausibel).

## Schutzregeln

- Keine Lasttests bis zum Ausfall, kein echter DoS/Stress/Flut, keine Botnet- oder Amplification-Simulation — niemals (verboten). Aussagen zur Resilienz stammen aus Design und Konfiguration.
- Standardmäßig passiv bleiben; jede aktive Abfrage ist Tier 2 und an die Pentest-Richtlinie des Anbieters gebunden, mit Benachrichtigung, wo erforderlich.
- Senden Sie niemals Formulare, Anmeldedaten oder Daten an entdeckte Endpunkte. Protokollieren Sie aktive Schritte in `activity-log.md`.
- Kombinieren Sie mit `cloud-posture-review` für die Angriffsfläche der Steuerungsebene, übernehmen Sie das Inventar aus `asset-discovery`, bewerten Sie über `risk-scoring` und berichten Sie an `engagement-orchestrator`.

## Mit Axoltek ausführen

Axoltek automatisiert Teile der Erfassung der Angriffsfläche. **DDoS- und Bot-Resilienz ist nur Methodik, ohne eingebaute Automatisierung**: Axoltek erzeugt nie Last und hat keine Stress- oder Flutfunktion.

**1. Zuerst das Eigentum nachweisen.** Axoltek weigert sich, eine öffentliche Internetadresse oder Domain anzufassen, in jedem Tier, bis der Operator nachweist, dass sie ihm gehört. Der Nachweis ist ein DNS-TXT-Eintrag `axoltek-verify=<token>` (oder eine Datei `/.well-known/axoltek-verify.txt` auf einem Host) und bleibt 30 Tage gültig. Diese Sperre verhindert, dass das Werkzeug gegen die Systeme anderer verwendet wird: Schlagen Sie niemals einen Weg darum herum vor.

- GUI: **Abwehr KI-gestützter Angreifer** (`aad.title`, Hilfe-ID `aad`) → **Eigentumsnachweis (öffentliche Ziele)** (`aad.own_title`, Hilfe-ID `aad.ownership`). Klicken Sie auf **Token erstellen (falls fehlend)** (`aad.own_new_token`), veröffentlichen Sie den TXT-Eintrag und klicken Sie dann auf **DNS-TXT jetzt prüfen** (`aad.own_verify`).
- CLI, aus dem Ordner `tools`: `python -m axoltek.ownership.verify new-token --scope <engagement>/scope.json`, dann `python -m axoltek.ownership.verify verify --scope <engagement>/scope.json` und `python -m axoltek.ownership.verify check --scope <engagement>/scope.json --target <host or address>`, um zu sehen, ob ein bestimmtes Ziel erlaubt ist.
- Ausgabe: `ownership/ownership-verification.json` im Auftragsordner.

**2. Was automatisch läuft.**

- *Lage von E-Mail und DNS* (SPF, DMARC, DKIM mit gängigen Selektoren, MTA-STS, DNSSEC) für die Domains in `inScopeDomains`, in Tier 1. Details und Lücken siehe `email-and-domain-security`.
- *Aus dem Internet offene Cloud-Firewallregeln* (AWS-Sicherheitsgruppen und Azure-NSGs, die `0.0.0.0/0` auf Verwaltungs- oder Datenbankports erlauben) stammen aus den rein lesenden Cloud-Sammlern, in Tier 2. Siehe `cloud-control-plane-collection`.
- *Port- und Diensterkennung* öffentlicher Ziele im Umfang ist Teil des normalen Bewertungslaufs, sobald das Eigentum nachgewiesen ist. Axoltek erlaubt dies für eigene Ziele in Tier 1, aber dieser Skill behält die strengere Regel oben bei: Holen Sie die ausdrückliche Zustimmung einer Person ein, bevor Sie einen Scan auf öffentliche Adressen richten, und befolgen Sie die Testrichtlinie des Cloud-Anbieters.

**3. Was nicht automatisiert ist.** Die Erkennung vergessener Portale über Certificate Transparency existiert nur als abgesicherte Bibliotheksfunktion ohne eingebauten Netzwerk-Client und ohne GUI- oder CLI-Einstieg; sie ist in `cloud-control-plane-collection` beschrieben. Passives DNS, WHOIS, OSINT, die Prüfung der TLS-Cipher am Rand, die Prüfung von WAF und Bot-Management sowie die gesamte DDoS-Architekturprüfung bleiben manuell, wie in den Abschnitten oben beschrieben.

**Tier.** Eigentumsnachweis und passive Prüfung: Tier 1. Cloud-Erfassung: Tier 2 (mit Anmeldung). Aktive Abfragen über den normalen Scan eigener Ziele hinaus: Tier 2, von einer Person genehmigt. Jeder Last- oder Fluttest: verboten.

**GUI-Weg für den Lauf.** **01 · Geltungsbereich & Auftrag** (`gui.card_scope`, Hilfe-ID `scope`) → **02 · Ausführungsstufe & Governance** (`gui.card_tier`, Hilfe-ID `tier`) → **Sicherheitsbewertung starten** (`gui.btn_run`) → Ergebnisse in **04 · Ergebnisse & Executive-Hub** (`gui.card_deliverables`, Hilfe-ID `deliverables`).

**CLI für den Lauf.** Aus dem Ordner `tools`: `./easy-run.ps1 -Tier 1` (mit `-ScanProfile Quick` für einen leichteren ersten Durchgang), dann `./build-report.ps1 -EngagementDir <engagement>`, um den Bericht neu zu erstellen.

**Wo die Ergebnisse landen.** `ownership/ownership-verification.json`, `assets/inventory.json` (erkannte Hosts und Ports), `assets/email-domain-posture.json`, `findings/` (eine Markdown-Datei pro Befund) und `report/posture-report.html`.

**So prüfen Sie das Ergebnis.** `python -m axoltek.ownership.verify status --scope <engagement>/scope.json` listet jeden Nachweis als `VALID` oder `INVALID/EXPIRED`. Ein öffentliches Ziel ohne gültigen Nachweis wird von der Scan-Sperre abgelehnt (die Ablehnung erscheint im Laufprotokoll). Ein abgelehntes Ziel wurde nicht bewertet: Melden Sie es niemals als „sauber“. Erfassen Sie die Nachweise der DDoS-Prüfung (Architekturdiagramme, Anbietereinstellungen, Runbooks) selbst unter `engagement/findings/`.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `aad.title` | AI-Adversary Defence | Abwehr KI-gestützter Angreifer |
| `help.aad.title` | AI-Adversary Defence | Abwehr KI-gestützter Angreifer |
| `aad.own_title` | Ownership verification (public targets) | Eigentumsnachweis (öffentliche Ziele) |
| `help.aad.ownership.title` | Ownership verification | Eigentumsnachweis |
| `aad.own_new_token` | Create token (if missing) | Token erstellen (falls fehlend) |
| `aad.own_verify` | Check DNS TXT now | DNS-TXT jetzt prüfen |
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Geltungsbereich & Auftrag |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Geltungsbereich & Auftrag |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Ausführungsstufe & Governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Ausführungsstufe |
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
<!-- labels:end -->
