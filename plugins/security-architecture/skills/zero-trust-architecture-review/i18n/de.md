<!-- translation: lang=de source=plugins/security-architecture/skills/zero-trust-architecture-review/SKILL.md source-sha256=60d6c23a98e3 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Prüfung der Zero-Trust-Architektur (Zero Trust Architecture Review)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Zero Trust ersetzt implizites Netzwerkvertrauen durch fortlaufende Prüfung bei jeder Anfrage. Diese Prüfung bildet die tatsächliche Architektur der Behörde auf die Zero-Trust-Säulen ab, vergibt für jede eine Reifestufe und zeigt, wo breites oder implizites Vertrauen einem Angreifer, der einmal drin ist, noch freie Bewegung erlaubt. Es ist eine Architekturbewertung, kein Kontrollinventar – entscheidend ist die Abdeckung.

**Voraussetzungen:** Die Scope-Prüfung ist bestanden, Architektur und Dokumentation im Scope stehen in `engagement/scope.md`, und Sie arbeiten nach `safety-ruleset` (Design- und Konfigurationsprüfung ist Stufe 1 / Tier 1; jeder Live-Test läuft unter seinem eigenen Skill).

## Kontrollen den Säulen zuordnen

Bewerten Sie jede Säule des CISA ZTMM v2 – Identität, Geräte, Netzwerke, Anwendungen & Workloads, Daten – sowie die übergreifenden Fähigkeiten Sichtbarkeit & Analyse, Automatisierung & Orchestrierung und Governance. Übernehmen Sie die zugrunde liegenden Nachweise aus `active-directory-review`, `entra-m365-review`, `internal-network-pentest` und `cloud-posture-review`, statt sie neu herzuleiten.

- **Rechnen Sie ausgleichende Kontrollen ehrlich an.** Die Behörde betreibt bereits Firewalls und einen Zscaler-Zero-Trust-Zugangsbroker. Rechnen Sie diese dort an, wo sie den Zugriff wirklich pro Anfrage durchsetzen – bewerten Sie aber die tatsächliche Abdeckung (welche Benutzer, Anwendungen und Standorte dahinter liegen), statt anzunehmen, das Werkzeug sei gleichbedeutend mit vollständigem Zero Trust.

## Lücken durch implizites Vertrauen finden

- Flache interne Netzwerke, in denen das Erreichen eines Segments Vertrauen in dieses Segment bedeutet.
- Breiter Zugriff nach VPN-Art, der einem Gerät das Netzwerk statt einer Anwendung freigibt.
- Nicht verwaltete oder nicht bestätigte Geräte, die sensible Ressourcen erreichen.
- Anwendungen und Daten ohne eigene Autorisierung, sobald der Perimeter überwunden ist.

## Reife pro Säule bewerten

Vergeben Sie für jede Säule eine Stufe auf der ZTMM-v2-Skala – Traditional, Initial, Advanced, Optimal – mit einer einzeiligen Begründung und dem einen nächsten Schritt mit der größten Hebelwirkung. Verwenden Sie NIST SP 800-207 als Modell für den Zielzustand.

## Befunde festhalten

Schreiben Sie jeden Befund im Schema von `risk-scoring` nach `engagement/findings/`: was, wo (Säule und betroffener Bereich, maskiert), Nachweis (Konfigurations-/Designbeobachtung und der Quell-Skill), geschäftliche Auswirkung, Behebung (die säulenspezifische Kontrolle, die ergänzt oder verschärft werden soll) und Framework-Bezüge (entspricht NIST SP 800-207, CISA Zero Trust Maturity Model v2, NZISM, NIST CSF). Geben Sie die Stufen pro Säule an `maturity-benchmark` weiter; bewerten Sie über `risk-scoring`; legen Sie die Reihenfolge über `engagement-orchestrator` fest.

## Schutzregeln

- Es handelt sich um eine Design- und Konfigurationsprüfung (Stufe 1); sie übt keine Kontrolle aus, umgeht keine und testet nicht deren Durchsetzung. Wo Durchsetzung behauptet, aber nicht belegt ist, halten Sie sie als `candidate` (plausibel) fest, nicht als bestätigt.
- Nehmen Sie nicht an, dass ein eingesetztes Werkzeug die volle Abdeckung einer Säule bedeutet – bewerten Sie die Lücke zwischen lizenzierter Fähigkeit und tatsächlicher Durchsetzung.
- Behandeln Sie Architekturdetails, die einem Angreifer helfen würden, gemäß `safety-ruleset`, und protokollieren Sie die Prüfung in `activity-log.md`.

## Ausführen mit Axoltek

Axoltek enthält keinen Rechner für die Zero-Trust-Reife: Die Bewertung pro Säule ist Ihr Urteil und wird von Hand geschrieben. Axoltek liefert Nachweise für mehrere Säulen.

| Säule | Nachweise, die Axoltek erzeugen kann |
|---|---|
| Netzwerke | Stufe-2-Aufgabe `T2-VLAN-ISOLATION-01` (sind SMB/RDP über ein Segment hinweg erreichbar?) und `T2-EGRESS-POSTURE-01` (können Server Kategorien wie Webhook, Tunnel, Paste-Dienste oder KI-APIs erreichen? Verwendet die eigenen Canary-Namen der Organisation und löst nur DNS auf, sofern HTTPS nicht ausdrücklich aktiviert ist). |
| Geräte | Härtungsregeln mit Anmeldedaten (Firewall, Festplattenverschlüsselung, LAPS, SMB-Signierung, SSH-Einstellungen); siehe `host-hardening-benchmark`. |
| Identität | Identitätsnachweise aus `active-directory-review` und `entra-m365-review`. |
| Sichtbarkeit | Voraussetzungen für Telemetrie (Überwachungsrichtlinie, PowerShell-Protokollierung, Sysmon, Protokollgröße, Zeitsynchronisierung) aus einem normalen Lauf. |

Die Ergebnisse einer Erreichbarkeitsaufgabe sind ehrlich in Bezug auf ihre Grenzen: „INCONCLUSIVE“ bedeutet, dass der Test einen blockierten Port nicht von einem ausgeschalteten Host unterscheiden konnte. Rechnen Sie aus einem nicht eindeutigen Ergebnis keine Segmentierung an.

**Weg über die GUI.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS). Wählen Sie in **„02 · Ausführungsstufe & Governance“** (`gui.card_tier`, Hilfe-ID `tier`) Stufe 2 und haken Sie `T2-VLAN-ISOLATION-01` unter **„Stufe-2-Aufgaben, die Sie genehmigen“** (`gui.legend_t2`, Hilfe-ID `tier.tasks`) an; drücken Sie dann **„Sicherheitsbewertung starten“** (`gui.btn_run`, Hilfe-ID `run.controls`). Lesen Sie die Ergebnisse in **„04 · Ergebnisse & Executive-Hub“** (`gui.card_deliverables`, Hilfe-ID `deliverables`).

**CLI.** Vom Stammverzeichnis des Repositorys ausführen. Setzen Sie vor den Befehlen `python -m axoltek...` in PowerShell `$env:PYTHONPATH='tools'` bzw. in bash `PYTHONPATH=tools`.

| Aufgabe | Befehl |
|---|---|
| Stufe-2-Lauf mit genehmigter Segmentierungsaufgabe | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>" -ApproveTasks T2-VLAN-ISOLATION-01` |
| Egress-Aufgabe innerhalb eines Laufs (nur über die Befehlszeile; informieren Sie vorher das SOC) | `./tools/runner/run-engagement.ps1 -EngagementDir <eng> -Execute -ApproveTask T2-EGRESS-POSTURE-01 -ApprovedBy "<approver name>" -SocDeconflictionTicket <ticket id>` |
| Egress-Test allein (braucht `<eng>/egress/egress-config.json` mit Canary-Namen der Organisation im Scope) | `python -m axoltek.egress --engagement <eng>`; ergänzen Sie `--https`, um zusätzlich eine TCP-Verbindung zum eigenen HTTPS-Canary der Organisation zu öffnen (es werden keine Daten gesendet) |
| Bericht neu erstellen | `python -m axoltek.report.cli render <eng> --frameworks NIST-CSF-2.0` |

Die Egress-Aufgabe wird in der GUI noch nicht angeboten, weil sie ein SOC-Abstimmungsticket (Deconfliction) braucht, das das Dashboard nicht erfasst. Ohne Ticket verweigert der Lauf sie.

**Wo die Ergebnisse landen.** Aufzeichnungen der Stufe-2-Aufgaben: `<eng>/assets/tier23-validation-results.json`. Egress-Ergebnis: `<eng>/findings/egress-posture.json`. Telemetrieprüfungen: `<eng>/findings/telemetry-prereqs.json`. Härtung: `<eng>/findings/f-harden-*.md`. Ihre Säulenbewertungen und Befunde: `<eng>/findings/`. Bericht: `<eng>/report/`.

**Stufe.** Die Architekturprüfung selbst ist Stufe 1. Die Erreichbarkeits- und Egress-Aufgaben sowie die Erfassung mit Anmeldedaten sind Stufe 2.

**So prüfen Sie das Ergebnis.** Jeder Aufgabeneintrag hat ein `outcome`: `CONTROL_VERIFIED`, `GAP_CONFIRMED`, `INCONCLUSIVE` oder `NOT_EXECUTED`. Nur `CONTROL_VERIFIED` rechtfertigt es, eine Kontrolle anzurechnen. Halten Sie die Säulenbewertungen mit diesen Ergebnissen konsistent.

---

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Ausführungsstufe & Governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Ausführungsstufe |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Stufe-2-Aufgaben, die Sie genehmigen (standardmäßig ist keine genehmigt) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aufgabenfreigabe für Stufe 2 / Stufe 3 |
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Starten, Notaus und Neu beginnen |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
<!-- labels:end -->
