<!-- translation: lang=de source=plugins/network-assessment/skills/remote-patch-and-rollout-rings/SKILL.md source-sha256=769266c94f31 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Remote-Patching und Rollout-Ringe

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Wo eine GUI-Beschriftung hier nur über ihren Schlüssel genannt wird, steht der genaue Text in der Tabelle „GUI-Beschriftungen“ am Ende.

Zu wissen, was fehlt, ist die halbe Arbeit. Die andere Hälfte ist, es zu patchen, ohne den Betrieb zu stören: zuerst eine kleine Gruppe, warten, prüfen, dann ausweiten, innerhalb vereinbarter Wartungsfenster und mit einem Weg zurück. Dieser Skill erstellt diesen Plan. Er führt ihn nie aus.

**Voraussetzungen:** Die Umfangsprüfung ist bestanden, es gibt Patch-Befunde (aus `patch-and-eol-review`, `vulnerability-scanning` oder `credentialed-host-collection`), und Sie arbeiten nach dem `safety-ruleset`. Planung ist Tier 1. Jede Änderung an einem System ist Tier 2 (Tier 3 für „niemals automatisch ändern“-Assets) und läuft über den Genehmigungsweg mit menschlicher Freigabe.

## Messen

1. **Dieser Computer:** lokaler Patchstand des Betriebssystems, Tage seit dem letzten Update, wartende Updates.
2. **Andere Windows-Hosts:** Die WinRM-Erfassung mit Anmeldung liest Build, letzten Hotfix und wartende Windows-Updates (Windows Update wird nur *durchsucht*, nie installiert). Tier 2; siehe `credentialed-host-collection`. Linux-Hosts melden Paketversionen auf dieselbe Weise über SSH.

## Mit der KEV-Schnellspur priorisieren

- Bekanntermaßen ausgenutzte CVEs (CISA KEV) auf Assets im Umfang werden zu Notfallpunkten mit SLA-Uhr: 24 Stunden bei bekanntem Einsatz durch Ransomware, 48 Stunden bei Erreichbarkeit aus dem Internet, 7 Tage intern (die kürzeste Frist gilt; der Eigentümer kann sie ändern). Die Uhr startet, wenn der Punkt zum ersten Mal gesehen wird, und läuft über erneute Läufe hinweg weiter.
- Ein öffentlicher Proof of Concept allein erhöht die Priorität nie.
- „Niemals automatisch ändern“-Assets (Domänencontroller, Backup-Server, Hypervisoren, OT) werden bei jedem Punkt gekennzeichnet.

## Den Rollout planen

- **Ringe.** Die Standardringe sind `pilot` (24 h Beobachtungszeit, keine Fehler erlaubt), `broad` (48 h Beobachtungszeit, 95 % Erfolg) und `prod`. Ein Asset kommt durch ausdrückliche Auswahl, per Tag, per Asset-Klasse oder sonst in den letzten Ring.
- **Wartungsfenster.** Jeder Ring hat ein Fenster (Standard: täglich 02:00 UTC für 3 Stunden). Eine fehlende oder unbekannte Zeitzone gilt als geschlossenes Fenster.
- **Entscheidung pro Punkt.**
  - `auto_eligible` nur, wenn **alles** zutrifft: KEV oder kritisch, die Asset-Klasse steht in der Positivliste (Allowlist) des Operators (standardmäßig leer, also ist nichts automatisch zulässig, bis jemand risikoarme Klassen benennt), das Fenster ist offen, und das Asset ist kein „niemals automatisch ändern“-Asset. Selbst dann läuft es nur über den Tier-2-Runner mit einer signierten Richtliniengenehmigung, nie auf Grundlage einer KI-Entscheidung.
  - `approval_required`: alles andere; eine benannte Person genehmigt in Tier 2, oder in Tier 3 mit Change-Ticket und zweiter Freigabe für „niemals automatisch ändern“-Assets.
  - `blocked`: Der gewählte Katalogbefehl kann nicht sicher verwendet werden (der Katalog ist nicht signiert oder verändert, ein Parameter ist ungültig, oder der Rollback-Schritt kann nicht vorbereitet werden); der Grund wird angegeben. Punkte ohne Katalogbefehl erhalten stattdessen schriftliche Hinweise aus der Herstellerempfehlung.
- **Jeder Schritt ist vorab festgelegt.** Snapshot oder Wiederherstellungspunkt, Vorprüfung, Probelauf, Befehl, Nachprüfung und Rollback stammen aus dem signierten Behebungskatalog. Eine fehlgeschlagene Nachprüfung bedeutet Rollback; ein Ring wird erst nach Ablauf seiner Beobachtungszeit und bei erreichter Erfolgsquote weitergegeben.

## Befunde erfassen und übergeben

Patchlücken bleiben Befunde in der Form von `risk-scoring`. Der Rollout-Plan ist ein Anhang, den der Änderungsprozess des Eigentümers nutzt: Nennen Sie für jeden Punkt Ring, Fenster und genehmigende Person und sagen Sie klar, dass nichts installiert wurde. Übergeben Sie genehmigte Änderungen an `remediation-plans-and-change-tickets`; ordnen Sie sie Essential Eight „Patch Applications“ und „Patch Operating Systems“ sowie CIS Control 7 zu.

## Schutzregeln

- Planung verändert nie ein System. Installieren, Neustarten oder Zurückrollen ist Tier 2 mit einer benannten Genehmigung, die an den genauen Befehl gebunden ist; „niemals automatisch ändern“-Assets brauchen Tier 3.
- Genehmigungen laufen ab (24 Stunden, in Tier 3 4 Stunden) und werden ungültig, wenn sich Befehl oder Katalog nach der Genehmigung ändern.
- Ein nicht signierter oder veränderter Katalog liefert weiterhin schriftliche Hinweise, aber jeder Ausführungsweg verweigert.

## Mit Axoltek ausführen

**GUI-Weg.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS).

- **Patch- und Update-Status** (Label-Schlüssel `gui.patch_title`, Hilfe-ID `patch`): **Meinen Patch-Status jetzt prüfen** (`gui.patch_check`) für diesen Computer.
- Die Karte für angemeldete Prüfungen (`wiz.cw_title`, Hilfe-ID `cred.wizard`) für andere Hosts (Tier 2).
- **04 · Ergebnisse & Executive-Hub** (`gui.card_deliverables`, Hilfe-ID `deliverables`): **Maßnahmenplan (Tier 1 & 2)** (`gui.deliv_remediation`) zeigt die Behebungsschritte.
- Für den Ringplan gibt es **noch keine GUI-Schaltfläche**. Der GUI-Server hat dafür einen rein lesenden Endpunkt, aber keine Karte nutzt ihn; verwenden Sie die CLI unten.

**CLI.** Führen Sie die Befehle im Stammverzeichnis des Repositorys aus; `python -m`-Module laufen aus dem Ordner `tools`.

| Aufgabe | Befehl |
|---|---|
| Patchstand dieses Computers | `python -m axoltek.patch.os_patch --engagement ../engagement` |
| Windows-Hosts über WinRM (Tier 2, Anmeldung über den GUI-Laufweg) | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| CISA KEV und weitere Bedrohungsdaten aktualisieren | `./tools/Update-Utilities.ps1 -UpdateThreatIntel` |
| KEV-Notfallpunkte mit SLA-Uhren (offline) | `python -m axoltek.intel.kev_fastlane ../engagement` (mit `--delta-only` nur neu hinzugekommene KEV-Einträge) |
| Vorschau des Ringplans (gibt JSON aus, schreibt keine Plandatei) | `python -c "import json; from axoltek.patch.rings import plan_from_engagement; from axoltek.remediation.catalogue import load_catalogue; e='../engagement'; print(json.dumps(plan_from_engagement(e, catalogue=load_catalogue(engagement_dir=e), write=False), indent=2))"` |
| Die signierten Behebungsbefehle auflisten | `python -m axoltek.remediation list` |
| Die Katalogsignatur prüfen | `python -m axoltek.remediation verify --engagement ../engagement` |

Um Ringe, Fenster oder die Positivliste für automatisches Patchen zu ändern, schreiben Sie `patch/rings.json` in den Auftragsordner, zum Beispiel
`{"windows": [{"name": "default", "timezone": "Pacific/Auckland", "days": ["sat"], "start": "22:00", "duration_minutes": 240}], "auto_patch": {"allowed_asset_classes": []}}`.
Eine fehlerhafte Datei fällt auf die sicheren Standardwerte zurück, und der Plan sagt das.

**Wo die Ergebnisse landen (Auftragsordner).**

- `assets/patch-posture.json`, `assets/remote-patch-results.json`, `findings/F-PATCH-*.md`, `findings/f-patch-remote-*.md`.
- `intel/kev-emergency.json` (Notfallpunkte und SLA-Uhren) und `intel/kev-version-checks.json`.
- `patch/rings.json` (Ihre Einstellungen), `patch/remediation-map.json` (optional: welcher Katalogbefehl welche CVE behebt, von einer Person gewählt), `patch/rollout-plan.json` (nur wenn ein Plan gespeichert wird) und `patch/rings-audit.jsonl` (hash-verkettetes Protokoll). Hinweis: Auch eine Vorschau hängt eine `plan_generated`-Zeile an dieses Protokoll an.
- `approvals.json`: Genehmigungen für Tier 2 und Tier 3.

**Tier.** Das Messen dieses Computers, die KEV-Schnellspur und die Planung sind Tier 1. Erfassung mit Anmeldung ist Tier 2. Das Ausführen eines Patches, Neustarts oder Rollbacks ist Tier 2 mit einer benannten Genehmigung, Tier 3 für „niemals automatisch ändern“-Assets. Bitten Sie den Benutzer niemals, ein Passwort in den Chat einzugeben.

**So prüfen Sie das Ergebnis.** Der Plan beginnt mit einem `REVIEW-BEFORE-RUN`-Banner und einer Zusammenfassung (`auto_eligible`, `approval_required`, `blocked`, `never_auto_touch`). Prüfen Sie, dass jedes „niemals automatisch ändern“-Asset `required_tier: 3` zeigt, dass `catalogue_signed` wahr ist, bevor jemand eine Änderung genehmigt, und dass `patch/rings-audit.jsonl` jeden Plan protokolliert.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.patch_title` | Patch & Update Status | Patch- und Update-Status |
| `help.patch.title` | Patch & Update Status | Patch- und Update-Status |
| `gui.patch_check` | Check my patch status now | Meinen Patch-Status jetzt prüfen |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Ihre Computer von innen prüfen (Prüfungen mit Anmeldung) |
| `help.cred.wizard.title` | Look inside your computers | Ihre Computer von innen prüfen |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
| `gui.deliv_remediation` | Remediation Plan (Tier 1 & 2) | Maßnahmenplan (Stufe 1 & 2) |
<!-- labels:end -->
