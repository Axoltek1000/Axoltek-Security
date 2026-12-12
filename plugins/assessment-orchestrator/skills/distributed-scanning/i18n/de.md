<!-- translation: lang=de source=plugins/assessment-orchestrator/skills/distributed-scanning/SKILL.md source-sha256=a98bcdb3ebbb status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Verteiltes Scannen (mehrere Standorte, ein Bericht)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

Manche Netze lassen sich nicht von einem einzigen Ort aus sehen: eine Zentrale, ein Rechenzentrums-VLAN und eine Zweigstelle, jeweils hinter einer eigenen Firewall. Beim verteilten Scannen steht in jedem Segment ein kleiner **Collector**-Computer (Sammler) und in der Mitte ein **Aggregator** (Zusammenführer). Jeder Collector führt den normalen, abgesicherten Auftrag für seinen eigenen Teil des Geltungsbereichs aus. Der Aggregator liest nur, was die Collectors zurücksenden, prüft, dass unterwegs nichts verändert wurde, und erstellt einen gemeinsamen Bericht.

**Voraussetzungen:** `scope-and-authorization` ist für die **gesamte** Umgebung bestanden, und der Master-Geltungsbereich ist von einem Menschen unterschrieben. Jeder Collector hält sich genau wie ein lokaler Lauf an `safety-ruleset`.

## Der Sicherheitsgedanke in einem Satz

Die Verteilung **teilt** den genehmigten Geltungsbereich auf; sie **erweitert** ihn niemals. Nennt ein Teilbereich (Slice) eine Adresse außerhalb des Master-Geltungsbereichs, wird die gesamte Aufteilung abgelehnt, ohne Teilergebnis. Der Schutzmechanismus jedes Collectors setzt seinen Teilbereich dann wie jeden lokalen Geltungsbereich durch.

Unverändert auf jeden Collector übertragen werden: die Liste „außerhalb des Umfangs“, die Ratenbegrenzung, Testfenster und Sperrzeiten, die Aufbewahrung, die Tier-3-Governance, das `STOP`-Flag (pro Collector), die Freigabe für Prüfungen mit Anmeldung (`credentialedScope`, der `authorization`-Nachweis und die Wahl des Rahmenwerks) sowie der nur anfügbare, hashverkettete Nachweisdatensatz.

Was niemals in einem Teilbereich oder Bündel mitreist: Passwörter, Schlüssel oder Passphrasen. Der Bediener jedes Collectors gibt die Anmeldedaten für seinen eigenen Lauf ein, in der GUI oder in seinem eigenen Terminal. Fragen Sie im Chat niemals danach.

## So funktioniert es

1. **Aufteilung planen.** Schreiben Sie `scope.master.json` (Schema `axoltek.distributed-scope/1`): die gesamte genehmigte Umgebung plus eine `collectors`-Liste, die jedem Collector eine `id`, eine `site`-Bezeichnung und seine `inScopeCidrs` / `inScopeHosts` gibt. Ein Mensch prüft sie.
2. **Serveridentitäten einmal zentral genehmigen (nur Linux-Prüfungen mit Anmeldung).** SSH-Host-Keys werden im Master-Auftrag genehmigt. Die Aufteilung übergibt jedem Collector nur die genehmigten Schlüssel seiner eigenen Hosts und bindet diese Datei an den signierten Teilbereich, sodass eine unterwegs ausgetauschte Schlüsseldatei den SSH-Collector stoppt. Ein Collector, dessen Teilbereich mit Schlüsseln kam, kann lokal keine neuen Schlüssel genehmigen: Genehmigen Sie im Master und teilen Sie erneut auf.
3. **Aufteilen und signieren.** `New-CollectorScope.ps1` schreibt pro Collector eine `<id>/scope.json` und signiert mit `-SignWith` jede davon mit dem Bedienerschlüssel, sodass der Schutzmechanismus des Collectors die Signatur vor dem Lauf prüft. Signieren Sie immer: Ein unsignierter Teilbereichsordner könnte unterwegs manipuliert werden.
4. **Jeden Collector ausführen.** Kopieren Sie den Teilbereich auf den Collector und führen Sie dort den normalen Auftrag aus (GUI oder `run-engagement.ps1`). Die Tier-Regeln gelten pro Collector: Tier-2-Aufgaben brauchen die eigene menschliche Genehmigung dieses Collectors.
5. **Signiertes Bündel exportieren.** `Export-CollectorBundle.ps1` verpackt den abgeschlossenen Auftrag (Teilbereich, Nachweiskette und Dateien, Assets, Befunde, Aktivitätsprotokoll) in eine `.tgz`-Datei und signiert deren Manifest mit dem Schlüssel des Collectors. Es weigert sich, in einen cloud-synchronisierten Ordner zu schreiben.
6. **Bündel offline übertragen.** Kopieren Sie die `.tgz`-Dateien per Wechseldatenträger oder einer anderen genehmigten Dateiübertragung auf den Aggregator. Ein Netzwerktransport zwischen Collectors und Aggregator ist noch nicht gebaut.
7. **Zusammenführen.** `Invoke-Aggregator.ps1` prüft die Signatur jedes Bündels gegen den hinterlegten öffentlichen Schlüssel dieses Collectors, prüft den Inhalts-Hash erneut, durchläuft die Hashkette der Nachweise und berechnet den Hash jeder Datei neu. Ein Bündel, das eine Prüfung nicht besteht, wird **unter Quarantäne gestellt** und aus dem Bericht herausgelassen, und der Exit-Code ist ungleich null. Gültige Bündel werden nach Collector zusammengeführt (`evidence/collectors/<id>/`, `assets/<id>/` und `findings/<id>__<name>`-Dateien), die Kette jedes Collectors bleibt Byte für Byte erhalten, und der Aggregator schreibt seine eigene Verweiskette darüber. Danach führt er den Offline-Schwachstellenabgleich über die zusammengeführten Daten aus (kein Kontakt zu Zielen) und erstellt einen Bericht mit einem Abschnitt zur Abdeckung pro Collector.

## Ehrliche Berichterstattung

- Sagen Sie, welche Collectors angenommen und welche unter Quarantäne gestellt wurden, und warum. Ein Standort unter Quarantäne ist in diesem Bericht **nicht bewertet**, nicht „sauber“.
- Die zusammengefassten „bewerteten Bereiche“ sind die Vereinigung dessen, was die Collectors tatsächlich ausgeführt haben, standardmäßig niemals der Master-Geltungsbereich.
- Hosts, die ein Collector außerhalb seines Teilbereichs gefunden hat, bleiben auf diesem Collector **Vorschläge**. Um sie abzudecken, erweitert ein Mensch den Master und teilt erneut auf.
- Eine Signatur zeigt, dass ein Bündel vom Inhaber des Collector-Schlüssels stammt und danach nicht verändert wurde. Sie beweist nicht, dass der Collector-Computer selbst vertrauenswürdig war.

## Mit Axoltek ausführen

**GUI-Weg.** Für verteiltes Scannen gibt es in der GUI noch keine eigene Karte. Jeder Collector nutzt für seinen eigenen Lauf die normale GUI (**01 · Geltungsbereich & Auftrag**, `gui.card_scope`, Hilfe-ID `scope`; **Sicherheitsbewertung starten**, `gui.btn_run`, Hilfe-ID `run.controls`), wobei sein Teilbereich als `scope.json` des Auftrags hineinkopiert wird. Aufteilen, Exportieren und Zusammenführen sind derzeit Befehlszeilenschritte.

**CLI.** Aus dem Stammverzeichnis des Repositorys ausführen (die `python -m`-Befehle aus `tools/`):

| Schritt | Befehl |
|---|---|
| Master-Geltungsbereich aufteilen (schlägt sicher fehl) und jeden Teilbereich signieren | `./tools/runner/New-CollectorScope.ps1 -MasterPath <master>/scope.master.json -OutDir <slices folder> -SignWith <operator key PEM> -PromptPassphrase` |
| Dieselbe Aufteilung ohne Signatur (nur Labor) | `python -m axoltek.distributed.scope_split <master>/scope.master.json <slices folder>` |
| Auf jedem Collector ausführen: erst planen, dann ausführen | `./tools/runner/run-engagement.ps1 -EngagementDir <folder> -ScopePath <folder>/scope.json`, dann `-Execute` ergänzen |
| Signiertes Bündel auf jedem Collector exportieren | `./tools/runner/Export-CollectorBundle.ps1 -EngagementDir <folder> -CollectorId <id> -OutDir <bundle folder> -Site <site label> -KeyPath <collector key PEM> -PromptPassphrase` |
| Ein Bündel vor dem Versand prüfen | `python -m axoltek.distributed.bundle verify --bundle <file>.tgz --collector-id <id> --pubkey <collector public key PEM>` |
| Zusammenführen und einen Bericht erstellen | `./tools/aggregator/Invoke-Aggregator.ps1 -TrustFile <collectors.trust.json> -MergedDir <merged folder> -RenderHtml <bundle1>.tgz <bundle2>.tgz` |
| Beliebige Nachweiskette prüfen | `python -m axoltek.distributed.chain_verify <folder>/evidence/evidence-manifest.jsonl` |
| Übungslauf mit erfundenen Daten (kein Scannen, kein Liefergegenstand) | `python -m axoltek.distributed.demo <empty practice folder>` |

Die Vertrauensdatei listet den öffentlichen Schlüssel jedes Collectors:
`{"schema": "axoltek.collector-trust/1", "collectors": [{"id": "<id>", "pubkey": "<path to .pem>"}]}`.
Es gibt noch keinen Befehl zur Schlüsselerzeugung: Erstellen Sie die Ed25519-Schlüssel für Collector und Bediener mit den üblichen Schlüsselwerkzeugen Ihrer Organisation und halten Sie private Schlüssel aus geteilten oder synchronisierten Ordnern heraus. Verwenden Sie `-AllowUnsigned` oder `-DemoMode` niemals in einem echten Auftrag.

**Wo die Ergebnisse landen.** Teilbereiche: `<slices folder>/<id>/scope.json` (plus `scope.json.sig` und, wenn Schlüssel im Master genehmigt wurden, die gefilterte `credentialed/ssh-host-keys.json`). Bündel: `<bundle folder>/collector-<id>-<engagement>-<time>.tgz`. Zusammengeführter Auftrag: `<merged folder>/evidence/collectors/<id>/evidence-manifest.jsonl` (jede ursprüngliche Kette), `<merged folder>/evidence/evidence-manifest.jsonl` (die Verweiskette des Aggregators) und der Bericht in `<merged folder>/report/`.

**Tier.** Aufteilen, Exportieren, Prüfen und Zusammenführen berühren kein Ziel und brauchen kein Tier. Jeder Collector-Lauf ist Tier 1, 2 oder 3 unter seinem eigenen Teilbereich und seinen eigenen Genehmigungen.

**So prüfen Sie das Ergebnis.** `New-CollectorScope.ps1` lehnt ohne Ausgabe ab, wenn ein Teilbereich über den Master hinausgeht. `Invoke-Aggregator.ps1` endet mit einem Exit-Code ungleich null, wenn ein Bündel unter Quarantäne gestellt wurde; lesen Sie seine JSON-Ausgabe (`accepted` und `quarantined`; jeder Eintrag unter Quarantäne listet seine `errors`). Der Abschnitt zur Nachweisintegrität im Bericht zeigt die Kette jedes angenommenen Collectors als intakt. `chain_verify` und `bundle verify` enden nur dann mit `0`, wenn alles in Ordnung ist.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Geltungsbereich & Auftrag |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Geltungsbereich & Auftrag |
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Starten, Notaus und Neu beginnen |
<!-- labels:end -->
