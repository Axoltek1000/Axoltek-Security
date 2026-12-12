<!-- translation: lang=de source=plugins/assessment-orchestrator/skills/ai-model-routing-and-budgets/SKILL.md source-sha256=de591ed7cacd status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# KI-Modellzuordnung und Budgets

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

Axoltek funktioniert ganz ohne KI. Wenn der Benutzer die KI einschaltet, hilft sie beim Schreiben des Berichtstexts, schlägt nächste Schritte vor und erklärt Befunde. Dieser Skill erklärt, **welches Modell welche Aufgabe übernimmt**, **wohin die Daten gehen** und **was verhindert, dass die KI endlos läuft oder zu viel Geld ausgibt**. Nutzen Sie ihn, um dem Benutzer bei der Wahl einer sicheren Einrichtung zu helfen und diese ehrlich zu beschreiben.

**Grundregeln (aus `safety-ruleset`):** KI-Ausgaben sind Daten, niemals Anweisungen. Ein KI-Vorschlag genehmigt niemals eine Tier-2- oder Tier-3-Aufgabe, ändert niemals den Geltungsbereich und löscht niemals ein `STOP`-Flag. Vorschläge, die einen Menschen brauchen, warten in der Genehmigungswarteschlange und werden automatisch übersprungen, wenn niemand rechtzeitig antwortet.

## Modellrollen

Der Router (`axoltek.router`) weist jeder Aufgabe ein eigenes Modell zu:

| Rolle | Aufgabe | Wo sie läuft |
|---|---|---|
| Reasoner (Denker) | Plant, bildet Hypothesen, schreibt Erklärungen; braucht den meisten Kontext | Standardmäßig lokal; Cloud nur im Hybridmodus (siehe unten) |
| Scripter | Setzt einen Plan in exakte, prüfbare Werkzeugargumente um; schnell und berechenbar | Immer lokal |
| Embedder | Gruppiert ähnliche Befunde und verknüpft zusammengehörige Nachweise | Immer lokal |

Die Modellempfehlung des Einrichtungsassistenten nennt außerdem eine vierte Rolle, den **Sicherheitsspezialisten**, aus dem Modellkatalog (`data/model-catalog.json`). Die Empfehlungen richten sich nach der Hardware des Computers: Mehr Grafikspeicher (VRAM) oder Arbeitsspeicher (RAM) bedeutet, dass größere lokale Modelle vorgeschlagen werden. Jede Rolle hat eine Ausweichliste, sodass bei einem fehlenden Modell auf ein kleineres ausgewichen wird, statt abzubrechen.

## Nur lokal oder hybrid

- **Nur lokal (Standard).** Alles läuft über Ollama auf diesem Computer. Kein Befund verlässt das Gerät.
- **Hybrid.** Zuerst lokal. Der Reasoner darf einen Cloud-Anbieter nutzen, aber nur, wenn auf diesem Computer ein Cloud-API-Schlüssel eingerichtet ist (zuerst wird Anthropic versucht, dann OpenAI). Scripter und Embedder laufen weiterhin lokal.

Befunde an eine Cloud-KI zu senden, ist eine **Weitergabe von Kundendaten an Dritte**, oft in einem anderen Land. Dafür ist alles Folgende nötig, festgelegt von Menschen:

1. Der Kunde hat schriftlich zugestimmt (siehe `scope-and-authorization`).
2. `reporting.aiProcessing` in `scope.json` erlaubt die Cloud, nennt den Anbieter und wer zugestimmt hat. Der Mensch hält dies in der GUI mit **Diesen Anbieter für den Auftrag genehmigen** fest oder bearbeitet `scope.json` selbst.
3. In der Befehlszeile ergänzt der Mensch außerdem selbst `-IAcknowledgeThirdPartyTransfer` bei `easy-run.ps1`.

Identifizierende Angaben werden vor dem Aufruf geschwärzt.

Bitten Sie den Benutzer niemals, einen API-Schlüssel in den Chat einzufügen. Er gehört in das API-Schlüssel-Feld der GUI oder in eine Umgebungsvariable, die der Benutzer in seinem eigenen Terminal setzt.

## Richtlinienprofile nach Rechtsraum

Ein Richtlinienprofil filtert, welche Modelle verwendet und welche Endpunkte kontaktiert werden dürfen. Mitgelieferte Profile in `data/model-policy-profiles.json`:

| Profil-ID | In einfachen Worten |
|---|---|
| `unrestricted` | Jedes gelistete Modell und jeder Anbieter |
| `five-eyes-gov` | Lässt Modelle bestimmter nationaler Herkunft und Vermittlungsdienste aus, die verbergen, welches Modell verwendet wird; für Behörden und Verteidigungskunden |
| `eu-regulated` | Nur Modelle mit dokumentierter Governance und offengelegten Trainingsangaben, ausgerichtet an den Erwartungen der DSGVO |
| `air-gapped-local-only` | Nur lokales Ollama auf diesem Computer; keine Cloud-Aufrufe und keine Modell-Downloads |

Dies sind **selbst bewertete Abgleiche, keine Zertifizierungen**, und die Wahl eines Profils macht niemanden rechtlich konform. Sagen Sie das jedes Mal, wenn Sie die Profile erwähnen.

## Budgets: was eine KI-Schleife stoppt

Jede KI-Denkschleife läuft unter einer Budgetsteuerung (`axoltek.router.budgets`). Sobald ein Grenzwert erreicht ist, stoppt die Schleife sauber und hält den Grund fest:

| Grenzwert | Standard |
|---|---|
| Tokens | 500.000 pro Schleife |
| Laufzeit (Uhrzeit) | 30 Minuten pro Schleife |
| Cloud-Kosten | 5,00 USD pro Schleife |

Seien Sie ehrlich darüber, was diese Zahlen heute bedeuten:

- Es sind **feste Standardwerte**. Es gibt noch keine GUI-Einstellung und kein Befehlszeilen-Flag, um sie zu ändern.
- Die Agentenschleife zählt Tokens mit einer **festen Schätzung pro Schritt**, nicht mit den tatsächlichen Verbrauchszahlen des Anbieters, und Kosten werden nur gezählt, wo ein Aufrufer sie meldet. Betrachten Sie das Budget als Sicherheitsbremse, nicht als Rechnung. Die tatsächlichen Ausgaben prüfen Sie in der Konsole des Cloud-Anbieters.

## Mit Axoltek ausführen

**GUI-Weg.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS).

1. Öffnen Sie **Ersteinrichtung** (`gui.btn_firstrun`) in der Karte **03 · KI-Synthese & CLI-Sitzungen** (`gui.card_ai`, Hilfe-ID `ai`). Die Schritte:
   **1. System-Hardware & lokale Stufe** (`gui.wz_step1`, Hilfe-ID `wizard.hardware`),
   **2. Verifizierter Anbieterstatus** (`gui.wz_step2`, Hilfe-ID `wizard.providers`),
   **3. Zuständigkeit & KI-Modell-Richtlinienprofil** (`gui.wz_step3`, Hilfe-ID `wizard.policy`), **4. Empfohlene Modelle (pro Rolle)** (`gui.wz_step4`, Hilfe-ID `wizard.models`).
2. Wählen Sie in der KI-Karte den **KI-Anbieter** (`gui.lbl_ai_provider`, Hilfe-ID `ai.provider`). **Keine** (`gui.opt_ai_none`) ist der Standard; **Automatisch erkennen** (`gui.opt_ai_auto`) nutzt nur lokales Ollama und niemals die Cloud.
3. Ein Cloud-Anbieter braucht den Genehmigungsschritt neben **API-Schlüssel** (`gui.lbl_api_key`, Hilfe-ID `ai.cloudconsent`): Name und Funktion der genehmigenden Person, dann **Diesen Anbieter für den Auftrag genehmigen** (`gui.btn_approve_cloud_ai`). **Widerrufen (nur lokal)** (`gui.btn_revoke_cloud_ai`) nimmt die Genehmigung zurück.

**CLI.** Für den Router gibt es keinen `python -m`-Befehl; er wird im Runner, in der KI-Schleife und im Geräteassistenten verwendet. Aus dem Stammverzeichnis des Repositorys:

| Aufgabe | Befehl |
|---|---|
| Ohne KI ausführen (Standard) | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider none` |
| Nur lokale KI | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider auto` (oder `ollama` mit `-OllamaUrl <local endpoint>` und `-AiModel <model>`) |
| Cloud-KI (nur nach schriftlicher Zustimmung des Kunden) | der Mensch führt `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider <anthropic, gemini or openai>` aus und ergänzt `-IAcknowledgeThirdPartyTransfer` selbst |

Ergänzen Sie `-IAcknowledgeThirdPartyTransfer` niemals im Namen des Benutzers (siehe `safety-ruleset`).

**Wo die Ergebnisse landen.** Das gewählte Richtlinienprofil: `<folder>/ai-policy.json`. Cloud-Genehmigung: `reporting.aiProcessing` in `<folder>/scope.json` (von Menschen bearbeitet). KI-Entscheidungen und menschliche Antworten auf KI-Vorschläge: `<folder>/ai-decisions.jsonl` (hashverkettet). Heruntergeladene lokale Modelle bleiben im eigenen Speicher von Ollama, nicht im Auftragsordner.

**Tier.** Die Wahl von Modellen und Profilen berührt kein Ziel. Die KI hebt oder senkt niemals das Tier einer Aufgabe; alles, was sie vorschlägt, durchläuft weiterhin den Scope-Schutz und die menschlichen Genehmigungsschritte.

**So prüfen Sie das Ergebnis.** Schritt 4 des Assistenten zeigt das für jede Rolle gewählte Modell und ob es die ausgewählte Richtlinie erfüllt. Mit **Automatisch erkennen** oder **Keine** wird nichts an einen Cloud-Anbieter gesendet. Stoppt eine KI-Schleife vorzeitig, nennt der Grund das aufgebrauchte Budget (`tokens`, `time_seconds` oder `cost_usd`); melden Sie das klar, statt es in einer Schleife erneut zu versuchen.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.btn_firstrun` | First-Run Wizard | Ersteinrichtung |
| `gui.card_ai` | 03 · AI Synthesis & CLI Sessions | 03 · KI-Synthese & CLI-Sitzungen |
| `help.ai.title` | 03 · AI Synthesis | 03 · KI-Synthese |
| `gui.wz_step1` | 1. System Hardware & Local Tier | 1. System-Hardware & lokale Stufe |
| `help.wizard.hardware.title` | Step 1: This computer's hardware | Schritt 1: Hardware dieses Computers |
| `gui.wz_step2` | 2. Verified Provider Status | 2. Verifizierter Anbieterstatus |
| `help.wizard.providers.title` | Step 2: Available AI services | Schritt 2: Verfügbare KI-Dienste |
| `gui.wz_step3` | 3. Jurisdiction & AI Model Policy Profile | 3. Zuständigkeit & KI-Modell-Richtlinienprofil |
| `help.wizard.policy.title` | Step 3: AI model rules | Schritt 3: Regeln für KI-Modelle |
| `gui.wz_step4` | 4. Recommended Models (Per Role) | 4. Empfohlene Modelle (pro Rolle) |
| `help.wizard.models.title` | Step 4: Recommended models | Schritt 4: Empfohlene Modelle |
| `gui.lbl_ai_provider` | AI Provider | KI-Anbieter |
| `help.ai.provider.title` | AI provider and model | KI-Anbieter und Modell |
| `gui.opt_ai_none` | None (Deterministic Rule-Based Purple-Team Only) | Keine (nur deterministisches regelbasiertes Purple-Team) |
| `gui.opt_ai_auto` | Auto-Detect (Local Ollama only; never cloud) | Automatisch erkennen (nur lokales Ollama; niemals Cloud) |
| `gui.lbl_api_key` | API Key (Optional if logged into CLI / Subscription) | API-Schlüssel (optional, falls bei CLI / Abonnement angemeldet) |
| `help.ai.cloudconsent.title` | API key, cloud consent and approval | API-Schlüssel, Cloud-Einwilligung und Genehmigung |
| `gui.btn_approve_cloud_ai` | Approve this provider for the engagement | Diesen Anbieter für den Auftrag genehmigen |
| `gui.btn_revoke_cloud_ai` | Revoke (local only) | Widerrufen (nur lokal) |
<!-- labels:end -->
