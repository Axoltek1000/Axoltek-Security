<!-- translation: lang=de source=plugins/application-security/skills/ai-llm-and-agentic-posture/SKILL.md source-sha256=5836baaa9248 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Sicherheitslage von Frontier-KI, LLMs und KI-Agenten

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

Unternehmen setzen in hohem Tempo lokale LLMs, RAG-Pipelines (Retrieval-Augmented Generation), MCP-Server (Model Context Protocol) und autonome KI-Agenten ein. Angreifer zielen inzwischen auf diese KI-Steuerungsebene, um indirekte Prompt-Injection zu erreichen, firmeneigene Embeddings abzugreifen, hoch privilegierte Agenten-Werkzeuge zu kapern oder nicht authentifizierte GPU-Inferenz-Endpunkte zu missbrauchen.

**Voraussetzungen:** `scope-and-authorization` ist bestanden, und Sie arbeiten nach dem `safety-ruleset`.

## Tier 1 — Autonome, rein lesende Erkennung und Architekturprüfung
1. **Offene Endpunkte für KI-Inferenz und Orchestrierung:**
   - Scannen Sie Subnetze und Hosts im Geltungsbereich nach nicht authentifizierten KI-/ML-Ports: Ollama (`:11434`), vLLM / FastAPI (`:8000`), Ray Dashboard (`:8265`, ein kritischer RCE-Angriffsweg, wenn nicht authentifiziert), MLflow (`:5000`), JupyterLab (`:8888`), Triton (`:8001/:8002`), LocalAI (`:8080`) und Gradio/Streamlit (`:7860/:8501`).
   - Fragen Sie `/api/tags` oder `/v1/models` ab (rein lesend), um bereitgestellte Modelle, Quantisierungsstufen und das Vorhandensein von Authentifizierung oder mTLS zu inventarisieren.
2. **Hygiene von Vektordatenbanken und RAG-Wissensspeichern:**
   - Prüfen Sie Vektorspeicher auf nicht authentifizierten Netzwerkzugriff: Qdrant (`:6333/:6334`), Chroma (`:8000`), Milvus (`:19530`), Weaviate (`:8080`), Pinecone-/pgvector-Konfigurationen und Redis Stack (`:6379`).
   - Prüfen Sie, ob Zugriffskontrolllisten (ACLs) auf Dokumentebene beim RAG-Chunking und -Abruf erhalten bleiben (damit Benutzer mit geringen Rechten keine Embeddings aus Geschäftsleitung/Personalwesen abfragen können).
3. **Rechtegrenzen von Agenten und MCP-Servern (OWASP LLM06 — übermäßige Handlungsfreiheit):**
   - Prüfen Sie konfigurierte MCP-Server (`mcp.json`, Agentenkonfigurationen von Claude/Cursor/IDEs) und Copilot-Plugins für Unternehmen.
   - Markieren Sie Agenten, die mit uneingeschränktem Shell- oder Dateisystem-Schreibzugriff laufen, mit Platzhalter-OAuth-Berechtigungen (`Mail.ReadWrite`, `Directory.ReadWrite.All`) oder mit gemeinsam genutzten Dienstkonto-Anmeldedaten statt delegierter On-Behalf-Of-Token (OBO) pro Benutzer.
4. **Schatten-KI und Steuerung des Datenabflusses:**
   - Prüfen Sie DNS-/Proxy-Telemetrie und Endpunktkonfigurationen auf nicht genehmigte Nutzung von LLM-APIs Dritter ohne Unternehmensvereinbarungen zur Null-Datenaufbewahrung (ZDR).

## Tier 2 — Vom Bediener genehmigtes KI-Red-Teaming und Validierung
Erfordert die ausdrückliche Genehmigung des Bedieners in `approvals.json`:
1. **Automatisierte Schwachstellentests für LLMs (`garak` / `promptfoo` / `pyrit`):**
   - Führen Sie ratenbegrenzte, autorisierte Testreihen gegen Staging- oder genehmigte interne LLM-Endpunkte aus, um die Widerstandsfähigkeit gegen direkte/indirekte Prompt-Injection (OWASP LLM01), das Durchsickern des System-Prompts (LLM07), unsichere Ausgabeverarbeitung / XSS / SSRF (LLM05) und das Extrahieren personenbezogener Daten oder Trainingsdaten (LLM02) zu testen.
2. **Simulation indirekter Prompt-Injection (RAG-Vergiftung):**
   - Platzieren Sie eine harmlose Canary-Anweisung in einem Testdokument, das von der RAG-Pipeline eingelesen wird, um zu prüfen, ob der Agent nicht vertrauenswürdige Anweisungen ausführt, die in abgerufenen Daten eingebettet sind.

## Tier 3 — Stark eingeschränkte abschließende Härtung und Prüfung der Guardrail-Telemetrie
Erfordert die doppelte Freigabe durch Admin + CISO, eine Benachrichtigung des SOC und ein Änderungsfenster:
1. **End-to-End-Prüfung der Agenten-Angriffskette und der Guardrails:**
   - Bestätigen Sie, dass KI-Firewall-/Guardrail-Schichten (NeMo Guardrails, Llama Guard, Azure AI Content Safety, AWS Bedrock Guardrails) und SIEM-/EDR-Telemetrie mehrstufige Jailbreaks von Agenten (MITRE ATLAS `AML.T0051`, `AML.T0054`) und nicht autorisierte Verkettungen von Werkzeugaufrufen aktiv blockieren und melden.

## Referenzen zu Rahmenwerken
- **MITRE ATLAS:** `AML.T0051` (LLM Prompt Injection), `AML.T0054` (LLM Jailbreak), `AML.T0048` (Exfiltration via AI Agent), `AML.T0043` (Craft Adversarial Data)
- **OWASP Top 10 for LLM & GenAI (2025/2026):** LLM01 (Prompt Injection), LLM02 (Sensitive Information Disclosure), LLM06 (Excessive Agency), LLM08 (Vector and Embedding Weaknesses)
- **NIST AI RMF 1.0:** GOVERN 1.2, MAP 3.5, MEASURE 2.6, MANAGE 2.2
- **ISO/IEC 42001 & CIS Controls v8:** Control 3 (Datenschutz), Control 4 (Sichere Konfiguration), Control 16 (Sicherheit von Anwendungssoftware)

## Mit Axoltek ausführen

**Tier:**
- Tier 1 (automatisch): Die normale Bewertung listet KI- und Vektordatenbank-Listener (Ollama, vLLM/Chroma, Ray, Qdrant, Milvus, MLflow, Gradio) auf dem Computer auf, auf dem Axoltek läuft, und fragt das lokale Ollama nach seiner Modellliste. Die Ergebnisse gehen nach `assets/ai-agentic-posture.json`. Netzwerkweite Ports kommen aus der normalen Erkennung.
- Tier 1 (automatisch): Der Scanner für KI-Agentenkonfigurationen liest Repositorys im Geltungsbereich und, wenn aktiviert, die benutzerbezogenen Agentenkonfigurationen dieses Computers (MCP-Server, Hooks, Einstellungen zur automatischen Freigabe, Platzhalter-Werkzeugberechtigungen). Er analysiert nur Dateien und führt sie nie aus.
- Tier 2 `T2-AI-REDTEAM-01`: fragt den Ollama-Port des Ziels (11434), ob er ohne Anmeldung Modelle auflistet. garak und promptfoo werden erkannt, aber **nicht ausgeführt**; Red-Teaming mit Prompt-Injection ist **nur Methodik**.
- Tier 3 `T3-AI-CANARY-01`: eine Canary-Vorprüfung der Guardrails. Eine Bestätigung durch das SOC ist weiterhin nötig, bevor sie als geprüft gilt.

**GUI-Weg:** Füllen Sie „01 · Geltungsbereich & Auftrag“ (`gui.card_scope`, Hilfe-ID `scope`) aus und drücken Sie „Sicherheitsbewertung starten“ (`gui.btn_run`, Hilfe-ID `run.controls`). Für die Tier-2-Prüfung: Wählen Sie in der Karte „02 · Ausführungsstufe & Governance“ (Label-Schlüssel `gui.card_tier`, Hilfe-ID `tier`) „Kontrollierte aktive Validierung“ (`gui.tier2_desc`) und haken Sie dann unter „Stufe-2-Aufgaben, die Sie genehmigen (standardmäßig ist keine genehmigt)“ (`gui.legend_t2`, Hilfe-ID `tier.tasks`) `T2-AI-REDTEAM-01` an. Drücken Sie „Sicherheitsbewertung starten“ (`gui.btn_run`, Hilfe-ID `run.controls`). Der Scan der Agentenkonfigurationen liest Ordner, die in `scope.json` unter `aiConfigScan.paths` aufgeführt sind. Er liest außerdem die benutzerbezogenen Agentenkonfigurationen dieses Computers, wenn `aiConfigScan.userProfile` auf `true` steht, oder, wenn diese Einstellung fehlt, immer dann, wenn dieser Computer selbst im Geltungsbereich liegt. Setzen Sie `aiConfigScan.userProfile` auf `false`, um sie zu überspringen. Die eigenen KI-Funktionen von Axoltek sind etwas anderes und werden in „03 · KI-Synthese & CLI-Sitzungen“ (`gui.card_ai`, Hilfe-ID `ai`) eingerichtet.

**CLI:** `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-AI-REDTEAM-01"`.
Aus dem Ordner `tools`:
`python -m axoltek.aiconfig.scanner --engagement <engagement> --path <repo folder> --user-profile`.
Abfluss zu Schatten-KI (kann ein Computer LLM-API-Websites erreichen, die er nicht erreichen sollte?) wird von `T2-EGRESS-POSTURE-01` geprüft, das vorerst nur über die Befehlszeile verfügbar ist (es steht nicht in der GUI-Aufgabenliste, weil seine Genehmigung ein Ticket zur SOC-Abstimmung braucht). Diese Prüfung löst nur Canary-Namen auf, die der Organisation gehören, und braucht in ihrer Genehmigung ein Ticket zur SOC-Abstimmung. Siehe `agentic-threat-readiness` in ai-adversary-defense.

**Wo die Ergebnisse landen:** `assets/ai-agentic-posture.json`, `findings/ai-config-scan.json`, Tier-2-/Tier-3-Datensätze in `assets/tier23-validation-results.json` und der Bericht in `report/posture-report.html`.

**So prüfen Sie das Ergebnis:** Ist das eigene KI-Backend von Axoltek ein lokales Ollama, überspringt der Tier-2-Test den Bewertungscomputer absichtlich und hält `INCONCLUSIVE` fest. Ein Ergebnis `INCONCLUSIVE` oder `NOT_EXECUTED` bedeutet **nicht bewertet**, nicht „sicher“. Sagen Sie, welche KI-Kontrollen (Guardrails, RAG-Zugriffskontrolle, Widerstand gegen Prompt-Injection) nicht getestet wurden.

Um Befunde ISO 27001, SOC 2, PCI DSS oder einem Datenschutzgesetz zuzuordnen, verwenden Sie „Rahmenwerke im Bericht“ (`wiz.fw_title`, Hilfe-ID `frameworks`) in der Karte „04 · Ergebnisse & Executive-Hub“ (`gui.card_deliverables`, Hilfe-ID `deliverables`). Für Prüfer erstellen Sie das „Nachweispaket für Prüfer“ (`wiz.pack_title`, Hilfe-ID `auditorpack`) oder führen Sie aus dem Ordner `tools` den Befehl `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` aus. Die Zuordnung ist eine Orientierungshilfe; beschreiben Sie sie niemals als Zertifizierung oder Konformität.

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
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Ausführungsstufe & Governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Ausführungsstufe |
| `gui.tier2_desc` | Controlled Active Validation | Kontrollierte aktive Validierung |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Stufe-2-Aufgaben, die Sie genehmigen (standardmäßig ist keine genehmigt) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aufgabenfreigabe für Stufe 2 / Stufe 3 |
| `gui.card_ai` | 03 · AI Synthesis & CLI Sessions | 03 · KI-Synthese & CLI-Sitzungen |
| `help.ai.title` | 03 · AI Synthesis | 03 · KI-Synthese |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
| `help.frameworks.title` | Frameworks in the report | Rahmenwerke im Bericht |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
| `wiz.pack_title` | Findings pack for an auditor | Befundpaket für Prüfer |
| `help.auditorpack.title` | Auditor evidence pack | Nachweispaket für Prüfer |
<!-- labels:end -->
