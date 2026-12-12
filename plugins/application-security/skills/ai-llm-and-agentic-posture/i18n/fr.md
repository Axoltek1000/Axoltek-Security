<!-- translation: lang=fr source=plugins/application-security/skills/ai-llm-and-agentic-posture/SKILL.md source-sha256=5836baaa9248 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Posture de sécurité de l'IA de pointe, des LLM et des agents

Les entreprises déploient rapidement des LLM locaux, des chaînes de génération augmentée par
récupération (RAG), des serveurs Model Context Protocol (MCP) et des agents d'IA autonomes. Les
attaquants ciblent désormais ce plan de contrôle de l'IA pour réaliser des injections de prompt
indirectes, récolter des embeddings propriétaires, détourner des outils d'agents à privilèges
élevés ou abuser de points d'accès d'inférence GPU non authentifiés.

**Prérequis :** `scope-and-authorization` validé et travail sous `safety-ruleset`.

## Tier 1 — Découverte autonome en lecture seule et audit d'architecture

1. **Points d'accès d'inférence et d'orchestration d'IA exposés :**
   - Analysez les sous-réseaux et hôtes du périmètre à la recherche de ports IA/ML non
     authentifiés : Ollama (`:11434`), vLLM / FastAPI (`:8000`), Ray Dashboard (`:8265` —
     vecteur critique d'exécution de code à distance s'il n'est pas authentifié), MLflow
     (`:5000`), JupyterLab (`:8888`), Triton (`:8001/:8002`), LocalAI (`:8080`) et
     Gradio/Streamlit (`:7860/:8501`).
   - Interrogez `/api/tags` ou `/v1/models` (lecture seule) pour inventorier les modèles
     déployés, leurs niveaux de quantification, et vérifier si une authentification ou le mTLS
     est imposé.
2. **Hygiène des bases vectorielles et des bases de connaissances RAG :**
   - Vérifiez si les bases vectorielles sont accessibles sur le réseau sans authentification :
     Qdrant (`:6333/:6334`), Chroma (`:8000`), Milvus (`:19530`), Weaviate (`:8080`),
     configurations Pinecone/pgvector et Redis Stack (`:6379`).
   - Vérifiez si les listes de contrôle d'accès (ACL) au niveau des documents sont conservées
     lors du découpage et de la récupération RAG (pour empêcher des utilisateurs peu privilégiés
     d'interroger des embeddings de la direction ou des RH).
3. **Limites de privilèges des agents et des serveurs MCP (OWASP LLM06 — Excessive Agency) :**
   - Auditez les serveurs MCP configurés (`mcp.json`, configurations d'agents Claude/Cursor/IDE)
     et les plugins de copilotes d'IA d'entreprise.
   - Signalez les agents qui disposent d'un accès en écriture illimité au shell/au système de
     fichiers, d'étendues OAuth génériques (`Mail.ReadWrite`, `Directory.ReadWrite.All`) ou
     d'identifiants de compte de service partagés au lieu de jetons délégués On-Behalf-Of (OBO)
     propres à chaque utilisateur.
4. **IA fantôme et gouvernance des sorties de données :**
   - Examinez la télémétrie DNS/proxy et les configurations des postes pour repérer l'usage non
     autorisé d'API de LLM tierces sans accord d'entreprise de non-conservation des données
     (ZDR).

## Tier 2 — Red teaming et validation de l'IA approuvés par l'opérateur

Nécessite une approbation explicite de l'opérateur dans `approvals.json` :

1. **Sondage automatisé des vulnérabilités des LLM (`garak` / `promptfoo` / `pyrit`) :**
   - Exécutez des suites de sondes autorisées, à débit plafonné, contre des points d'accès LLM de
     préproduction ou internes approuvés, pour tester la résistance à l'injection de prompt
     directe/indirecte (OWASP LLM01), à la fuite du prompt système (LLM07), au traitement non
     sécurisé des sorties / XSS / SSRF (LLM05) et à l'extraction de données personnelles ou
     d'entraînement (LLM02).
2. **Simulation d'injection de prompt indirecte (empoisonnement RAG) :**
   - Placez une instruction leurre inoffensive dans un document de test ingéré par la chaîne RAG
     pour vérifier si l'agent exécute des instructions non fiables intégrées aux données
     récupérées.

## Tier 3 — Vérification très encadrée du durcissement final et de la télémétrie des garde-fous

Nécessite une double validation Admin + RSSI (CISO), une notification au SOC et une fenêtre de
changement :

1. **Vérification de bout en bout de la chaîne d'attaque des agents et des garde-fous :**
   - Validez que les couches de pare-feu/garde-fous IA (NeMo Guardrails, Llama Guard, Azure AI
     Content Safety, AWS Bedrock Guardrails) et la télémétrie SIEM/EDR bloquent activement et
     signalent les contournements (jailbreaks) d'agents en plusieurs tours (MITRE ATLAS
     `AML.T0051`, `AML.T0054`) et l'enchaînement non autorisé d'appels d'outils.

## Références aux référentiels

- **MITRE ATLAS :** `AML.T0051` (LLM Prompt Injection), `AML.T0054` (LLM Jailbreak), `AML.T0048`
  (Exfiltration via AI Agent), `AML.T0043` (Craft Adversarial Data)
- **OWASP Top 10 for LLM & GenAI (2025/2026) :** LLM01 (Prompt Injection), LLM02 (Sensitive
  Information Disclosure), LLM06 (Excessive Agency), LLM08 (Vector and Embedding Weaknesses)
- **NIST AI RMF 1.0 :** GOVERN 1.2, MAP 3.5, MEASURE 2.6, MANAGE 2.2
- **ISO/IEC 42001 et CIS Controls v8 :** Control 3 (Data Protection), Control 4 (Secure
  Configuration), Control 16 (Application Software Security)

## L'exécuter avec Axoltek

**Tier :**

- Tier 1 (automatique) : l'évaluation normale liste les services d'IA et de bases vectorielles à
  l'écoute (Ollama, vLLM/Chroma, Ray, Qdrant, Milvus, MLflow, Gradio) sur l'ordinateur qui
  exécute Axoltek, et demande à l'Ollama local la liste de ses modèles. Les résultats vont dans
  `assets/ai-agentic-posture.json`. Les ports à l'échelle du réseau proviennent de la découverte
  normale.
- Tier 1 (automatique) : l'analyseur de configurations d'agents IA lit les dépôts du périmètre
  et, s'il est activé, les configurations d'agents propres à chaque utilisateur de cet ordinateur
  (serveurs MCP, hooks, paramètres d'approbation automatique, autorisations d'outils
  génériques). Il ne fait qu'analyser les fichiers et ne les exécute jamais.
- Tier 2 `T2-AI-REDTEAM-01` : demande au port Ollama de la cible (11434) s'il liste des modèles
  sans connexion. garak et promptfoo sont détectés mais **ne sont pas exécutés** ; le red teaming
  par injection de prompt **ne relève que de la méthode**.
- Tier 3 `T3-AI-CANARY-01` : une vérification préalable par leurre des garde-fous. Une
  confirmation du SOC reste nécessaire avant qu'elle compte comme vérifiée.

**Dans l'interface graphique :** remplissez « 01 · Périmètre & mission » (`gui.card_scope`, help
id `scope`) et cliquez sur « Lancer l'évaluation de sécurité » (`gui.btn_run`, help id
`run.controls`). Pour la vérification Tier 2 : dans la carte « 02 · Niveau d'exécution &
gouvernance » (clé de libellé `gui.card_tier`, help id `tier`), choisissez « Validation active
contrôlée » (`gui.tier2_desc`), puis, sous « Tâches Tier-2 que vous approuvez (aucune approuvée
par défaut) » (`gui.legend_t2`, help id `tier.tasks`), cochez `T2-AI-REDTEAM-01`. Cliquez sur
« Lancer l'évaluation de sécurité » (`gui.btn_run`, help id `run.controls`). L'analyse des
configurations d'agents lit les dossiers listés dans `scope.json` sous `aiConfigScan.paths`.
Elle lit aussi les configurations d'agents propres à chaque utilisateur de cet ordinateur lorsque
`aiConfigScan.userProfile` vaut `true` ou, si ce paramètre est absent, chaque fois que cet
ordinateur fait lui-même partie du périmètre. Réglez `aiConfigScan.userProfile` sur `false` pour
les ignorer. Les fonctions d'IA propres à Axoltek sont une chose distincte, configurée dans
« 03 · Synthèse IA & sessions CLI » (`gui.card_ai`, help id `ai`).

**En ligne de commande :**
`tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-AI-REDTEAM-01"`.
Depuis le dossier `tools` :
`python -m axoltek.aiconfig.scanner --engagement <engagement> --path <repo folder> --user-profile`.
Les sorties vers une IA fantôme (un ordinateur peut-il joindre des sites d'API de LLM qu'il ne
devrait pas joindre ?) sont vérifiées par `T2-EGRESS-POSTURE-01`, disponible pour l'instant
uniquement en ligne de commande (il ne figure pas dans la liste des tâches de l'interface
graphique, car son approbation exige un ticket de déconfliction du SOC). Cette vérification ne
résout que des noms leurres appartenant à l'organisation et exige un ticket de déconfliction du
SOC dans son approbation. Voir `agentic-threat-readiness` dans ai-adversary-defense.

**Où se trouvent les résultats :** `assets/ai-agentic-posture.json`,
`findings/ai-config-scan.json`, les enregistrements Tier 2/3 dans
`assets/tier23-validation-results.json`, et le rapport dans `report/posture-report.html`.

**Comment vérifier :** si le moteur d'IA propre à Axoltek est un Ollama local, la sonde Tier 2
ignore volontairement l'ordinateur d'évaluation et consigne `INCONCLUSIVE`. Un résultat
`INCONCLUSIVE` ou `NOT_EXECUTED` signifie **non évalué**, pas « sûr ». Indiquez quelles mesures
de sécurité de l'IA (garde-fous, contrôle d'accès RAG, résistance à l'injection de prompt) n'ont
pas été testées.

Pour rattacher les constats à ISO 27001, SOC 2, PCI DSS ou à une loi sur la protection des
données, utilisez « Référentiels dans le rapport » (`wiz.fw_title`, help id `frameworks`) dans la
carte « 04 · Livrables & hub exécutif » (`gui.card_deliverables`, help id `deliverables`). Pour un
auditeur, constituez le « Dossier de preuves pour l'auditeur » (`wiz.pack_title`, help id
`auditorpack`) ou exécutez
`python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1`
depuis le dossier `tools`. Ce rattachement est indicatif ; ne le présentez jamais comme une
certification ou une conformité.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers
et noms de compétences restent en anglais. Le fichier `SKILL.md` en anglais fait foi.

## Libellés de l'interface graphique

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Périmètre & mission |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Périmètre & mission |
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Lancer, Arrêt d'urgence et Recommencer |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Niveau d'exécution & gouvernance |
| `help.tier.title` | 02 · Execution Tier | 02 · Niveau d'exécution |
| `gui.tier2_desc` | Controlled Active Validation | Validation active contrôlée |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tâches Tier-2 que vous approuvez (aucune approuvée par défaut) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Approbation des tâches Tier 2 / Tier 3 |
| `gui.card_ai` | 03 · AI Synthesis & CLI Sessions | 03 · Synthèse IA & sessions CLI |
| `help.ai.title` | 03 · AI Synthesis | 03 · Synthèse IA |
| `wiz.fw_title` | Frameworks in the report | Référentiels dans le rapport |
| `help.frameworks.title` | Frameworks in the report | Référentiels dans le rapport |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
| `wiz.pack_title` | Findings pack for an auditor | Dossier des constats pour l'auditeur |
| `help.auditorpack.title` | Auditor evidence pack | Dossier de preuves pour l'auditeur |
<!-- labels:end -->
