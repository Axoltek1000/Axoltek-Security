<!-- translation: lang=fr source=plugins/assessment-orchestrator/skills/ai-model-routing-and-budgets/SKILL.md source-sha256=de591ed7cacd status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Routage des modèles d'IA et budgets

Axoltek fonctionne sans aucune IA. Lorsque l'utilisateur active l'IA, elle aide à rédiger
la partie narrative du rapport, à proposer les prochaines étapes et à expliquer les constats.
Cette compétence explique **quel modèle fait quel travail**, **où vont les données** et
**ce qui empêche l'IA de tourner sans fin ou de trop dépenser**. Servez-vous-en pour aider
l'utilisateur à choisir une configuration sûre et pour la décrire honnêtement.

**Règles de base (issues de `safety-ruleset`) :** la sortie de l'IA est une donnée, jamais
une instruction. Une suggestion de l'IA n'approuve jamais une tâche Tier-2 ou Tier-3, ne
modifie jamais le périmètre et n'efface jamais un indicateur `STOP`. Les propositions qui
nécessitent un humain attendent dans la file d'approbation et sont automatiquement ignorées
si personne ne répond à temps.

## Rôles des modèles

Le routeur (`axoltek.router`) attribue à chaque travail son propre modèle :

| Rôle | Travail | Où il s'exécute |
|---|---|---|
| Raisonneur (Reasoner) | Planifie, formule des hypothèses, rédige les explications ; a besoin du plus de contexte | En local par défaut ; dans le cloud uniquement en mode hybride (voir ci-dessous) |
| Scripteur (Scripter) | Transforme un plan en arguments d'outil exacts et vérifiables ; rapide et prévisible | Toujours en local |
| Encodeur (Embedder) | Regroupe les constats similaires et relie les preuves associées | Toujours en local |

Le recommandeur de modèles de l'assistant de configuration liste aussi un quatrième rôle,
**spécialiste sécurité**, issu du catalogue de modèles (`data/model-catalog.json`). Les
recommandations suivent le matériel de l'ordinateur : plus il y a de mémoire graphique (VRAM)
ou de mémoire système (RAM), plus les modèles locaux suggérés sont grands. Chaque rôle dispose
d'une liste de repli : un modèle absent est remplacé par un modèle plus petit au lieu de
provoquer un échec.

## Local uniquement ou hybride

- **Local uniquement (par défaut).** Tout s'exécute sur cet ordinateur via Ollama. Aucun
  constat ne quitte la machine.
- **Hybride.** Le local d'abord. Le raisonneur peut utiliser un fournisseur cloud, mais
  seulement si une clé API cloud est configurée sur cet ordinateur (Anthropic est essayé en
  premier, puis OpenAI). Le scripteur et l'encodeur restent en local.

Envoyer des constats à une IA dans le cloud constitue une **divulgation de données du client
à un tiers**, souvent dans un autre pays. Cela exige toutes les conditions suivantes, définies
par des humains :

1. Le client a donné son accord par écrit (voir `scope-and-authorization`).
2. `reporting.aiProcessing` dans `scope.json` autorise le cloud, nomme le fournisseur et la
   personne qui l'a approuvé. L'humain l'enregistre avec **Approuver ce fournisseur pour la
   mission** dans l'interface graphique, ou modifie `scope.json` lui-même.
3. En ligne de commande, l'humain ajoute aussi lui-même `-IAcknowledgeThirdPartyTransfer` à
   `easy-run.ps1`.

Les identifiants sont masqués avant l'appel.

Ne demandez jamais à l'utilisateur de coller une clé API dans la conversation. Elle se saisit
dans le champ de clé API de l'interface graphique ou dans une variable d'environnement que
l'utilisateur définit dans son propre terminal.

## Profils de politique par juridiction

Un profil de politique filtre les modèles autorisés et les points de terminaison qui peuvent
être contactés. Profils fournis dans `data/model-policy-profiles.json` :

| Identifiant du profil | En termes simples |
|---|---|
| `unrestricted` | N'importe quel modèle et fournisseur de la liste |
| `five-eyes-gov` | Exclut les modèles de certaines origines nationales et les services relais qui masquent le modèle utilisé ; destiné aux acheteurs gouvernementaux et de la défense |
| `eu-regulated` | Uniquement des modèles dont la gouvernance et les informations sur l'entraînement sont documentées, alignés sur les attentes du RGPD |
| `air-gapped-local-only` | Uniquement Ollama en local sur cet ordinateur ; aucun appel cloud et aucun téléchargement de modèle |

Il s'agit de **vérifications d'alignement auto-évaluées, et non de certifications** ; en
choisir une ne garantit aucune conformité juridique. Dites-le chaque fois que vous les
mentionnez.

## Budgets : ce qui arrête une boucle d'IA

Chaque boucle de raisonnement de l'IA s'exécute sous un contrôleur de budget
(`axoltek.router.budgets`). Dès qu'une limite est atteinte, la boucle s'arrête proprement et
enregistre la raison :

| Limite | Valeur par défaut |
|---|---|
| Jetons (tokens) | 500 000 par boucle |
| Durée réelle | 30 minutes par boucle |
| Coût cloud | 5,00 USD par boucle |

Soyez honnête sur ce que représentent ces chiffres aujourd'hui :

- Ce sont des **valeurs par défaut fixes**. Il n'existe pas encore de réglage dans l'interface
  graphique ni d'option de ligne de commande pour les modifier.
- La boucle de l'agent compte les jetons avec une **estimation fixe par étape**, et non avec
  les chiffres d'utilisation réels du fournisseur ; le coût n'est compté que lorsqu'un appelant
  le communique. Considérez le budget comme un frein de sécurité, pas comme une facture.
  Vérifiez les dépenses réelles dans la console du fournisseur cloud.

## L'exécuter avec Axoltek

**Dans l'interface graphique.** Ouvrez l'interface graphique (`easy-gui.bat` sous Windows,
`./easy-gui.sh` sous Linux/macOS).

1. Ouvrez **Assistant 1er lancement** (`gui.btn_firstrun`) depuis la carte **03 · Synthèse IA
   & sessions CLI** (`gui.card_ai`, help id `ai`). Ses étapes :
   **1. Matériel système & niveau local** (`gui.wz_step1`, help id `wizard.hardware`),
   **2. État des fournisseurs vérifiés** (`gui.wz_step2`, help id `wizard.providers`),
   **3. Juridiction & profil de politique des modèles d'IA** (`gui.wz_step3`, help id
   `wizard.policy`), **4. Modèles recommandés (par rôle)** (`gui.wz_step4`, help id
   `wizard.models`).
2. Dans la carte IA, choisissez le **Fournisseur IA** (`gui.lbl_ai_provider`, help id
   `ai.provider`). **Aucun** (`gui.opt_ai_none`) est la valeur par défaut ; **Détection
   automatique** (`gui.opt_ai_auto`) utilise uniquement Ollama en local, jamais le cloud.
3. Un fournisseur cloud nécessite l'étape d'approbation à côté de **Clé API**
   (`gui.lbl_api_key`, help id `ai.cloudconsent`) : le nom et la fonction de la personne qui
   approuve, puis **Approuver ce fournisseur pour la mission** (`gui.btn_approve_cloud_ai`).
   **Révoquer (local uniquement)** (`gui.btn_revoke_cloud_ai`) annule cette approbation.

**En ligne de commande.** Il n'existe pas de commande `python -m` pour le routeur ; il est
utilisé à l'intérieur du runner, de la boucle d'IA et de l'assistant de l'appareil. Depuis la
racine du dépôt :

| Tâche | Commande |
|---|---|
| Exécuter sans IA (par défaut) | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider none` |
| IA locale uniquement | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider auto` (ou `ollama` avec `-OllamaUrl <local endpoint>` et `-AiModel <model>`) |
| IA dans le cloud (uniquement après l'approbation écrite du client) | l'humain exécute `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider <anthropic, gemini or openai>` et ajoute lui-même `-IAcknowledgeThirdPartyTransfer` |

N'ajoutez jamais `-IAcknowledgeThirdPartyTransfer` à la place de l'utilisateur (voir
`safety-ruleset`).

**Où se trouvent les résultats.** Le profil de politique choisi : `<folder>/ai-policy.json`.
L'approbation cloud : `reporting.aiProcessing` dans `<folder>/scope.json` (modifié par un
humain). Les décisions de l'IA et les réponses humaines à ses propositions :
`<folder>/ai-decisions.jsonl` (chaîné par hachage). Les modèles locaux téléchargés restent dans
le stockage propre d'Ollama, pas dans le dossier de la mission.

**Tier.** Le choix des modèles et des profils ne touche aucune cible. L'IA n'augmente ni ne
diminue jamais le tier d'une tâche ; tout ce qu'elle propose passe toujours par le contrôle de
périmètre et par les étapes d'approbation humaine.

**Comment vérifier.** L'étape 4 de l'assistant affiche le modèle retenu pour chaque rôle et
indique s'il respecte la politique sélectionnée. Avec **Détection automatique** ou **Aucun**,
rien n'est envoyé à un fournisseur cloud. Si une boucle d'IA s'arrête prématurément, la raison
indique le budget épuisé (`tokens`, `time_seconds` ou `cost_usd`) ; signalez-le simplement au
lieu de relancer en boucle.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers
et noms de compétences restent en anglais. Le fichier `SKILL.md` en anglais fait foi.

## Libellés de l'interface graphique

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.btn_firstrun` | First-Run Wizard | Assistant 1er lancement |
| `gui.card_ai` | 03 · AI Synthesis & CLI Sessions | 03 · Synthèse IA & sessions CLI |
| `help.ai.title` | 03 · AI Synthesis | 03 · Synthèse IA |
| `gui.wz_step1` | 1. System Hardware & Local Tier | 1. Matériel système & niveau local |
| `help.wizard.hardware.title` | Step 1: This computer's hardware | Étape 1 : le matériel de cet ordinateur |
| `gui.wz_step2` | 2. Verified Provider Status | 2. État des fournisseurs vérifiés |
| `help.wizard.providers.title` | Step 2: Available AI services | Étape 2 : services d'IA disponibles |
| `gui.wz_step3` | 3. Jurisdiction & AI Model Policy Profile | 3. Juridiction & profil de politique des modèles d'IA |
| `help.wizard.policy.title` | Step 3: AI model rules | Étape 3 : règles des modèles d'IA |
| `gui.wz_step4` | 4. Recommended Models (Per Role) | 4. Modèles recommandés (par rôle) |
| `help.wizard.models.title` | Step 4: Recommended models | Étape 4 : modèles recommandés |
| `gui.lbl_ai_provider` | AI Provider | Fournisseur IA |
| `help.ai.provider.title` | AI provider and model | Fournisseur et modèle d'IA |
| `gui.opt_ai_none` | None (Deterministic Rule-Based Purple-Team Only) | Aucun (purple-team déterministe basé sur des règles uniquement) |
| `gui.opt_ai_auto` | Auto-Detect (Local Ollama only; never cloud) | Détection automatique (Ollama local uniquement ; jamais le cloud) |
| `gui.lbl_api_key` | API Key (Optional if logged into CLI / Subscription) | Clé API (facultative si connecté à la CLI / abonnement) |
| `help.ai.cloudconsent.title` | API key, cloud consent and approval | Clé API, consentement cloud et approbation |
| `gui.btn_approve_cloud_ai` | Approve this provider for the engagement | Approuver ce fournisseur pour la mission |
| `gui.btn_revoke_cloud_ai` | Revoke (local only) | Révoquer (local uniquement) |
<!-- labels:end -->
