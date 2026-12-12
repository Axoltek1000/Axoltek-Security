<!-- translation: lang=fr source=plugins/resilience-and-response/skills/compromise-assessment/SKILL.md source-sha256=cc6c656afb98 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Évaluation de compromission

Une analyse de vulnérabilités propre ne prouve pas que personne n'est déjà à l'intérieur. Cette compétence recherche ce qu'un intrus laisse derrière lui : des programmes qui contactent l'extérieur à intervalles réguliers, de nouveaux services et tâches planifiées, de nouveaux administrateurs, de nouvelles clés SSH, des web shells, et des comptes cloud ou IA qui dépensent de l'argent que personne n'a approuvé. Le résultat est un ensemble de pistes avec un niveau de confiance honnête, pas un verdict déclarant un système « sain » ou « compromis ».

**Prérequis :** le périmètre est validé ; les hôtes et sources de journaux concernés sont indiqués dans `engagement/scope.md`, et vous travaillez sous `safety-ruleset`. Collecter en lecture seule la télémétrie de l'ordinateur qui exécute Axoltek et importer des journaux qu'un administrateur a exportés relève du Tier 1. Collecter sur d'autres ordinateurs relève du Tier 2 et passe uniquement par l'assistant authentifié ou par un lot de collecte fixe dont le hachage est épinglé. Supprimer un logiciel malveillant, arrêter des processus, bloquer du trafic ou désactiver des comptes, c'est du confinement, pas de l'évaluation : confiez-le à `containment-and-dfir` (Tier 3, deux approbateurs).

## Collecter la télémétrie

- **Cet ordinateur.** Connexions actives et processus associé à chacune (chemin, SHA-256, signature), persistance (services, clés Run, tâches planifiées) et cache DNS.
- **Autres ordinateurs.** Utilisez `credentialed-host-collection` (Tier 2). L'utilisateur saisit lui-même ses informations de connexion dans l'assistant de l'interface ; sous Linux, uniquement par clés SSH, et l'utilisateur approuve chaque empreinte de la clé d'hôte dans l'interface avant la première connexion. Une clé modifiée bloque l'hôte jusqu'à ce que quelqu'un en vérifie la raison. Ne demandez jamais de mot de passe dans la conversation et n'en mettez jamais sur une ligne de commande.
- **Journaux réseau et d'identité.** Importez des exports plutôt que d'aller chercher dans les systèmes : Zeek `conn.log`, Suricata `eve.json`, journaux DNS Windows, EVTX Windows enregistrés en XML ou JSON, exports de connexions Entra, journal d'audit unifié Microsoft 365, AWS CloudTrail et journaux Azure Activity. Le contenu des fichiers est traité comme des données non fiables ; un XML contenant des déclarations DOCTYPE/ENTITY est refusé. Les identifiants peuvent être masqués par des jetons stables avant stockage.

## Analyser

- **Classification des flux.** Chaque flux sortant est étiqueté MALICIOUS, SUSPICIOUS, UNKNOWN ou LEGITIMATE. Une correspondance avec le renseignement sur la menace (abuse.ch, liste des nœuds de sortie Tor) fixe un plancher MALICIOUS qu'aucun autre signal ne peut abaisser. Des binaires non signés dans des dossiers temporaires et des processus parents inhabituels augmentent la suspicion.
- **Balisage (beaconing).** Des connexions régulières à faible gigue (écart type divisé par l'intervalle moyen inférieur à environ 0,15) semblent automatisées. De nombreux agents de mise à jour se comportent aussi ainsi ; vérifiez donc le processus et la destination avant de conclure à une activité hostile.
- **Catégories de sortie.** Les destinations sont classées en services de webhook, OAST, tunnel et API de LLM, les canaux qu'un intrus assisté par IA utilise pour exfiltrer des données ou recevoir des ordres.
- **Chasse post-correctif.** Lorsqu'une faille connue comme exploitée (KEV) a été corrigée tardivement, recherchez, entre la date de divulgation et le correctif, de nouveaux scripts dans la racine web, de nouveaux administrateurs locaux ou AD, de nouvelles tâches, de nouveaux services et `authorized_keys`, ainsi que des sorties suspectes. Chaque contrôle renvoie `pass`, `fail` ou `not_assessed`, de sorte que des données manquantes apparaissent comme « Non évalué », jamais comme une réussite.
- **Dépenses LLM.** À partir des exports d'utilisation des fournisseurs (OpenAI, Anthropic, Azure OpenAI, Bedrock, LiteLLM) : pics de dépenses, nouvelles clés, nouveaux modèles, nouvelles régions et rotation des clés. Les API de facturation ne sont volontairement pas appelées.

**Les flux de renseignement comptent.** Le classificateur et les listes de sortie utilisent le cache local de renseignement. Vérifiez d'abord sa fraîcheur (`intel-feed-management`) ; des flux périmés donnent moins de correspondances, ce qui ne veut pas dire moins de menaces. Indiquez-le dans le rapport lorsque le cache est ancien.

## Consigner les constats

Écrivez chaque constat dans `engagement/findings/` selon le schéma `risk-scoring` : quoi, où (hôte et processus masqués), preuve (enregistrement de flux, hachage, entrée de persistance, référence de ligne de journal), impact métier, remédiation et références (technique MITRE ATT&CK, NIST CSF 2.0 Detect DE.CM / DE.AE, CIS Control 13). La confiance est explicite :

- **Confirmé** uniquement lorsqu'une personne a vérifié la preuve, par exemple le hachage correspond à un logiciel malveillant connu, l'entrée de persistance n'a aucun responsable métier ou l'administrateur n'a jamais été approuvé.
- **Potentiel** (`candidate`) pour tout le reste, y compris une étiquette MALICIOUS du classificateur que personne n'a encore examinée et des balisages qui pourraient provenir de programmes de mise à jour légitimes.

Si vous trouvez des signes d'intrusion active, arrêtez-vous et dites-le clairement à l'utilisateur. Passez au plan de réponse aux incidents (`incident-response-readiness`) et à `containment-and-dfir` ; c'est là que démarrent les délais de notification de violation.

## Garde-fous

- Lecture seule. Ne supprimez jamais de fichiers, n'arrêtez jamais de processus, ne bloquez jamais d'adresses et ne désactivez jamais de comptes depuis cette compétence. Le confinement relève du Tier 3 avec deux approbateurs humains nommés.
- N'exécutez jamais le collecteur en mode démonstration pour une mission réelle et ne présentez jamais les flux d'exemple intégrés comme des résultats.
- Ne collez jamais de journaux bruts, de jetons, de clés d'API ou de données personnelles dans la conversation ; masquez-les selon `safety-ruleset`. Consignez chaque étape dans `activity-log.md`.
- À associer à `detection-and-logging-coverage` (aurait-on pu le voir ?), `threat-intel-and-vuln-prioritisation` (KEV), `attack-graph-and-tempo` (à quelle vitesse cela s'est propagé), et compte rendu à `engagement-orchestrator`.

## Exécuter avec Axoltek

**Via l'interface graphique.** Ouvrez l'interface (`easy-gui.bat` sous Windows, `./easy-gui.sh` sous Linux/macOS). Une exécution normale avec **Lancer l'évaluation de sécurité** (`gui.btn_run`), suivie dans la carte **Séquenceur d'exécution & état en direct** (`gui.card_stepper`, aide `stepper`), collecte la télémétrie de connexions sortantes de l'ordinateur Windows qui exécute Axoltek pendant la phase d'audit de l'hôte. Le rapport affiche ensuite la section des flux sortants et les flux dans le graphe d'attaque. Pour les autres ordinateurs, utilisez **Examiner l'intérieur de vos ordinateurs (contrôles authentifiés)** (`wiz.cw_title`, aide `cred.wizard`, Tier 2).

Il n'existe pas encore de carte dédiée à la compromission. L'interface dispose d'un point d'accès de données en lecture seule pour les flux, mais lorsqu'aucun fichier de télémétrie n'existe, il renvoie des flux d'exemple intégrés : ne les citez jamais comme constats. Utilisez le rapport ou les fichiers ci-dessous.

**En ligne de commande.**

| Tâche | Commande |
|---|---|
| Collecter la télémétrie de cet ordinateur (Windows, PowerShell 7) | `pwsh -File tools/runner/Invoke-CompromiseCollector.ps1 -EngagementDir ./engagement` (n'ajoutez jamais `-DemoMode` pour un travail réel) |
| Reconstruire le rapport avec les flux | `python -m axoltek.report.cli render ../engagement` (depuis le dossier `tools`) |

La chasse post-correctif et l'analyse des dépenses LLM n'ont pas encore de commande dédiée ; appelez les fonctions Python depuis le dossier `tools` :

```
python -c "from axoltek.compromise import post_patch_hunt as h; b=h.load_collection('hunt-bundle.json'); assert b, 'hunt-bundle.json missing or empty'; print(h.write_hunt(h.run_post_patch_hunt(b, '2026-01-15', cve='CVE-YYYY-NNNNN'), '../engagement'))"
python -c "from axoltek.compromise import llm_spend as s; r=s.analyse_spend(s.import_usage('usage-export.csv')); print(s.write_spend_findings(r, '../engagement'))"
```

`hunt-bundle.json` contient les données collectées sur chaque ordinateur : soit un objet par hôte (un objet unique ou une liste), soit `{"hosts": [...]}`. Chaque objet hôte comporte `hostname`, `collected_at`, `web_root_files`, `local_admins` et/ou `ad_admins`, `scheduled_tasks` et `services` (ou un instantané `persistence`), `authorized_keys`, `connections` et `dns_cache`. Tout champ omis rend le contrôle correspondant `not_assessed`. Remplacez `2026-01-15` par la date de publication de la faiblesse et `CVE-YYYY-NNNNN` par son numéro CVE.

`hunt_for_kev_items` lance la chasse pour chaque élément KEV de `engagement/intel/kev-emergency.json` marqué comme corrigé, et se contente de proposer des mises à jour d'état.

**Où se trouvent les résultats.** `engagement/assets/call-home-telemetry.json` et `engagement/assets/persistence-inventory.json` (avec `"synthetic": false` pour des données réelles), entrées chaînées par hachage dans `engagement/evidence/evidence-manifest.jsonl`, `engagement/findings/post-patch-hunt.json`, `engagement/findings/llm-spend-anomalies.json`, et le rapport dans `engagement/report/`.

**Tier.** Tier 1 pour cet ordinateur et les journaux importés. Tier 2 pour la collecte sur d'autres ordinateurs (assistant authentifié, approbation de la clé d'hôte, aucun mot de passe dans la conversation). Le confinement ne fait pas partie de cette compétence.

**Comment vérifier.** Vérifiez `"synthetic": false` dans le fichier de télémétrie. Dans le rapport, les décomptes de flux sortants doivent correspondre au fichier. Chaque contrôle de chasse doit valoir `pass`, `fail` ou `not_assessed` ; signalez honnêtement chaque `not_assessed` comme une lacune dans ce qui a été examiné. Ne présentez pas `summary.verdict: clean` comme un feu vert lorsque `summary.not_assessed` est supérieur à 0 : indiquez combien de contrôles n'ont pas pu être évalués et pourquoi (généralement, les données n'ont pas été collectées).

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `gui.card_stepper` | Execution Stepper & Live Status | Séquenceur d'exécution & état en direct |
| `help.stepper.title` | Live status | État en direct |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Examiner l'intérieur de vos ordinateurs (contrôles authentifiés) |
| `help.cred.wizard.title` | Look inside your computers | Examiner l'intérieur de vos ordinateurs |
<!-- labels:end -->
