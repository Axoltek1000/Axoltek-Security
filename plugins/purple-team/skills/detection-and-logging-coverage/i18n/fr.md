<!-- translation: lang=fr source=plugins/purple-team/skills/detection-and-logging-coverage/SKILL.md source-sha256=c1f18898290f status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Couverture de détection et de journalisation

La prévention finit toujours par échouer ; la vraie question est donc de savoir si l'environnement peut voir l'attaquant une fois qu'il est à l'intérieur. Cette compétence mesure la détection honnêtement : quelles sources de journaux existent, lesquelles manquent, si le SIEM/EDR les ingère réellement et alerte, et quelle part de la matrice ATT&CK est vraiment couverte, et pas seulement sous licence.

**Prérequis :** le périmètre est validé ; les sources de journaux, les locataires SIEM/EDR et les dépôts de règles de détection concernés sont nommés dans `engagement/scope.md` ; vous travaillez sous `safety-ruleset`. Examiner la configuration de journalisation, les chaînes de collecte et le contenu de détection relève du Tier 1 (lecture seule, autonome). Générer de la télémétrie réelle pour tester une détection est intrusif et relève de `adversary-emulation-and-attack-mapping` en Tier 2 (approbation humaine explicite). Ne désactivez jamais la journalisation, ne supprimez jamais de journaux, et aucune action destructive ou d'exfiltration (interdit à tous les niveaux).

## Inventorier les sources de journaux et trouver les lacunes

- Recensez les sources par domaine : postes de travail (EDR, Sysmon, journalisation PowerShell / blocs de script), Active Directory et identité (journaux de sécurité des contrôleurs de domaine, connexions et audit Entra), cloud (audit du plan de contrôle et du plan de données) et réseau (pare-feu, DNS, proxy, NetFlow).
- Pour chacune, vérifiez qu'elle est activée, transmise, analysée et conservée assez longtemps. Une source qui journalise localement sans jamais atteindre le SIEM est un angle mort.
- Signalez les lacunes classiques : pas de journalisation des processus et lignes de commande, journalisation PowerShell désactivée, DNS et proxy non collectés, journaux d'audit cloud désactivés ou à rétention courte.

## Évaluer le SIEM/EDR et la qualité des règles de détection

- Vérifiez que l'ingestion aboutit réellement et que les données sont interrogeables ; contrôlez l'analyse (parsing) pour que les champs soient exploitables. Une analyse défaillante neutralise silencieusement de bonnes règles.
- Examinez le contenu de détection : les règles sont-elles reliées à des techniques ATT&CK, ajustées contre les faux positifs, et envoient-elles leurs alertes vers une file surveillée ?
- Distinguez « une règle existe » de « la règle se déclencherait et serait traitée ». La fatigue d'alerte et les files non surveillées sont des constats à part entière.

## Mesurer la couverture par rapport à ATT&CK

- Construisez une carte de couverture des tactiques et techniques ATT&CK pertinentes pour l'environnement, pondérée par le comportement probable de l'adversaire plutôt que par un simple décompte.
- Outils exécutés par l'équipe, à titre d'exemple : Sigma / sigma-cli (règles de détection portables et relisibles), MITRE ATT&CK Navigator (cartes de couverture), DeTT&CT (notation des sources de données et des détections), Wazuh (SIEM/XDR ouvert pour une télémétrie de référence). Notez l'outil et sa version ; ces outils soutiennent l'examen et n'attaquent rien.
- Associez cette compétence à `adversary-emulation-and-attack-mapping` : émulez une technique, puis vérifiez ici si la source de journaux l'a captée et si la détection s'est déclenchée.

## Consigner les constats

Écrivez chaque constat dans `engagement/findings/` selon le schéma `risk-scoring` : quoi, où (nombre de sources ou d'hôtes masqué, locataire), preuve (extrait de configuration, score de couverture, ou identifiant d'outil avec votre note), impact métier (ce qu'un attaquant pourrait faire sans être vu), remédiation (activer la source, corriger la transmission ou l'analyse, ajouter ou ajuster une détection) et références (identifiants de techniques MITRE ATT&CK, NIST CSF 2.0 Détecter, CIS Controls 8 « Audit Log Management » et 13 « Network Monitoring and Defense », journalisation et audit des événements NZISM).

## Exécuter avec Axoltek

Axoltek aide de trois façons : il rédige des projets de règles de détection pour chaque constat lorsqu'il construit le rapport, il dispose d'un leurre Tier 3 qui vérifie si une commande inoffensive est journalisée et déclenche une alerte, et il relie les constats aux référentiels que vous choisissez. Il ne se connecte ni à votre SIEM ni à votre EDR et ne déploie jamais de règle.

**Dans l'interface (lancez le tableau de bord avec `tools/easy-run.ps1 -Gui`) :**

1. Carte **« 04 · Livrables & hub exécutif »** (libellé `gui.card_deliverables`, aide `deliverables`) → **« Rapport technique Markdown »** (libellé `gui.deliv_md`) : contient les règles Sigma et SIEM générées à côté des constats.
2. Choix des référentiels du rapport (libellé `wiz.fw_title`, aide `frameworks`) : choisissez les référentiels auxquels les constats sont reliés. Cela montre comment les constats se rapportent aux mesures de sécurité. Ce n'est ni une certification, ni un audit, ni un avis de conformité.
3. Pack de preuves pour l'auditeur (libellé `wiz.pack_title`, aide `auditorpack`) : une archive zip pour votre auditeur contenant le périmètre, la méthode, les constats reliés et des empreintes des preuves permettant de détecter toute altération.
4. Pour vérifier que la journalisation fonctionne vraiment de bout en bout, utilisez la tâche Tier 3 `T3-PURPLE-TELEMETRY-01` (carte **« 02 · Niveau d'exécution & gouvernance »**, aide `tier.tasks`). Cette étape relève de `adversary-emulation-and-attack-mapping`.
5. La carte **« Outils de sécurité »** (libellé `gui.card_tools`, aide `tools`) peut installer les outils d'examen cités plus haut (sigma-cli, ATT&CK Navigator, DeTT&CT, Wazuh).

**En ligne de commande :**

```powershell
# Build the report; this also writes the detection rules and the attack graph
./tools/build-report.ps1 -EngagementDir ./engagement
python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,PCI-DSS-4.0.1

# Auditor evidence pack for the mapped findings
python -m axoltek.report.cli auditor-pack ./engagement --frameworks ISO-27001-2022 --lang en
```

Le pack de règles intégré Agentic Intrusion et l'empreinte des scanners IA dans les journaux sont traités par `detection-as-code-and-sigma`.

**Où se trouvent les résultats (dossier de la mission) :**

- `assets/detections/sigma/<finding-id>.yml` : une règle Sigma portable par constat.
- `assets/detections/sentinel/<finding-id>.kql` et `assets/detections/splunk/<finding-id>.spl` : la même règle sous forme de requêtes Microsoft Sentinel et Splunk.
- `assets/remediation/` : scripts de correction à relire avant exécution (jamais exécutés automatiquement).
- `report/auditor-evidence-pack.zip` : le pack pour l'auditeur (chemin par défaut).

**Niveau :** produire les rapports, les règles et le pack relève du Tier 1 (aucune cible n'est touchée). Générer de la télémétrie réelle relève du Tier 3 dans Axoltek.

**Comment vérifier le résultat :**

- Comptez les fichiers de `assets/detections/sigma/` : il doit y en avoir un par constat.
- Considérez chaque règle générée comme un **brouillon**. Lisez-la, testez-la dans un espace SIEM hors production et ajustez-la avant tout déploiement. Une règle générée ne prouve pas que la couverture existe.
- Ne déclarez une couverture que pour les règles déployées, déclenchées lors d'un test et arrivées dans une file surveillée.

## Garde-fous

- Lecture seule du début à la fin : examinez la configuration et le contenu ; ne désactivez jamais la journalisation, ne supprimez jamais de journaux et ne modifiez pas les règles de détection en production pendant l'évaluation.
- N'exportez pas de journaux bruts hors site ; travaillez sur place ou avec des échantillons masqués convenus, et traitez tout secret capté selon `safety-ruleset` (masquer, ne jamais coller).
- Générer de la télémétrie de test relève du Tier 2 : confiez-le à `adversary-emulation-and-attack-mapping`. Consignez chaque action dans `activity-log.md` ; faites remonter toute étape incertaine via `engagement-orchestrator`.

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `gui.deliv_md` | Technical Markdown Report | Rapport technique Markdown |
| `wiz.fw_title` | Frameworks in the report | Référentiels dans le rapport |
| `wiz.pack_title` | Findings pack for an auditor | Dossier des constats pour l'auditeur |
| `gui.card_tools` | Security Tools | Outils de sécurité |
<!-- labels:end -->
