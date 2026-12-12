<!-- translation: lang=fr source=plugins/reporting-and-benchmark/skills/report-cli-and-variants/SKILL.md source-sha256=c7dc16b27bc8 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Rapport en ligne de commande et versions par public

Chaque exécution d'Axoltek se termine par un rapport, mais vous en avez souvent besoin à nouveau : dans une autre langue, pour un autre lecteur, avec d'autres référentiels, ou après qu'un analyste a modifié un constat. La reconstruction est sûre et rapide, car elle lit uniquement le dossier de mission. Elle ne contacte jamais de cible ; elle ne nécessite donc aucun tier ni nouvelle autorisation.

Utilisez `posture-report-generator` pour savoir ce qu'un bon rapport doit dire. Utilisez cette compétence pour savoir **comment produire les fichiers**.

## Ce que vous pouvez produire

| Sortie | À quoi elle sert | Fichier dans le dossier de mission |
|---|---|---|
| Rapport de posture | Le livrable complet : synthèse pour la direction, registre des risques, chemins d'attaque, maturité, feuille de route, couverture | `report/posture-report.html`, `report/posture-report.md` |
| Plan de remédiation | Des étapes en langage simple par ordre de priorité (Tier 1 guidé, Tier 2 assisté, relecture avant exécution) | `report/remediation-report.html` |
| Modèle de faits | Chaque chiffre affiché par le rapport, au format JSON ; d'autres outils le lisent | `report/report-model.json` |
| Version `board` | Une page pour les administrateurs : les quelques points qui comptent | `report/variant-board.html` |
| Version `regulator` | Pour un régulateur ou un auditeur ; choisit les référentiels à partir de `reporting.jurisdictions` et `reporting.sectors` dans `scope.json` | `report/variant-regulator.html` |
| Version `insurer` | Réponses aux questions courantes de l'assurance cyber | `report/variant-insurer.html` |
| Version `itadmin` | Une liste de tâches du lundi matin pour l'administrateur informatique | `report/variant-itadmin.html`, `report/variant-itadmin.md` |
| Version `auditor` | La page d'accueil HTML du dossier de preuves pour l'auditeur | `report/variant-auditor.html` |

Toutes les versions sont construites à partir du même modèle de faits ; leurs chiffres concordent donc toujours avec le rapport principal. L'interface propose les versions conseil d'administration, régulateur/auditeur, assureur et administrateur informatique ; la page d'accueil `auditor` se construit en ligne de commande.

## Langues

Le texte du rapport peut être produit en `en`, `es`, `fr`, `de`, `it`, `pt`, `ja`, `ko`, `zh-Hans` et `zh-Hant`. Les titres, libellés et bannières proviennent du catalogue de chaînes relu. Les identifiants de contrôles, les attributions de référentiels, les commandes et les noms de fichiers restent en anglais. Les intitulés des contrôles des référentiels sont pour l'instant des données en anglais (des intitulés par langue sont prévus dans les fichiers de données des contrôles) ; un rapport traduit peut donc afficher un intitulé de contrôle en anglais à côté de titres traduits. Indiquez au lecteur que c'est normal.

## Masquage (qui peut voir les noms)

Sauf si `scope.json` règle `reporting.credentialDisclosure` sur `full`, les noms de comptes, les noms de réseaux Wi-Fi et les noms d'hôtes trouvés pendant la mission sont remplacés par des jetons stables comme `ACCT-01`, `SSID-01` et `HOST-01` dans chaque fichier de rapport et chaque version. La table de correspondance des jetons est écrite dans `assets/report-mask-map.json`, hors de `report/`, pour éviter qu'elle soit partagée par erreur. Conservez-la auprès de l'évaluateur. Ne passez pas à `full` simplement pour rendre un rapport « plus lisible » ; cela exige l'approbation décrite dans `posture-report-generator`.

## Exécuter avec Axoltek

- **Interface graphique :**
  - Le rapport est généré automatiquement à la fin d'une exécution (`gui.btn_run`, « Lancer l'évaluation de sécurité » ; aide `run.controls`) dans la langue choisie dans le menu de langue de l'interface.
  - Ouvrez les fichiers dans la carte `gui.card_deliverables` (« 04 · Livrables & hub exécutif » ; aide `deliverables`).
  - Générez les versions par lecteur dans la carte « Défense contre les adversaires IA » (`aad.title`), section `aad.var_title` « Versions du rapport par public » (aide `aad.variants`) : cochez `aad.var_board`, `aad.var_regulator`, `aad.var_insurer` ou `aad.var_itadmin`, puis appuyez sur `aad.var_build`. Un rapport terminé est d'abord nécessaire.
  - Choisissez les vues des écarts par référentiel dans `wiz.fw_title` « Référentiels dans le rapport » (aide `frameworks`), puis reconstruisez.
- **Ligne de commande** (PowerShell, depuis la racine du dépôt, après `$env:PYTHONPATH = 'tools'`) :

  ```powershell
  # Full rebuild in Spanish, plus board and IT-admin versions
  python -m axoltek.report.cli render ./engagement --lang es --variant board,itadmin
  # Every version at once
  python -m axoltek.report.cli render ./engagement --variant all
  # Gap views for chosen frameworks (exact keys; an unknown key stops with exit code 2)
  python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,PCI-DSS-4.0.1
  # Rebuild without updating the finding lifecycle (safe for a quick look)
  python -m axoltek.report.cli render ./engagement --no-lifecycle-write
  # Facts only
  python -m axoltek.report.cli model ./engagement
  # The PowerShell wrapper used by the runner (adds the dry-run file names)
  ./tools/build-report.ps1 -EngagementDir ./engagement -Lang fr -Variant board
  ./tools/build-report.ps1 -EngagementDir ./engagement -DryRun
  ```

  `--demo-mode` (ou `-DemoMode`) est réservé aux données d'exemple fournies ; il ajoute la bannière DEMO DATA. Ne l'utilisez jamais sur une mission réelle.
- **Où se trouvent les résultats :** voir le tableau ci-dessus. Une simulation écrit uniquement `report/posture-report.dryrun.md` et `.dryrun.html` et ne remplace jamais le rapport réel. Les détails des constats (titres, descriptions, étapes de correction) restent en anglais dans toutes les langues, et chaque rapport traduit l'indique près du début ; dites au lecteur que c'est normal.
- **Tier :** aucun n'est nécessaire. La reconstruction lit uniquement le dossier de mission.
- **Vérifier le résultat :**
  1. La commande affiche une ligne par fichier écrit ; ouvrez chacun d'eux.
  2. Le nombre de constats de la synthèse pour la direction est égal à celui du registre des risques dans `report/report-model.json`.
  3. Recherchez dans une copie partagée un vrai nom d'hôte ou de compte de la mission ; avec le masquage activé, vous ne devez trouver que des jetons.
  4. Les domaines non testés par l'exécution indiquent « Non évalué » ; les vues des écarts indiquent « Indicateur d'alignement, pas une certification ».

## Règles

- Reconstruisez, ne modifiez pas à la main. Si un chiffre est faux, corrigez le fichier de constat ou l'état de l'analyste, puis reconstruisez, pour que le modèle de faits et toutes les versions restent alignés.
- Partagez la version la plus courte qui répond à la question du lecteur. Le conseil d'administration n'a pas besoin des noms d'hôtes ; l'administrateur informatique, si.
- Chaque rapport contient des détails sensibles sur le réseau. Ne commitez jamais de rapports dans git et ne collez jamais leur contenu dans une conversation avec un service cloud sans l'accord de l'utilisateur.

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Lancer, Arrêt d'urgence et Recommencer |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
| `aad.title` | AI-Adversary Defence | Défense contre les adversaires IA |
| `aad.var_title` | Audience versions of the report | Versions du rapport par public |
| `help.aad.variants.title` | Report versions for different readers | Versions du rapport pour différents lecteurs |
| `aad.var_board` | Board | Direction |
| `aad.var_regulator` | Regulator / auditor | Régulateur / auditeur |
| `aad.var_insurer` | Insurer | Assureur |
| `aad.var_itadmin` | IT admin | Administrateur informatique |
| `aad.var_build` | Build selected versions | Générer les versions sélectionnées |
| `wiz.fw_title` | Frameworks in the report | Référentiels dans le rapport |
<!-- labels:end -->
