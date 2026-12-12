<!-- translation: lang=fr source=plugins/resilience-and-response/skills/backup-and-ransomware-resilience/SKILL.md source-sha256=65c4762fe0c4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Sauvegardes et résilience face aux rançongiciels

La seule mesure honnête de la résilience face aux rançongiciels est de savoir si l'organisation peut restaurer, assez vite, à partir de copies que l'attaquant ne peut pas atteindre. Cette compétence évalue cette capacité de reprise en examinant la conception des sauvegardes, leur couverture et, surtout, la preuve que des restaurations ont réellement été testées. Une sauvegarde jamais restaurée est un espoir, pas une mesure de sécurité.

**Prérequis :** le périmètre est validé ; les systèmes de sauvegarde concernés, l'inventaire des systèmes critiques et les comptes rendus de tests de restauration sont indiqués dans `engagement/scope.md`, et vous travaillez sous `safety-ruleset`. Examiner la configuration des sauvegardes, la documentation et les preuves de tests de restauration relève du Tier 1 (lecture seule, autonome). **La résilience s'évalue UNIQUEMENT par examen.** Simuler un rançongiciel, chiffrer ou supprimer de vraies données, déployer un logiciel malveillant de test ou déclencher un événement destructeur dans l'environnement est interdit à tous les tiers, sans exception.

## Évaluer la conception des sauvegardes selon la règle 3-2-1-1-0

Examinez la conception, preuves de configuration et de documentation à l'appui :

- **3 copies, 2 supports, 1 hors site** : au moins trois copies des données, sur deux types de supports différents, dont une conservée hors site. Confirmez-le à partir de la configuration, pas de la brochure du fournisseur.
- **1 hors ligne / immuable** : au moins une copie isolée (air gap) ou immuable (WORM / verrouillage d'objet), pour qu'un attaquant disposant d'un accès au domaine ne puisse ni la chiffrer ni la supprimer.
- **0 erreur de restauration** : les restaurations ont été testées et se terminent proprement. C'est le chiffre le plus important et celui qui manque le plus souvent.

## Évaluer la couverture, les objectifs et la protection du système de sauvegarde

- **Couverture.** Confirmez que les sauvegardes incluent réellement les systèmes et données critiques dont dépend l'activité (identité, applications clés, bases de données, configuration et données cloud), et pas seulement les serveurs de fichiers faciles.
- **RPO/RTO face aux besoins.** Comparez les objectifs de point et de délai de reprise avec la tolérance déclarée de l'activité. Un RPO de 24 heures sur un système qui ne peut pas perdre une heure est un constat, aussi bonnes que soient les sauvegardes par ailleurs.
- **Protéger le système de sauvegarde lui-même.** Les sauvegardes sont une cible de choix pour les rançongiciels : vérifiez des identifiants distincts, que l'infrastructure de sauvegarde n'est pas jointe au même AD qu'elle protège, la MFA sur les consoles de sauvegarde et un accès réseau restreint. Les attaquants suppriment les sauvegardes avant de chiffrer.

## Évaluer les restaurations testées (la preuve décisive)

- Exigez la preuve de restaurations réellement effectuées : dates, périmètre, auteur, durée, et respect ou non du RTO. Préférez les exercices de reprise complète en environnement isolé aux vérifications ponctuelles d'un seul fichier.
- Confirmez que la procédure testée correspond à ce que suppose le plan de réponse aux incidents ; cela renvoie directement à `incident-response-readiness`, où la reprise est une phase du cycle de vie.
- Approche menée par l'équipe, à titre d'illustration : examinez les rapports du produit de sauvegarde, les réglages d'immuabilité et de verrouillage d'objet, et les comptes rendus d'exercices de restauration. Aucun outil ne déclenche ni ne chiffre quoi que ce soit ; les conclusions sur la résilience proviennent de la configuration et des preuves.

## Consigner les constats

Écrivez chaque constat dans `engagement/findings/` selon le schéma `risk-scoring` : quoi, où (référence masquée du système ou du dépôt), preuve (extrait de configuration, réglage d'immuabilité ou compte rendu de test de restauration, jamais le résultat d'une attaque simulée), impact métier (données irrécupérables, RTO dépassé, sauvegardes supprimables par un intrus), remédiation et références : ASD Essential Eight « Regular Backups » (niveau de maturité 0-3) ; NIST CSF 2.0 Recover ; CIS Control 11 (Data Recovery) ; NZISM ; NZ PSR. Dédoublonnez par cause racine et marquez les éléments non vérifiés comme `candidate` (plausibles).

## Garde-fous

- Ne simulez jamais de rançongiciel, ne chiffrez ni ne supprimez jamais de vraies données et ne déclenchez jamais d'événement destructeur (interdit à tous les tiers). La résilience se juge sur la conception, la configuration et les preuves de tests de restauration ; rien ici ne déclenche quoi que ce soit.
- Lecture seule du début à la fin : ne lancez pas de restauration qui écraserait la production, ne modifiez ni les planifications de sauvegarde ni la durée de conservation pendant l'évaluation.
- N'exportez pas de données de sauvegarde hors site ; travaillez à partir de rapports et d'échantillons masqués convenus, et traitez tout secret capté selon `safety-ruleset`. Consignez les étapes d'examen dans `activity-log.md`.
- Liens : `incident-response-readiness` pour la phase de reprise ; notation via `risk-scoring`, comparaison via `maturity-benchmark`, et compte rendu à `engagement-orchestrator`.

## Exécuter avec Axoltek

**Méthodologie uniquement, sans automatisation intégrée pour l'examen des sauvegardes lui-même.** Aucun collecteur Axoltek ne lit aujourd'hui les produits de sauvegarde, les réglages d'immuabilité ou de verrouillage d'objet, ni les comptes rendus de tests de restauration. Les contrôles authentifiés Tier 2 (`credentialed-host-collection`) lisent les paramètres de mise à jour et de sécurité des ordinateurs Windows et Linux ; ils n'inspectent pas les tâches de sauvegarde. Faites cet examen à la main en suivant les étapes ci-dessus, puis utilisez Axoltek pour consigner, rattacher aux référentiels et transmettre les résultats.

**Obtenir les preuves.** Demandez à l'utilisateur d'ouvrir lui-même la console de sauvegarde et d'exporter dans un fichier les rapports de tâches, de couverture, d'immuabilité et d'exercices de restauration. Ne lui demandez jamais de communiquer le mot de passe de la console de sauvegarde ou d'un compte de service, et n'en saisissez jamais dans une commande. Si un rapport contient des secrets ou des données personnelles, masquez-les avant de les placer dans `engagement/evidence/`.

**Via l'interface graphique.** Ouvrez l'interface (`easy-gui.bat` sous Windows, `./easy-gui.sh` sous Linux/macOS) et allez à la carte **04 · Livrables & hub exécutif** (clé de libellé `gui.card_deliverables`, aide `deliverables`).

1. Sous **Référentiels dans le rapport** (`wiz.fw_title`, aide `frameworks`), cochez les référentiels qui couvrent les sauvegardes, par exemple ASD Essential Eight (Regular backups), NIST CSF 2.0 (Recover) et CIS Controls v8 (Control 11), puis appuyez sur **Enregistrer le choix des référentiels** (`wiz.fw_save`). Cela rattache les constats aux mesures de sécurité. Ce n'est ni une certification ni un avis de conformité.
2. Sous **Dossier de preuves pour l'auditeur** (`wiz.pack_title`, aide `auditorpack`), appuyez sur **Générer le dossier de preuves pour l'auditeur** (`wiz.pack_build`) pour remettre à un auditeur vos preuves de tests de restauration avec des empreintes permettant de détecter toute altération. Cochez **Inclure les fichiers de preuves** uniquement si l'auditeur en a besoin et que vous êtes autorisé à les communiquer.

**En ligne de commande.** Depuis le dossier `tools` :

| Tâche | Commande |
|---|---|
| Rapport avec les référentiels de sauvegarde | `python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,NIST-CSF-2.0,CIS-Controls-v8` |
| Version pour le conseil d'administration ou l'assureur | ajoutez `--variant board` ou `--variant insurer` (les assureurs demandent des restaurations testées) |
| Dossier de preuves pour l'auditeur | `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ASD-Essential-Eight,NIST-CSF-2.0 --lang en` |
| Liste de contrôle de conservation des journaux (partagée avec la réponse aux incidents) | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |

**Où se trouvent les résultats.** Vos constats vont dans `engagement/findings/`, les exports justificatifs dans `engagement/evidence/`. Le rapport est écrit dans `engagement/report/posture-report.html` (et `.md`), le dossier dans `engagement/report/auditor-evidence-pack.zip`, la liste de contrôle de conservation dans `engagement/response/log-retention-assessment.json`.

**Tier.** Tier 1 : examen de la configuration et des documents uniquement. Rien ici ne restaure, ne chiffre, ne supprime ni ne simule d'attaque.

**Comment vérifier.** Ouvrez le rapport et vérifiez que chaque constat de sauvegarde apparaît avec son rattachement Essential Eight / CSF / CIS et le bon niveau de confiance (une restauration dont vous avez vu la preuve est confirmée ; une affirmation sans compte rendu de restauration reste `candidate`). Ouvrez le dossier de preuves et confirmez que son manifeste liste les fichiers de tests de restauration que vous avez ajoutés.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
| `wiz.fw_title` | Frameworks in the report | Référentiels dans le rapport |
| `help.frameworks.title` | Frameworks in the report | Référentiels dans le rapport |
| `wiz.fw_save` | Save framework choice | Enregistrer le choix des référentiels |
| `wiz.pack_title` | Findings pack for an auditor | Dossier des constats pour l'auditeur |
| `help.auditorpack.title` | Auditor evidence pack | Dossier de preuves pour l'auditeur |
| `wiz.pack_build` | Build auditor evidence pack | Générer le dossier de preuves pour l'auditeur |
<!-- labels:end -->
