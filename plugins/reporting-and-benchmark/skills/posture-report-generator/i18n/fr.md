<!-- translation: lang=fr source=plugins/reporting-and-benchmark/skills/posture-report-generator/SKILL.md source-sha256=60b288f2917d status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Générateur de rapport de posture

Cette compétence produit le livrable pour lequel toute la mission existe : un rapport qu'un ministre, un directeur général ou un conseil d'administration peut lire en cinq minutes, et qu'un ingénieur système peut appliquer ligne par ligne. Utilisez le modèle `templates/report-template.md`.

**Entrées :** les constats notés (`engagement/findings/`, selon `risk-scoring`), le tableau de bord de `maturity-benchmark`, la matrice de couverture de `engagement-orchestrator` et le fichier de périmètre.

## Structure du rapport

1. **Synthèse pour la direction (1 page, non technique).** La posture globale en langage simple, le chiffre clé (par exemple « 3 Critiques, 9 Élevés »), le tableau de maturité en un coup d'œil, les 3 à 5 points qui comptent le plus, et une seule phrase qui répond honnêtement à la question « sommes-nous en sécurité ? ». Pas de jargon.
2. **Registre des risques.** Chaque constat sur une ligne, trié de Critique à Faible, avec la gravité, les actifs concernés (nombre ou valeurs masquées), l'impact métier, le responsable et l'effort de remédiation. C'est la liste de tâches opérationnelle.
3. **Récits de chemins d'attaque.** Les 2 à 4 chaînes les plus importantes racontées comme une histoire (« un équipement en bordure non corrigé → un administrateur local réutilisé → compromission du domaine »), car les chaînes convainquent la direction bien mieux qu'une simple liste.
4. **Tableau de maturité et évaluation.** Issu de `maturity-benchmark` : notes par domaine, Essential Eight 0–3, couverture des référentiels, état cible.
5. **Feuille de route de remédiation priorisée.** Regroupée en **Maintenant (0–30 jours)**, **Ensuite (1–3 mois)**, **Plus tard (3–12 mois)**, chaque élément étant rattaché à des constats et à un contrôle de référentiel, avec un effort approximatif. Les gains rapides sont mis en avant.
6. **Déclaration de périmètre et de couverture.** Ce qui était dans le périmètre, ce qui a été testé et, tout aussi important, ce qui n'a **pas** été testé, pour que personne n'y lise une couverture qui n'a pas été atteinte.
7. **Annexes.** Détail par constat, méthodologie, outils et versions, index des preuves (expurgé) avec le SHA-256 de chaque fichier, revérifié au moment du rapport (voir « Evidence handling » dans `engagement-orchestrator`), et une note sur le traitement des données : où sont stockées les données de la mission, la durée de conservation et la date de destruction (`docs/DATA-HANDLING.md`).

## Contrat du rapport (ce que produit `tools/build-report.ps1`)

Rédigez ou vérifiez un rapport selon ces règles, que vous le génériez avec `tools/build-report.ps1` ou à la main :

- **Non évalué signifie non noté.** Un domaine sans preuve dans cette exécution est **Non évalué** : sa note est nulle (ni 0, ni la cible), il ne reçoit aucun niveau Essential Eight, et la maturité globale ne fait la moyenne que des domaines évalués (également « Non évalué » si aucun ne l'a été). La section de couverture liste chaque domaine non évalué.
- **Source de vérité de la maturité.** `report/report-model.json` (`maturity_scorecard`) contient le résultat de maturité de l'exécution réelle. Citez la maturité depuis ce fichier, pas depuis un nouveau calcul. `tools/Compare-Engagement.ps1` recherche encore `report/maturity.json`, que le générateur de rapport actuel n'écrit pas ; une comparaison affiche donc la maturité « n/a » jusqu'à ce que cette lacune soit comblée. Dites-le plutôt que d'inventer une tendance.
- **Confirmé ou potentiel.** Le champ `confidence` d'un constat vaut `confirmed (credentialed)`, `likely (credentialed version)` ou `potential` (une déduction à partir d'une bannière de version). Le rapport affiche un badge pour chacun. Lorsqu'une vérification authentifiée confirme une correspondance potentielle, les deux sont fusionnées en un seul constat. Lorsqu'une source faisant autorité (par exemple les données de mise à jour de Microsoft ou la base de paquets Linux) montre que le correctif est installé, le constat potentiel est déplacé vers « Écarté par une vérification authentifiée », avec sa source et la date des données. Ne présentez jamais un constat potentiel comme confirmé.
- **Synthèse authentifiée.** Lorsque la collecte authentifiée a été exécutée, le rapport liste les hôtes vérifiés, les hôtes en échec (et pourquoi : connexion échouée, clé d'hôte non concordante, délai dépassé), les nombres de constats fusionnés et écartés, et la date de chaque source de données de vulnérabilité.
- **Vues des écarts par référentiel.** Pour chaque référentiel de `scope.json` `reporting.frameworks` (ou `--frameworks`), le rapport ajoute une vue des écarts (voir `maturity-benchmark`). Elle porte toujours la mention « Indicateur d'alignement, pas une certification » et ne comporte aucun pourcentage de conformité.
- **États des constats.** `candidate` = signal brut d'un outil ou heuristique en attente de validation par un analyste ; `validated` = observation déterministe en lecture seule ; `confirmed` = confirmé par un analyste. L'automatisation n'écrit que `candidate` ou `validated` ; les constats candidats comptent pour moitié dans la note de maturité indicative et sont comptés comme « en attente de validation par un analyste » dans la synthèse pour la direction.
- **Contexte de risque par constat.** Chaque constat affiche son score CVSS avec `cvss_version` (ou « n/a »), KEV, EPSS et SSVC, ainsi que les identifiants CVE et la justification de gravité lorsqu'ils existent, en utilisant les clés de `risk-scoring` (`kev`, `epss`, `ssvc_decision` avec `ssvc` comme alias historique, `cve`, `severity_rationale` ; voir `tools/templates/finding.template.md`). Les valeurs manquantes s'affichent « non vérifié » / « non évalué », jamais comme une valeur supposée.
- **Le récit IA est soumis à une vérification de provenance.** `assets/llm-attack-narrative.md` n'est intégré que si son enregistrement de provenance (`llm-attack-narrative.provenance.json`) existe, que son SHA-256 correspond et qu'il n'est pas plus ancien que la sortie de corrélation de cette exécution. Sinon, le rapport indique pourquoi il n'a pas été intégré. Le texte intégré est signalé comme généré par IA et encodé en HTML comme toute autre donnée.
- **Une simulation ne remplace jamais le livrable.** `-DryRun` écrit `report/posture-report.dryrun.md` / `.dryrun.html`, avec la bannière « DRY RUN », et ne touche jamais au rapport réel ni à `report/maturity.json`.
- **Les données de démonstration portent une bannière.** Les enregistrements marqués `synthetic: true` sont écartés, sauf si la mission est une démonstration (`scope.demoMode` / `-DemoMode`) ; un rapport de démonstration porte la bannière **DEMO DATA - NOT AN ASSESSMENT** dans tous les formats.

## Deux publics, un seul document

- Commencez par la couche destinée à la direction ; renvoyez le détail dans les annexes. Un lecteur doit pouvoir s'arrêter après la section 1 et connaître la situation.
- Traduisez chaque constat technique en impact métier : « compromission du domaine possible », et pas seulement « compte de service vulnérable au Kerberoasting avec un mot de passe faible ».
- Donnez à la direction **un point de comparaison et une trajectoire**, pas seulement des problèmes : où nous en sommes, à quoi ressemble un niveau professionnel, et le chemin le plus court entre les deux.

## Divulgation des identifiants et classification

Respectez la politique de divulgation de la mission (`scope.reporting.credentialDisclosure`, voir `password-and-credential-audit`) :

- **masked** (par défaut) : aucun texte en clair nulle part ; les secrets ne sont affichés que par leur type ou leur préfixe.
- **values** : les *valeurs* de mots de passe faibles, avec leur fréquence et le contexte de privilège, peuvent figurer dans le corps du rapport, jamais associées à des noms d'utilisateur précis. Idéal pour relever le niveau en interne (« même des administrateurs utilisaient `Password1` ») sans devenir une liste d'identifiants.
- **full** : le texte en clair lié à une identité figure UNIQUEMENT dans une annexe de remédiation distincte et chiffrée (pas dans le rapport principal), exige `disclosureApprovedBy` et est détruit après les réinitialisations.

Apposez la classification (`scope.reporting.classification`, par exemple IN CONFIDENCE) sur chaque page. Tout rapport au-delà de `masked` est sensible : marquez-le, restreignez son accès, et rappelez-vous qu'il ne doit jamais être commité dans git (le `.gitignore` exclut les rapports).

## Niveau de qualité avant livraison

- Chaque constat Critique ou Élevé a une preuve, une correction concrète et une action prête à être confiée à un responsable.
- Les gravités sont cohérentes avec `risk-scoring` ; aucun constat `candidate` ou `validated` n'est présenté comme `confirmed`.
- La déclaration de couverture est honnête et correspond à la matrice de l'orchestrateur.
- Les éléments d'identification n'apparaissent que dans la mesure permise par la politique de divulgation ; rien au-delà de `masked` sans que la politique soit définie, et le texte en clair lié à une identité uniquement dans l'annexe chiffrée. Jamais aucun secret dans la conversation ni dans git.
- Les chiffres concordent : le nombre indiqué dans la synthèse pour la direction est égal à celui du registre.
- Les affirmations correspondent aux preuves : une mesure de sécurité ou un canari n'est déclaré vérifié que si la preuve le montre (pour un canari de détection, une confirmation de l'équipe défensive avec l'identifiant de l'alerte, l'analyste et l'heure). Les domaines non testés indiquent « Non évalué » et ne sont pas notés. Tout enregistrement d'approbation Tier 3 est décrit comme déclaré par l'opérateur, jamais comme un certificat ou une certification de conformité.
- Le récit rédigé par IA est signalé comme généré par IA, relu par une personne et traité comme une donnée (il peut contenir du texte injecté depuis les résultats d'analyse).

Proposez le rapport dans le format dont l'utilisateur a besoin. Pour un livrable Word, PDF ou PowerPoint soigné, confiez le markdown final à la compétence documentaire appropriée (`docx` / `pdf` / `pptx`). Conservez la version maîtresse en markdown dans `engagement/report/`.

## Versions pour d'autres lecteurs et dossier pour l'auditeur

- **Les versions par public** sont construites à partir des mêmes faits que le rapport principal : `board` (une page), `regulator` (choisit les référentiels à partir de `reporting.jurisdictions` et `reporting.sectors`), `insurer` (réponses au questionnaire), `itadmin` (une liste de tâches pour le lundi, également en Markdown) et `auditor` (la page d'accueil HTML du dossier). Voir `report-cli-and-variants` pour les détails.
- **Dossier de preuves pour l'auditeur** (`axoltek.auditor-pack/2`) : un zip contenant le périmètre et l'enregistrement d'autorisation, la méthodologie, les limites, une matrice de preuves par contrôle, des fiches de préparation, les constats, les empreintes des preuves et une page de chaîne de possession. Il permet de détecter toute altération (chaque fichier a un SHA-256 dans le manifeste) ; ce n'est pas une opinion d'audit. Les fichiers de preuves sont exclus sauf demande, car ils peuvent contenir des données personnelles. La compétence `auditor-evidence-pack` couvre la génération, la signature et la remise du dossier.

## Exécuter avec Axoltek

- **Interface graphique :** appuyez sur `gui.btn_run` (« Lancer l'évaluation de sécurité » ; aide `run.controls`). Le rapport est généré à la fin de chaque exécution réelle, dans la langue choisie dans le menu de langue de l'interface. Ouvrez ensuite la carte `gui.card_deliverables` (« 04 · Livrables & hub exécutif » ; aide `deliverables`) : `gui.deliv_html` (tableau de bord interactif), `gui.deliv_md` (rapport technique Markdown) et `gui.deliv_remediation` (plan de remédiation). Dans la même carte :
  - `wiz.fw_title` « Référentiels dans le rapport » (aide `frameworks`) choisit les vues des écarts.
  - `wiz.pack_title` « Dossier de preuves pour l'auditeur » (aide `auditorpack`) génère le dossier : choisissez la langue, cochez `wiz.pack_evidence` uniquement si l'auditeur a besoin des fichiers de preuves, signez éventuellement avec votre clé d'opérateur, puis appuyez sur `wiz.pack_build` et `wiz.pack_download`.
  - Dans la carte « Défense contre les adversaires IA » (`aad.title`), la section `aad.var_title` « Versions du rapport par public » (aide `aad.variants`) génère les versions conseil d'administration, régulateur/auditeur, assureur et administrateur informatique avec `aad.var_build`.
- **Ligne de commande** (PowerShell, depuis la racine du dépôt, après `$env:PYTHONPATH = 'tools'`) :

  ```powershell
  # Full report (same as the GUI run's last step)
  ./tools/build-report.ps1 -EngagementDir ./engagement -Lang en
  # Plan-only preview that never replaces the real report
  ./tools/build-report.ps1 -EngagementDir ./engagement -DryRun
  # Python entry point, with versions for other readers and chosen frameworks
  python -m axoltek.report.cli render ./engagement --lang en --variant board,itadmin --frameworks ISO-27001-2022,SOC2-TSC
  # Auditor evidence pack (evidence files are left out unless you add --include-evidence)
  python -m axoltek.report.cli auditor-pack ./engagement --lang en
  ```

- **Où se trouvent les résultats** (dans le dossier de mission) : `report/posture-report.html`, `report/posture-report.md`, `report/remediation-report.html`, `report/report-model.json`, `report/variant-<name>.html` (plus `report/variant-itadmin.md`), `report/auditor-evidence-pack.zip` et `assets/attack-graph.json`. Une simulation écrit uniquement `report/posture-report.dryrun.md` et `.dryrun.html`. La table de masquage des identités est conservée dans `assets/report-mask-map.json`, hors de `report/`, pour éviter qu'elle soit partagée par erreur.
- **Tier :** aucun n'est nécessaire. Générer un rapport lit uniquement le dossier de mission et ne contacte jamais de cible. Les résultats authentifiés qu'il affiche ont été collectés auparavant au Tier 2.
- **Vérifier le résultat :** le nombre indiqué dans la synthèse pour la direction est égal à celui du registre des risques ; les domaines non testés indiquent « Non évalué » ; aucun constat `potential` ne porte de badge confirmé ; une mission de démonstration porte la bannière DEMO DATA ; pour le dossier, la commande affiche une ligne « Pack SHA-256 ». Revérifiez un dossier avec :

  ```powershell
  python -c "import sys; from axoltek.report.auditor_pack import verify_pack; r = verify_pack(sys.argv[1]); print(r['ok'], r['pack_sha256_ok'], r['signature'])" ./engagement/report/auditor-evidence-pack.zip
  ```

  `True True absent` signifie que chaque fichier concorde et que le dossier n'est pas signé.

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Lancer, Arrêt d'urgence et Recommencer |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
| `gui.deliv_html` | Interactive HTML Dashboard | Tableau de bord HTML interactif |
| `gui.deliv_md` | Technical Markdown Report | Rapport technique Markdown |
| `gui.deliv_remediation` | Remediation Plan (Tier 1 & 2) | Plan de remédiation (Tier 1 & 2) |
| `wiz.fw_title` | Frameworks in the report | Référentiels dans le rapport |
| `help.frameworks.title` | Frameworks in the report | Référentiels dans le rapport |
| `wiz.pack_title` | Findings pack for an auditor | Dossier des constats pour l'auditeur |
| `help.auditorpack.title` | Auditor evidence pack | Dossier de preuves pour l'auditeur |
| `wiz.pack_evidence` | Include the evidence files | Inclure les fichiers de preuves |
| `wiz.pack_build` | Build auditor evidence pack | Générer le dossier de preuves pour l'auditeur |
| `wiz.pack_download` | Download the pack | Télécharger le dossier |
| `aad.title` | AI-Adversary Defence | Défense contre les adversaires IA |
| `aad.var_title` | Audience versions of the report | Versions du rapport par public |
| `help.aad.variants.title` | Report versions for different readers | Versions du rapport pour différents lecteurs |
| `aad.var_build` | Build selected versions | Générer les versions sélectionnées |
<!-- labels:end -->
