<!-- translation: lang=fr source=plugins/reporting-and-benchmark/skills/maturity-benchmark/SKILL.md source-sha256=38bbe455a1bb status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Évaluation de maturité

Une liste de constats indique ce qui ne va pas. Une évaluation de maturité indique à la direction **où se situe l'organisation par rapport à une norme reconnue et ce qu'il faut pour combler l'écart**, c'est-à-dire ce sur quoi un dirigeant peut agir et ce qu'il peut suivre dans le temps.

## Référentiels de rattachement

Utilisez les référentiels pertinents pour l'organisation. Pour une agence gouvernementale néo-zélandaise, commencez par les deux premiers :

- **NZISM** (NZ Information Security Manual) : la base de référence des mesures de sécurité de l'information de l'administration néo-zélandaise.
- **NZ PSR** (Protective Security Requirements) : exigences de gouvernance, de sécurité du personnel, de sécurité physique et de sécurité de l'information.
- **CIS Controls v8** : 18 mesures, utiles pour une base technique concrète et priorisée (groupes de mise en œuvre IG1–IG3).
- **ASD Essential Eight** : huit mesures d'atténuation avec un modèle de maturité de 0 à 3 ; un tableau de bord excellent, direct et lisible par un conseil d'administration (correctifs, MFA, contrôle des applications, restriction des droits d'administration, durcissement des macros et d'Office, sauvegardes).
- **NIST CSF 2.0** : six fonctions (Govern, Identify, Protect, Detect, Respond, Recover) pour un récit destiné à la direction.

Rattachez chaque constat à au moins un identifiant de contrôle des référentiels utilisés (consignez-le dans le champ `framework_refs` du constat). L'absence compte aussi : un contrôle exigé par la norme dont vous n'avez trouvé aucune preuve constitue en soi un écart.

### Vues des écarts par référentiel (indicateurs d'alignement, pas une certification)

En plus du score de maturité par domaine, Axoltek peut rattacher les constats et les résultats de vérifications aux contrôles d'un référentiel et afficher une **vue des écarts** pour chacun. Les clés exactes des référentiels sont :

| Clé | Référentiel |
|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022 (annexe A et clauses 4 à 10) |
| `SOC2-TSC` | SOC 2 Trust Services Criteria |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 |
| `NIST-CSF-2.0` | NIST CSF 2.0 (également le « pivot » par lequel les autres référentiels se relient) |
| `NZ-Privacy-Act-2020` | NZ Privacy Act 2020 (les principes de protection de la vie privée ont été déplacés ici depuis `NZISM-NZPA`) |
| `GDPR` | RGPD de l'UE |
| `MX-LFPDPPP-2025` | LFPDPPP 2025 (Mexique) |
| `NZISM-NZPA` | NZISM |
| `HIPAA-Security` | HIPAA Security Rule |
| `ASD-Essential-Eight` | ASD Essential Eight |
| `CIS-Controls-v8` | CIS Controls v8 |
| `NZ-PSR` | NZ Protective Security Requirements |

Chaque ligne de contrôle reçoit exactement un état. Expliquez-les à l'utilisateur avec des mots simples :

- **Écart constaté** : un constat ou une vérification en échec désigne directement ce contrôle.
- **Aucun écart constaté dans le périmètre testé** : les vérifications rattachées ont été exécutées et ont réussi. Cela ne signifie pas que le contrôle est « satisfait » pour toute l'organisation.
- **Preuves techniques uniquement** : une partie du contrôle peut être testée, et cette partie a réussi. Le reste dépend de personnes, de politiques ou de documents.
- **Aucun constat enregistré (couverture inconnue)** : des vérifications sont rattachées, mais rien n'indique qu'elles ont été exécutées.
- **Non évalué** : rien dans cette exécution ne l'a testé.
- **Hors analyse technique - preuves à fournir par l'organisation** : un outil d'analyse ne peut pas le tester (par exemple une politique ou une serrure physique).
- **Non évalué : aucun hôte du périmètre n'est marqué comme environnement de données de titulaires de carte** (PCI uniquement) : aucun hôte du périmètre n'est marqué comme faisant partie de l'environnement des données de titulaires de carte (`scope.json` `reporting.cde`).

Règles d'honnêteté que l'outil applique et que vous devez respecter dans vos propres formulations :

- Seule une preuve **directe** fixe un état. Les lignes « Peut-être lié (via le pivot NIST CSF) » sont affichées pour le contexte et ne modifient jamais un état.
- Il n'y a **aucun pourcentage de conformité**. Le seul chiffre est la *couverture technique* : la part des contrôles techniquement évaluables qui ont réellement été testés.
- N'écrivez jamais « conforme », « certifié », « attestation », « rapport SOC 2 », « analyse ASV » ou « SoA ». Une vue des écarts est un indicateur d'alignement, pas un audit, une certification ou un avis de conformité. Les vues PCI précisent aussi qu'il ne s'agit ni d'une analyse ASV ni d'une évaluation QSA.
- Les intitulés des contrôles et les textes des règles sont aujourd'hui des données en anglais. Des intitulés traduits sont prévus, contrôle par contrôle, dans les fichiers de données ; d'ici là, le rapport affiche l'intitulé anglais à côté de l'interface traduite.

## Notation de la maturité par domaine

Notez chaque domaine sur une échelle simple et défendable de 0 à 5 (ou réutilisez l'échelle 0–3 d'Essential Eight lorsqu'elle s'applique). Conservez la grille dans le rapport pour que les notes soient reproductibles :

| Niveau | Signification |
|---|---|
| 0 | Absent : mesure inexistante. |
| 1 | Initial : ponctuel, incohérent, non documenté. |
| 2 | En développement : partiellement déployé, des lacunes subsistent. |
| 3 | Défini : mis en œuvre et documenté sur la majeure partie du parc. |
| 4 | Géré : appliqué de façon cohérente, mesuré, exceptions suivies. |
| 5 | Optimisé : amélioré en continu, testé (par exemple red/purple team), automatisé. |

Domaines suggérés : Identité et accès, Réseau et segmentation, Gestion des vulnérabilités et des correctifs, Postes et appareils, Cloud et SaaS, Exposition externe et résilience DDoS/bots, Journalisation, détection et réponse, Sauvegarde et reprise, Gouvernance et politique. Déduisez la note de chaque domaine de ses constats (un constat Critique plafonne le domaine à un niveau bas) et des preuves positives de mesures qui fonctionnent.

## Résultats

1. **Tableau de bord** : un tableau domaine × niveau actuel × niveau cible, plus la ligne Essential Eight 0–3 et la couverture des groupes CIS IG. C'est l'évaluation que la direction suit de trimestre en trimestre.
2. **Principaux écarts pour atteindre un niveau professionnel** : les actions précises et priorisées qui font progresser les domaines les plus faibles, rattachées aux constats qui les justifient et à un contrôle de référentiel. Formulez-les ainsi : « pour faire passer Identité de 2 à 3, faites X, Y, Z ».
3. **À quoi ressemble une bonne situation** : une courte description de l'état cible pour chaque domaine faible, pour que l'équipe connaisse la destination, et pas seulement la prochaine étape.

## Règles

- Soyez honnête sur la couverture : ne notez que les domaines que la mission a réellement évalués ; marquez les autres « non évalué » et ne suggérez pas une note que vous ne pouvez pas justifier.
- Une évaluation est une photographie à un instant donné : datez-la et consignez le périmètre qu'elle reflète, pour que la prochaine évaluation permette une comparaison équitable.
- Rattachez chaque amélioration recommandée à un contrôle et à un constat ; évitez les conseils génériques que l'équipe ne peut pas relier à une preuve.
- Les résultats authentifiés (Tier 2, collectés avec une connexion WinRM ou SSH) constituent une preuve plus solide que des déductions à partir de bannières. Un constat marqué *confirmé (authentifié)* peut plafonner un domaine ; une correspondance *potentielle* (bannière de version) doit être décrite comme « possible » tant qu'elle n'est pas confirmée ou écartée.

## Exécuter avec Axoltek

- **Interface graphique :** le tableau de maturité fait partie de chaque rapport. Lancez l'évaluation (`gui.btn_run`, « Lancer l'évaluation de sécurité » ; aide `run.controls`), puis ouvrez la carte `gui.card_deliverables` (« 04 · Livrables & hub exécutif » ; aide `deliverables`). Pour choisir les référentiels qui reçoivent une vue des écarts, utilisez la section `wiz.fw_title` (« Référentiels dans le rapport » ; aide `frameworks`) de la même carte, cochez les référentiels, appuyez sur `wiz.fw_save` (« Enregistrer le choix des référentiels ») et lancez ou reconstruisez le rapport. Le choix est enregistré dans `scope.json` sous `reporting.frameworks`. Une fois le périmètre signé, l'interface ne le modifie plus ; choisissez les référentiels avant la signature, ou passez `--frameworks` en ligne de commande.
- **Ligne de commande** (PowerShell, depuis la racine du dépôt, après `$env:PYTHONPATH = 'tools'`) :

  ```powershell
  # Rebuild the report with gap views for chosen frameworks (keys from the table above)
  python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NIST-CSF-2.0,ASD-Essential-Eight
  # Or the PowerShell wrapper (uses scope.json reporting.frameworks)
  ./tools/build-report.ps1 -EngagementDir ./engagement
  # Facts only, no HTML: writes report/report-model.json
  python -m axoltek.report.cli model ./engagement
  ```

  Une clé de référentiel inconnue arrête la commande avec le code de sortie 2 et nomme la clé.
- **Où se trouvent les résultats :** `report/posture-report.html` et `.md` (tableau de bord, ligne Essential Eight, une vue des écarts par référentiel), et `report/report-model.json` (`maturity_scorecard`, `gap_views`, `selected_frameworks`).
- **Tier :** aucun n'est nécessaire. La notation lit uniquement des fichiers déjà présents dans le dossier de mission et ne contacte jamais de cible.
- **Vérifier le résultat :** ouvrez `report/report-model.json` et confirmez que les domaines non testés par l'exécution ont une note nulle (« Non évalué »), que chaque vue des écarts porte la mention « Indicateur d'alignement, pas une certification », et que `selected_frameworks` liste ce que vous avez demandé.
- **Limite connue :** `tools/Compare-Engagement.ps1` lit encore la maturité depuis `report/maturity.json`, que le générateur de rapport actuel n'écrit pas. Tant que ce n'est pas corrigé, la ligne de maturité trimestre par trimestre d'une comparaison affiche « n/a » ; citez plutôt la maturité depuis `report/report-model.json`.

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Lancer, Arrêt d'urgence et Recommencer |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
| `wiz.fw_title` | Frameworks in the report | Référentiels dans le rapport |
| `help.frameworks.title` | Frameworks in the report | Référentiels dans le rapport |
| `wiz.fw_save` | Save framework choice | Enregistrer le choix des référentiels |
<!-- labels:end -->
