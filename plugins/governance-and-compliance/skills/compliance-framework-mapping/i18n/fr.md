<!-- translation: lang=fr source=plugins/governance-and-compliance/skills/compliance-framework-mapping/SKILL.md source-sha256=30ac705fe684 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Rattachement aux référentiels de conformité

Cette compétence explique, avec des mots simples, à quels contrôles d'un référentiel un constat se rapporte, et sur quels contrôles une analyse ne peut tout simplement rien dire. Elle ne rend jamais de verdict de réussite ou d'échec sur un référentiel et n'affirme jamais qu'un contrôle est satisfait. Seul un auditeur accrédité (et, pour PCI DSS, un QSA ou un ASV) peut émettre ce type d'opinion.

Chaque résultat porte la mention **« Indicateur d'alignement, pas une certification »**. Conservez cette formulation lorsque vous résumez les résultats pour l'utilisateur.

## Ce que vous pouvez dire honnêtement

- « Ces constats se rapportent à ces contrôles » (un rattachement).
- « Pour ce contrôle, l'évaluation a constaté un écart » ou « n'a constaté aucun écart dans ce qu'elle a testé ».
- « Une analyse ne peut pas tester ce contrôle ; votre organisation doit en apporter la preuve. »
- « Ce contrôle n'a pas été évalué dans cette mission. »

## Ce que vous ne devez jamais dire

- « Conforme », « réussi », « satisfait », « certifié », « attesté », « prêt pour l'audit », « rapport SOC 2 », « déclaration d'applicabilité » (Statement of Applicability), « analyse ASV » ou « évaluation QSA ».
- Un pourcentage de conformité. La vue des écarts comporte un chiffre de **couverture technique** : la part des contrôles techniquement évaluables qui ont réellement été testés. Donnez-le toujours avec son libellé, et expliquez que ce n'est pas une note.

## Les référentiels fournis

Les catalogues se trouvent dans `data/controls/` (schéma `axoltek.control-catalog/2`, ou `/1` pour CIS v8, Essential Eight, NZ PSR et les catalogues IA). Chacun contient les identifiants des contrôles et **les intitulés courts rédigés par Axoltek** (90 caractères au maximum). Aucun texte de l'ISO, de l'AICPA, du PCI SSC ou du CIS n'est fourni. Si l'utilisateur a besoin de la formulation officielle, il doit consulter son propre exemplaire sous licence de la norme.

| Clé du référentiel (à utiliser telle quelle) | Ce que c'est | Remarques |
|---|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022, les 93 contrôles de l'annexe A plus les clauses 4 à 10 | Les clauses sont de simples renvois (une analyse ne peut pas les tester) |
| `SOC2-TSC` | AICPA SOC 2 Trust Services Criteria (2017, points d'attention révisés en 2022) | Preuves de préparation, jamais un rapport SOC 2 |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 | De nombreux contrôles ne s'appliquent qu'à l'environnement des données de titulaires de carte (voir ci-dessous). Certains numéros d'exigences sont marqués *(référence à vérifier)* |
| `NIST-CSF-2.0` | NIST Cybersecurity Framework 2.0 | Le **pivot** vers lequel pointent tous les autres catalogues |
| `NZ-Privacy-Act-2020` | NZ Privacy Act 2020 : IPP1-13, IPP3A et obligations de la partie 6 en cas de violation | Les identifiants des obligations en cas de violation portent `ref_status: "verify"` jusqu'à confirmation des numéros de section |
| `GDPR` | Articles du RGPD de l'UE sur la sécurité, la responsabilité, les violations et les transferts | L'art. 32(1)(d) est seulement `partial` : une mission est un test unique, pas un processus régulier |
| `MX-LFPDPPP-2025` | LFPDPPP du Mexique (DOF 2025-03-20), identifiants fondés sur les principes | Numéros d'articles encore à vérifier. Citez toujours la date du DOF, car la loi de 2010 porte le même nom |
| `NZISM-NZPA`, `NZ-PSR`, `HIPAA-Security`, `ASD-Essential-Eight`, `CIS-Controls-v8` | Autres référentiels disposant d'une vue des écarts | Les lignes CIS ne fournissent que les numéros et nos propres intitulés courts |

`ISO-IEC-42001-2023`, `NIST-AI-RMF-1.0`, `OWASP-LLM-Top10-2025`, `OWASP-Agentic-Threats`, `MITRE-ATLAS` et `Google-SAIF` sont des catalogues de gouvernance de l'IA ; utilisez pour ceux-ci la compétence `ai-governance-admin-pack`.

**Traductions.** Les intitulés des contrôles sont aujourd'hui des données en anglais. Une table d'intitulés par langue est prévue pour les fichiers de catalogue dans une version ultérieure. D'ici là, traduisez l'explication pour l'utilisateur, mais conservez en anglais les identifiants de contrôles et les clés de référentiels.

## Fonctionnement du rattachement

1. **Table de correspondance vérifications-contrôles** (`data/check-control-map.json`, schéma `axoltek.check-control-map/2`). Chaque identifiant de vérification (exact, ou un motif comme `vuln-osv-*`) liste les contrôles pour lesquels il apporte une preuve, par référentiel, soit `direct`, soit `supporting`. Chaque entrée est rattachée à NIST CSF 2.0, ainsi qu'à ISO, SOC 2 et PCI, ou donne une raison `na` honnête.
2. **Seule une preuve directe fixe un état.** Les rattachements `supporting`, et les contrôles seulement « peut-être liés (via le pivot NIST CSF) », sont affichés pour le contexte et ne modifient jamais un état.
3. **Les constats non rattachés sont listés comme tels.** L'outil ne devine jamais un contrôle.

### États de la vue des écarts (un par contrôle, la première règle qui s'applique)

| État | Signification simple |
|---|---|
| `not_assessable` | Une analyse ne peut pas le tester (politiques, personnes, contrats). L'organisation doit en apporter la preuve. |
| `out_of_cde_scope` | PCI uniquement : s'applique à l'environnement des données de titulaires de carte, et aucun hôte du périmètre n'est marqué comme en faisant partie. |
| `gap_observed` | Un constat (encore ouvert) ou une vérification en échec est rattaché directement à ce contrôle. |
| `partial_evidence` | Une vérification a réussi, mais une analyse ne peut couvrir qu'une partie de ce contrôle. |
| `no_gap_observed` | Toutes les vérifications directement rattachées qui ont été exécutées ont réussi. Ce n'est **pas** « conforme » : cela ne couvre que ce qui a été testé. |
| `coverage_unknown` | Des vérifications sont rattachées, mais aucune n'a laissé d'enregistrement de résultat. |
| `not_assessed` | Aucun rattachement direct, ou les vérifications rattachées ont échoué techniquement ou ont été ignorées. |

### PCI DSS : environnement des données de titulaires de carte (CDE)

Les contrôles marqués comme propres au CDE affichent `out_of_cde_scope`, sauf si le fichier de périmètre marque des hôtes du périmètre comme CDE. Demandez à l'utilisateur quels hôtes stockent, traitent ou transmettent des données de carte, puis faites-lui consigner cette information dans `scope.json` sous `reporting.cde.hosts` (adresses IP) ou `reporting.cde.cidrs`. Un hôte CDE ne compte que s'il fait aussi partie du périmètre. Ne devinez jamais quels hôtes font partie du CDE.

## Exécuter avec Axoltek

**Via l'interface graphique.** Ouvrez l'interface (`easy-gui.bat` sous Windows, `./easy-gui.sh` sous Linux/macOS), choisissez la mission et allez à la carte **04 · Livrables & hub exécutif** (clé de libellé `gui.card_deliverables`, aide `deliverables`). Dans **Référentiels dans le rapport** (`wiz.fw_title`, aide `frameworks`) :

1. Cochez les référentiels que suit l'utilisateur. La liste indique la version de chaque catalogue et le nombre de contrôles qu'une analyse peut tester.
2. Appuyez sur **Enregistrer le choix des référentiels** (`wiz.fw_save`). Cela écrit uniquement `reporting.frameworks` dans le `scope.json` de la mission.
3. Générez le rapport comme d'habitude. Il comporte désormais une section de vue des écarts pour chaque référentiel choisi.

Si l'utilisateur n'enregistre rien, le rapport utilise la valeur par défaut de son profil d'organisation (`data/org-profiles.json`), ou n'affiche aucune section de référentiel.

**En ligne de commande.** Depuis le dossier `tools/` (la racine d'import Python), ou en définissant `PYTHONPATH=tools` depuis la racine du dépôt.

| Tâche | Commande |
|---|---|
| Rapport avec les vues des écarts pour les référentiels choisis | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,SOC2-TSC,PCI-DSS-4.0.1` |
| Idem, dans une autre langue | ajoutez `--lang de` (en, es, fr, de, it, pt, ja, ko, zh-Hans, zh-Hant) |
| Avec en plus la version conseil d'administration ou régulateur | ajoutez `--variant board` ou `--variant regulator` |
| Mainteneur : proposer de nouveaux rattachements à relire | `python -m axoltek.governance.suggest_mappings --framework PCI-DSS-4.0.1 --out review.csv --only-new` |

Les clés de `--frameworks` doivent correspondre exactement à un catalogue chargé (tableau ci-dessus) ; toute autre valeur est refusée. `suggest_mappings` écrit seulement un CSV de relecture des candidats trouvés via le pivot NIST CSF. Il ne modifie jamais `data/check-control-map.json` : une personne relit chaque ligne et modifie la table à la main.

**Où se trouvent les résultats.** Les vues des écarts se trouvent dans `<engagement>/report/posture-report.html` et `.md` (et dans les éventuels fichiers de versions). Le choix des référentiels se trouve dans `scope.json`.

**Tier.** Tier 1. Cela lit uniquement des fichiers locaux (catalogues, table de correspondance, modèle du rapport et résultats des vérifications). Cela ne touche jamais au réseau ni à une cible.

**Comment vérifier le résultat.** Ouvrez la section des référentiels du rapport et confirmez que : la mention « Indicateur d'alignement, pas une certification » est présente ; les contrôles qu'une analyse ne peut pas tester affichent `not_assessable` ; le chiffre de couverture porte son libellé ; et une liste « Constats non rattachés à un contrôle d'un référentiel » apparaît si un constat n'a aucun rattachement.

## Règles

- Le rattachement est une orientation formulée par Axoltek. Dites-le chaque fois que des résultats sont transmis à un client, un auditeur ou un conseil d'administration.
- Ne copiez jamais le texte d'une norme dans un constat, un rattachement, un catalogue ou une réponse dans la conversation, même à partir d'un exemplaire sous licence détenu par l'utilisateur. Citez plutôt l'identifiant du contrôle.
- Traitez honnêtement la mention *(référence à vérifier)* : dites à l'utilisateur que l'identifiant peut encore changer.
- Pour une opinion formelle, orientez l'utilisateur vers un auditeur accrédité (organisme certificateur ISO 27001, cabinet d'expertise comptable (CPA) pour SOC 2, QSA ou ASV pour PCI DSS, ou avocat spécialisé en protection des données pour les lois sur la vie privée).
- Pour remettre les preuves à un auditeur, utilisez la compétence `auditor-evidence-pack`.
- Pour les demandes relatives à la vie privée portant sur les données de la mission elles-mêmes, utilisez la compétence `privacy-dsar-pii-retention`.

Plus de détails : [docs/COMPLIANCE.md](../../../../../docs/COMPLIANCE.md) et [docs/COMPLIANCE-AND-CERTIFICATIONS.md](../../../../../docs/COMPLIANCE-AND-CERTIFICATIONS.md).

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
<!-- labels:end -->
