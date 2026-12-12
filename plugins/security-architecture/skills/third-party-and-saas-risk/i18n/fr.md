<!-- translation: lang=fr source=plugins/security-architecture/skills/third-party-and-saas-risk/SKILL.md source-sha256=7fdc068f3ef4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Risque tiers et SaaS

La sécurité d'une organisation ne vaut que celle du fournisseur le plus faible qui détient ses données ou se connecte à son locataire (tenant). C'est un domaine de plus en plus audité dans le secteur public, et le maillon faible est souvent une petite application SaaS connectée ou une intégration aux droits trop larges dont personne n'est responsable. Cette compétence dresse le tableau de cette surface d'attaque externe et évalue la qualité de gouvernance de chaque dépendance.

**Prérequis :** le périmètre est validé ; les fournisseurs, services SaaS et intégrations concernés sont notés dans `engagement/scope.md` ; les contrats, attestations et exports du locataire sont disponibles. Il s'agit d'une revue de gouvernance et de documents (Tier 1) sous `safety-ruleset` : aucun système tiers n'est touché.

## Inventorier les fournisseurs, les SaaS et les intégrations

- Listez les fournisseurs, produits SaaS et intégrations, ainsi que les données que chacun détient ou consulte (classification, données personnelles, criticité pour l'organisation).
- Recensez les autorisations d'applications OAuth et les connexions de principaux de service dans le locataire, en vous appuyant sur `entra-m365-review`, et signalez les consentements trop larges, inutilisés ou sans responsable identifié.

## Évaluer la posture de sécurité des fournisseurs

- **Les attestations plutôt que les questionnaires.** Préférez un rapport SOC 2 Type II ou un certificat ISO 27001 en cours de validité ; utilisez des questionnaires structurés (par exemple SIG) lorsqu'il n'en existe pas. Notez le périmètre et la date : une attestation expirée ou au périmètre étroit est une lacune.
- **Contrat et obligations.** Vérifiez la présence de clauses de sécurité, de délais de notification des violations, d'un droit d'audit et de la divulgation des sous-traitants.
- **Localisation et souveraineté des données.** Confirmez où les données publiques néo-zélandaises sont stockées et traitées, au regard des attentes de souveraineté et du NZ PSR.

## Évaluer le risque de concentration et de dépendance

Identifiez les points de défaillance uniques critiques : un fournisseur qui soutient de nombreux services, ou un prestataire amont commun dont dépendent plusieurs fournisseurs. La concentration est un constat à part entière, distinct de la posture de chaque fournisseur.

## Consigner les constats

Écrivez chaque constat dans `engagement/findings/` selon le schéma `risk-scoring` : quoi, où (fournisseur ou intégration et données détenues), preuve (référence de l'attestation, enregistrement du consentement, clause contractuelle), impact métier, remédiation (révoquer ou restreindre un consentement, obtenir une attestation, ajouter une clause, réduire une dépendance) et références (NIST CSF Gouverner, gestion des risques de la chaîne d'approvisionnement cyber, NIST SP 800-161, exigences fournisseurs NZISM et NZ PSR, CIS Control 15 « Service Provider Management »). Notez via `risk-scoring` ; ordonnez via `engagement-orchestrator`.

## Garde-fous

- Ne testez, n'analysez et ne sondez jamais activement les systèmes d'un tiers sans l'autorisation de ce tiers : c'est hors périmètre ici et relève d'une mission distincte et autorisée. Cette compétence examine des documents, des contrats et le locataire de l'organisation elle-même.
- Fondez vos appréciations de posture sur des preuves (attestations, contrats), pas sur le discours commercial du fournisseur.
- Traitez les listes de fournisseurs et le détail des données détenues selon `safety-ruleset` ; consignez la revue dans `activity-log.md`.

## Exécuter avec Axoltek

**Méthodologie uniquement, sans automatisation intégrée.** Axoltek ne collecte pas les attestations des fournisseurs, n'examine pas les contrats et n'inventorie pas les SaaS connectés. Faites cette revue à la main et rédigez vous-même les constats. Deux parties de la plateforme aident :

- **Les preuves OAuth et principaux de service côté locataire** proviennent de `entra-m365-review` et `non-human-identity-and-oauth-review`. Notez la limite : la tâche Tier 2 `T2-NHI-OAUTH-01` compte seulement les comptes de service hérités d'Active Directory. Elle consigne que les principaux de service et les consentements OAuth n'ont **pas** été évalués ; ne la présentez donc jamais comme une revue des consentements.
- **La correspondance avec les référentiels dans le rapport.** Les constats que vous rédigez sont reliés aux mesures de sécurité via le choix de référentiels du rapport. Référentiels utiles ici : `ISO-27001-2022` (relations avec les fournisseurs), `SOC2-TSC` et `NIST-CSF-2.0` (Gouverner, risque de la chaîne d'approvisionnement).

**Dans l'interface.** Dans **« 04 · Livrables & hub exécutif »** (`gui.card_deliverables`, aide `deliverables`), ouvrez le choix des référentiels du rapport (`wiz.fw_title`, aide `frameworks`), cochez les référentiels et enregistrez votre choix (`wiz.fw_save`). La correspondance montre comment les constats se rapportent aux mesures de sécurité. Ce n'est ni une certification ni une opinion d'audit.

**En ligne de commande.** Lancez depuis la racine du dépôt. Avant les commandes `python -m axoltek...`, définissez `$env:PYTHONPATH='tools'` dans PowerShell ou `PYTHONPATH=tools` dans bash.

| Tâche | Commande |
|---|---|
| Générer le rapport avec les référentiels choisis | `python -m axoltek.report.cli render <eng> --frameworks ISO-27001-2022,SOC2-TSC` |

**Où se trouvent les résultats.** Rédigez chaque constat fournisseur sous forme de fichier Markdown dans `<eng>/findings/` selon le schéma `risk-scoring` ; conservez les contrats et attestations hors du dossier de la mission sauf accord du client, et citez-les par nom et date. Le rapport est construit dans `<eng>/report/`.

**Niveau.** Tier 1 : revue de documents et de contrats, plus les données du locataire de l'organisation. Aucun système tiers n'est jamais contacté.

**Comment vérifier.** Reconstruisez le rapport et vérifiez que chaque constat fournisseur apparaît avec sa référence de preuve et la date de l'attestation sur laquelle il s'appuie. Tout fournisseur sans preuve à jour doit apparaître comme une lacune, pas comme « conforme ».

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
