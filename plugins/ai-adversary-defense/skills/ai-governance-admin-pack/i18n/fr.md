<!-- translation: lang=fr source=plugins/ai-adversary-defense/skills/ai-governance-admin-pack/SKILL.md source-sha256=d53018a57df9 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Kit d'administration de la gouvernance de l'IA

Les modèles à compléter se trouvent dans `docs/templates/` (index : `docs/templates/ADMIN-PACK.md`). Cette compétence aide l'utilisateur à les choisir, à les adapter et à en assurer le suivi. Elle rédige uniquement des documents ; elle ne modifie jamais de systèmes.

## Règles

- **Alignement, pas certification.** Chaque document et chaque table de correspondance que vous produisez doit le préciser. Ne dites jamais à l'utilisateur qu'il est « conforme » ou « certifié ».
- Les modèles sont des points de départ en langage simple. Recommandez une relecture juridique, protection des données et RH avant adoption, et dites-le pour les notifications aux régulateurs et aux clients.
- Ne complétez les champs à remplir (`[[...]]`) qu'avec des faits fournis par l'utilisateur. Laissez les inconnues en champs à remplir et listez-les à la fin ; n'inventez jamais de noms, de chiffres ni d'échéances.
- Les délais de notification sont des obligations légales : renvoyez aux modèles de délais de notification des violations et dites à l'utilisateur de les confirmer avec un conseiller juridique.

## Choisir les modèles selon le profil d'organisation

Utilisez `tools/axoltek/profiles.py` (`get_profile(id)["adminPack"]`) :

| Profil | Commencer par |
|---|---|
| home | Usage acceptable de l'IA, secrets, rappel contre les deepfakes |
| small-office | + accès MSP/RMM, liste de contrôle ClickFix |
| smb, msp, enterprise, regulated | Le kit complet : `policies/`, `tabletops/`, `comms/` |

## Rattacher les lacunes aux documents

| Constat / lacune | Modèle |
|---|---|
| Outils MCP génériques (wildcard), serveurs MCP non épinglés, hooks d'agents dans les dépôts (C14) | `policies/ai-agent-mcp-governance.md`, exercice sur table 3 |
| Clés d'IA ou cloud divulguées, aucun plafond de dépenses (C13) | `policies/secrets-and-api-key-management.md`, exercice sur table 2 |
| Correctifs lents sur les KEV / équipements en bordure (C02, C03) | `policies/vulnerability-sla-policy.md`, `policies/poc-handling-policy.md`, exercice sur table 4 |
| Administrateurs sans MFA résistante à l'hameçonnage (C06, C08) | `policies/privileged-access.md`, exercice sur table 1 |
| Réinitialisations par le support sur simple affirmation de l'appelant, risque de deepfake (C15) | `comms/helpdesk-identity-verification.md`, `comms/deepfake-callback-protocol.md`, exercice sur table 5 |
| Leurres ClickFix / commande à coller (C15) | `comms/clickfix-endpoint-controls-checklist.md` |
| Sortie des serveurs sans restriction, utilisation d'API d'IA par des processus inconnus (C10, C12) | `policies/egress-policy.md` |
| Accès des tiers / RMM (C06) | `policies/msp-rmm-third-party-access.md` |
| Sauvegardes joignables et non testées (C19) | exercice sur table 6 |
| Aucun canal de signalement des vulnérabilités | `policies/vulnerability-disclosure-policy.md`, `policies/security.txt.sample` |
| Délai de confinement trop long (C16) | exercice sur table 1 et notation de `tabletops/README.md` |

## Table de correspondance des contrôles

Utilisez `tools/axoltek/governance/crosswalk.py` : `controls_for_counter("C14")`, `controls_for_check("F-INJECTION-PROBE")`, `build_ai_compliance_rows(report_model)`. Les catalogues se trouvent dans `data/controls/` ; chaque contrôle a une `confidence` (`high`, `medium`, `unverified`). Affichez les correspondances `medium` et `unverified` avec cette étiquette.

## Animer les exercices sur table

Suivez `docs/templates/tabletops/README.md` : RACI, rythme des injections, notation de 0 à 2, délais de détection, de décision et de confinement. Les exercices sur table sont uniquement des discussions ; ils ne touchent jamais aux systèmes en production.

## Référentiels et dossier de preuves pour l'auditeur

Les catalogues de gouvernance de l'IA (NIST AI RMF, ISO/IEC 42001, OWASP LLM Top 10, OWASP Agentic Threats, MITRE ATLAS, Google SAIF, NZ PSR) alimentent les lignes de conformité IA du rapport via `build_ai_compliance_rows`. À l'exception de NZ PSR, ce ne sont **pas** des clés pour les vues des écarts par référentiel du rapport. Seuls les référentiels généraux peuvent y être choisis (par exemple ISO-27001-2022, SOC2-TSC, PCI-DSS-4.0.1, NIST-CSF-2.0, NZ-PSR, GDPR). Si l'utilisateur demande une « vue des écarts ISO 42001 », expliquez-le et proposez plutôt les lignes de conformité IA ainsi que les modèles de politiques correspondants.

Lorsqu'un auditeur demande des preuves, orientez l'utilisateur vers le dossier de preuves pour l'auditeur. Il contient le périmètre et l'enregistrement d'autorisation, la façon dont les vérifications ont été menées, les constats rattachés aux référentiels choisis, et les empreintes des fichiers de preuves, pour que toute modification ultérieure puisse être détectée. C'est une remise qui permet de détecter toute altération, **pas une opinion d'audit ni une certification**. Les fichiers de preuves (qui peuvent contenir des données personnelles) sont exclus par défaut ; ajoutez-les avec `--include-evidence` (et le document d'autorisation avec `--include-authorization-doc`) uniquement si l'auditeur en a besoin et que l'utilisateur est autorisé à les communiquer.

## Exécuter avec Axoltek

**Tier :** Tier 1. Choisir et compléter des modèles et animer des exercices sur table ne touche jamais aux systèmes en production. Aucune carte de l'interface ne complète les modèles à votre place : cette partie relève de la **méthodologie uniquement, sans automatisation intégrée** (les modèles se trouvent dans `docs/templates/`).

**Via l'interface graphique** (lancez l'interface avec `tools/easy-run.ps1`) :

| Quoi | Carte > libellé | Identifiant d'aide (`data-help`) |
|---|---|---|
| Profil de l'organisation (détermine les modèles par lesquels commencer) | Défense contre les adversaires IA > Profil de l'organisation | `aad.profile` |
| Référentiels auxquels le rapport rattache les constats | 04 · Livrables & hub exécutif > Référentiels dans le rapport | `frameworks` |
| Générer le dossier pour l'auditeur | 04 · Livrables & hub exécutif > Référentiels dans le rapport > Dossier de preuves pour l'auditeur | `auditorpack` |
| Versions du rapport pour le conseil d'administration et le régulateur | Défense contre les adversaires IA > Versions du rapport par public | `aad.variants` |

**En ligne de commande** (depuis la racine du dépôt, après `$env:PYTHONPATH='tools'` dans PowerShell ou `PYTHONPATH=tools` dans bash) :

```
python -m axoltek.profiles show small-office
python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NZ-PSR
python -m axoltek.report.cli auditor-pack ./engagement --frameworks ISO-27001-2022 --lang en
python -m axoltek.governance.suggest_mappings --framework ISO-27001-2022 --only-new
```

`suggest_mappings` se contente de proposer des correspondances candidates qu'une personne doit relire ; il ne modifie jamais lui-même la table de correspondance des vérifications.

**Où se trouvent les résultats :** les documents complétés vont là où l'utilisateur conserve ses politiques (suggérez un dossier hors de la mission, car les politiques lui survivent). Les lignes de conformité IA se trouvent dans `report/posture-report.html` ; le dossier est `report/auditor-evidence-pack.zip` ; le choix de profil est `org-profile.json` dans le dossier de mission (jamais dans `scope.json`).

**Comment vérifier :** recherchez dans chaque document complété les champs `[[...]]` restants et listez-les pour l'utilisateur. Dans le rapport, vérifiez que chaque correspondance `medium` ou `unverified` porte cette étiquette. Les tests des modèles et de la table de correspondance s'exécutent avec `python -m pytest tools/axoltek/tests/test_govern_admin_pack.py tools/axoltek/tests/test_govern_crosswalk.py -q`.

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
<!-- labels:end -->
