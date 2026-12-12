<!-- translation: lang=fr source=plugins/identity-assessment/skills/active-directory-review/SKILL.md source-sha256=453035bd4400 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Revue d'Active Directory

Active Directory est le joyau de la couronne : il authentifie les utilisateurs et accorde les
droits auxquels tout le reste se fie. Un seul compte doté de trop de privilèges ou une ACL mal
configurée peut livrer tout le domaine à un attaquant. Cette revue trouve ces chemins dans une
optique défensive et associe à chacun sa correction, avant qu'une personne malveillante ne les
découvre.

**Prérequis :** périmètre validé, domaines/forêts cibles listés dans `engagement/scope.md`, et
travail sous `safety-ruleset`. L'énumération en lecture seule avec un compte à privilèges
minimaux relève du Tier 1 (autonome). Tout test d'identifiants, toute pulvérisation de mots de
passe (password spraying) ou toute validation réelle d'une élévation de privilèges relève du
Tier 2 (approbation humaine explicite, sans risque de verrouillage de comptes, preuve en lecture
seule de préférence). Les actions destructrices, le déni de service ou l'exfiltration de données
sont interdits à tous les tiers. Coordonnez-vous avec `internal-network-pentest` pour le
contexte au niveau des hôtes.

## Hygiène des groupes privilégiés et des niveaux d'administration

- Énumérez les membres de Domain Admins, Enterprise Admins, Schema Admins, Administrators et
  Account/Backup Operators. Signalez les comptes en surnombre, dormants et nominatifs dont on
  pourrait retirer les privilèges. Correction : garder les groupes tier-0 presque vides et
  attribuer les droits juste-à-temps.
- Remontez les groupes imbriqués : un groupe anodin imbriqué dans Domain Admins est un chemin
  caché.
- Vérifiez le cloisonnement d'administration : les administrateurs tier-0 (contrôle du
  domaine/des DC) doivent utiliser des comptes dédiés et une **source propre** (postes de travail
  d'administration privilégiée), et ne jamais se connecter à des hôtes tier-1/2 où leurs
  identifiants pourraient être récupérés. Correction : imposer des restrictions de connexion et
  des silos de stratégie d'authentification.

## Comptes, comptes de service et exposition Kerberos

- Repérez les comptes obsolètes/dormants (aucune connexion depuis plus de 90 jours), les comptes
  désactivés mais privilégiés et les comptes orphelins (sans propriétaire, personne partie).
  Correction : désactiver, puis supprimer.
- Examinez les comptes de service : ceux qui ont des SPN sont exposés au Kerberoasting, et ceux
  marqués « ne pas exiger de pré-authentification » sont exposés à l'AS-REP roasting. Le vrai
  risque, ce sont des mots de passe faibles ou anciens sur ces comptes. Correction : utiliser des
  comptes de service gérés de groupe (gMSA), des mots de passe longs et aléatoires, et supprimer
  les SPN et exemptions de pré-authentification inutiles.
- Délégation : signalez la délégation **non contrainte** (risque le plus élevé), examinez la
  délégation contrainte et la délégation contrainte basée sur les ressources (RBCD) pour repérer
  des cibles trop larges. Correction : supprimer la délégation non contrainte ; marquer les
  comptes tier-0 comme sensibles et non délégables.

## ACL, GPO et administrateurs locaux

- Recherchez les ACL d'objets dangereuses (GenericAll/WriteDACL/WriteOwner) sur des utilisateurs,
  groupes et OU privilégiés, qui permettent à un compte peu privilégié de réécrire des droits :
  un chemin d'élévation courant et discret. Correction : revenir au moindre privilège, auditer
  AdminSDHolder.
- Examinez la sécurité des GPO : qui peut modifier les GPO liées, et quelles GPO imposent des
  paramètres faibles ou des mots de passe. Correction : restreindre les droits de modification,
  supprimer les secrets intégrés.
- Confirmez que LAPS (ou Windows LAPS) génère un mot de passe d'administrateur local aléatoire
  par hôte et que l'accès en lecture est restreint. Correction : déployer LAPS ; supprimer les
  mots de passe d'administrateur local partagés.

Décrivez les chemins d'élévation au niveau « mauvaise configuration et correction », jamais sous
forme d'outillage offensif prêt à l'emploi. L'outillage de graphe/configuration en lecture seule
que l'équipe utilise avec autorisation est donné à titre d'exemple : BloodHound/SharpHound pour
cartographier les chemins d'attaque, PingCastle et Purple Knight pour des contrôles de posture
notés. Consignez l'outil et sa version. Valider un chemin en élevant réellement ses privilèges
relève du Tier 2.

## Consigner les constats

Écrivez chacun dans `engagement/findings/` selon le schéma de `risk-scoring` : quoi, où (nombres
de comptes/hôtes masqués), preuve (sortie d'énumération ou identifiant de l'outil, plus votre
note), impact métier, correction (changement de configuration précis) et références aux
référentiels (Essential Eight « Restrict administrative privileges » et « Multi-factor
authentication », CIS Controls 5 et 6, contrôle d'accès du NZISM, NZ PSR, NIST CSF 2.0 Protect).
Traitez tout identifiant découvert selon `safety-ruleset` : masquez-le, ne le collez jamais.

## L'exécuter avec Axoltek

Axoltek automatise une partie de cette revue. Dites clairement à l'utilisateur ce qui est
couvert et ce qui ne l'est pas.

**Ce qui s'exécute automatiquement (Tier 1, lecture seule).** La phase 3b de chaque exécution
complète (`tools/Invoke-ExpandedDiscovery.ps1`, Module 2) lit l'annuaire via LDAP : comptes
dormants, mots de passe qui n'expirent jamais, comptes « mot de passe non requis », comptes
utilisateur avec SPN (exposés au Kerberoasting), délégation non contrainte, comptes
`adminCount=1` obsolètes, ordinateurs sans LAPS, modèles AD CS ESC1, droits DCSync non standard,
comptes tier-0 hors de Protected Users et usage des gMSA. Elle s'exécute **sous l'utilisateur
Windows connecté sur le PC d'évaluation**, et uniquement si :

- le PC d'évaluation est joint au domaine, et
- ce domaine est listé dans `engagement/scope.json` sous `identityScope.adDomains`
  (par exemple `"identityScope": { "adDomains": ["corp.example.test"] }`). L'interface graphique
  ne remplit pas encore cette liste : ajoutez-la à la main dans `scope.json`. Un domaine non
  listé est ignoré et le journal d'exécution indique « not in scope ».

Les lectures du registre des contrôleurs de domaine (signature LDAP, liaison de canal, audit
NTLM) exigent aussi `identityScope.readDcRegistry: true` dans `scope.json`, car les contrôleurs
de domaine ne sont jamais touchés sans accord explicite.

**Ce qui nécessite le Tier 2.** La lecture des paramètres des ordinateurs membres (LAPS en
service, membres du groupe administrateurs local, WDigest, protection LSA, LM/NTLMv1, signature
SMB, Print Spooler sur un DC) est une vérification Windows authentifiée via WinRM. Elle relève du
Tier 2 : l'opérateur l'active dans l'interface graphique et saisit les informations du compte de
service uniquement dans l'interface graphique. **Ne demandez jamais à l'utilisateur de taper un
mot de passe, un secret ou une empreinte (hash) dans la conversation.** S'il commence à le faire,
arrêtez-le et indiquez-lui le champ de l'interface graphique. Utilisez un compte de service dédié
disposant des droits d'administrateur local sur l'OU du périmètre (pas Domain Admin), et
désactivez-le une fois l'analyse terminée.

**Dans l'interface graphique** (`python tools/gui_server.py`, ou `easy-gui.bat` / `easy-gui.sh`) :

1. Carte `gui.card_scope` (« 01 · Périmètre & mission », aide `scope`) : préparez et autorisez la
   mission (`gui.btn_apply_auth`, aide `scope.authorize`).
2. Carte `wiz.cw_title` (« Examiner l'intérieur de vos ordinateurs (contrôles authentifiés) », aide
   `cred.wizard`) : cochez `wiz.cw_domain_label` (« Domaine Windows », aide `cloud.domain`),
   remplissez `wiz.cw_2a_title` (« Ordinateurs Windows », aide `cred.windows_depth`), puis utilisez
   « Test on one computer » avant l'exécution complète.
3. Carte `gui.card_tier` (« 02 · Niveau d'exécution & gouvernance », aide `tier`) : choisissez le
   Tier 2 pour les vérifications authentifiées des hôtes. Sous `gui.legend_t2` (aide
   `tier.tasks`), cochez `T2-CRED-AUDIT-01` uniquement si l'approbateur a accepté la
   vérification locale de la posture des identifiants. Le leurre ITDR de Tier 3
   `T3-IAM-CANARY-01` (sous `gui.tier3_heading`, aide `tier.tier3`) n'est qu'un plan : rien
   n'est envoyé ; l'opérateur déclenche le leurre et consigne le résultat du SIEM.
4. Cliquez sur `gui.btn_run` (« Lancer l'évaluation de sécurité »).
5. Lisez les résultats dans la carte `gui.card_deliverables` (aide `deliverables`) et dans
   `wiz.cw_res_title` (« Résultats des contrôles authentifiés », aide `cred.results`).

Les libellés exacts en français figurent dans le tableau « Libellés de l'interface graphique »
à la fin de ce fichier.

**En ligne de commande** (depuis la racine du dépôt) :

```
# Tier 1 run (directory reads happen in Phase 3b)
tools/easy-run.ps1 -Tier 1

# Tier 2 run with the approved local credential-posture task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-CRED-AUDIT-01"

# Directory reads on their own (same scope rules)
tools/Invoke-ExpandedDiscovery.ps1 -EngagementDir ./engagement -ScopePath ./engagement/scope.json
```

Les modules Python s'exécutent depuis le dossier `tools` (ils ne sont pas installés comme
paquet) ; le dossier de la mission se trouve donc un niveau au-dessus :

```
cd tools

# Re-check the Windows hardening rules against host settings already collected (offline)
python -m axoltek.patch.hardening_rules ../engagement

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

La collecte authentifiée sur les hôtes (WinRM) ne passe que par l'interface graphique ou le
runner, car le mot de passe ne doit jamais apparaître sur une ligne de commande.

**Où se trouvent les résultats** (dans le dossier de la mission) :

| Fichier | Contenu |
|---|---|
| `assets/ad-identity-posture.json` | Décomptes de l'annuaire et échantillons masqués ; `queryErrors` et `skippedReason` indiquent ce qui n'a pas été évalué |
| `assets/host-config.json` | Paramètres par hôte lus via WinRM (Tier 2) |
| `assets/tier23-validation-results.json` | Résultats des tâches Tier 2/3 (`GAP_CONFIRMED`, `CONTROL_VERIFIED`, `NOT_EXECUTED`) |
| `findings/F-*.md` | Constats AD (exposition au Kerberoasting, comptes dormants, mots de passe sans expiration, délégation non contrainte, ESC1, DCSync, Protected Users, signature LDAP) et règles d'hôte `F-HARDEN-*` comme `AXH-WIN-009` (LAPS), `AXH-WIN-013` (administrateurs locaux en trop), `AXH-WIN-014` (WDigest), `AXH-WIN-015` (protection LSA), `AXH-WIN-016` (LM/NTLMv1) |
| `report/posture-report.html` | Le rapport, avec les vues d'écarts par référentiel |

**Confirmé ou potentiel.** Un décompte lu directement dans l'annuaire (par exemple « 12 comptes
avec délégation non contrainte ») est un fait confirmé. « Exposé au Kerberoasting » signifie que
le compte *pourrait* être attaqué hors ligne ; Axoltek ne casse aucun mot de passe : n'affirmez
donc pas qu'un mot de passe est faible sauf si un test Tier 2 approuvé l'a montré. Un décompte
`null` ou une entrée dans `queryErrors` signifie « non évalué », jamais « sain ».

**Référentiels et preuves.** Choisissez les référentiels dans `wiz.fw_title` (« Référentiels dans
le rapport », aide `frameworks`). Pour remettre les résultats à un auditeur, constituez le
dossier dans `wiz.pack_title` (« Dossier de preuves pour l'auditeur », aide `auditorpack`) ou exécutez, depuis
le dossier `tools`,
`python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022`.

**Comment vérifier le résultat.** Ouvrez `assets/ad-identity-posture.json` et confirmez que
`domainJoined` vaut `true` et que `skippedReason` est vide. Si le domaine a été ignoré, corrigez
`identityScope.adDomains` et relancez. Chaque constat indique son fichier de preuve ; vérifiez
un décompte par sondage dans Utilisateurs et ordinateurs Active Directory ou dans PingCastle
avant de le rapporter.

## Garde-fous

- Par défaut, énumération en lecture seule avec un compte à privilèges minimaux ; ne modifiez
  jamais d'objets AD, de GPO ni de membres de groupes pendant la revue.
- Aucune pulvérisation de mots de passe ni aucun test d'identifiants sans approbation Tier 2 et
  sans plan évitant les verrouillages (respectez les seuils de verrouillage des comptes ;
  limitez fortement le rythme).
- N'exfiltrez jamais la base de l'annuaire ni des éléments d'identification. Consignez chaque
  action dans `activity-log.md` ; faites remonter toute étape incertaine via
  `engagement-orchestrator`.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers
et noms de compétences restent en anglais. Le fichier `SKILL.md` en anglais fait foi.

## Libellés de l'interface graphique

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Périmètre & mission |
| `gui.btn_apply_auth` | Apply Authorization | Appliquer l'autorisation |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Examiner l'intérieur de vos ordinateurs (contrôles authentifiés) |
| `wiz.cw_domain_label` | Windows domain | Domaine Windows |
| `wiz.cw_2a_title` | Windows computers | Ordinateurs Windows |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Niveau d'exécution & gouvernance |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tâches Tier-2 que vous approuvez (aucune approuvée par défaut) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Gouvernance à double approbation Tier-3 & registre d'audit |
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `wiz.cw_res_title` | Credentialed results | Résultats des contrôles authentifiés |
| `wiz.fw_title` | Frameworks in the report | Référentiels dans le rapport |
| `wiz.pack_title` | Findings pack for an auditor | Dossier des constats pour l'auditeur |
<!-- labels:end -->
