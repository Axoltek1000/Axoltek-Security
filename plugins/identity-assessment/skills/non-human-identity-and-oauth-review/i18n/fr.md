<!-- translation: lang=fr source=plugins/identity-assessment/skills/non-human-identity-and-oauth-review/SKILL.md source-sha256=8912c7cdb344 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Revue de la posture des identités non humaines (NHI) et des consentements OAuth

Dans les grandes entreprises (type Fortune 500) comme dans les entreprises de taille
intermédiaire, les identités non humaines (comptes de service, inscriptions d'applications Entra,
rôles AWS IAM, comptes de service Kubernetes, jetons CI/CD et intégrations OAuth) sont 10 à 50
fois plus nombreuses que les employés. Comme elles ne peuvent pas utiliser de MFA interactive et
que leurs identifiants sont rarement renouvelés, elles sont le principal vecteur de persistance
et d'élévation de privilèges dans les compromissions cloud et hybrides (comme les campagnes
Midnight Blizzard et Scattered Spider).

**Prérequis :** `scope-and-authorization` validé et travail sous `safety-ruleset`.

## Tier 1 — Inventaire NHI et OAuth autonome en lecture seule

1. **Consentements OAuth des applications Entra ID / M365 et Google Workspace :**
   - Énumérez toutes les applications d'entreprise (`ServicePrincipal`) et les
     `OAuth2PermissionGrants`.
   - Signalez les permissions déléguées ou d'application à haut risque accordées à des éditeurs
     non vérifiés ou tiers : `Mail.ReadWrite`, `Mail.Send`, `Files.ReadWrite.All`,
     `Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory` et
     `AppRoleAssignment.ReadWrite.All`.
   - Vérifiez si le **consentement des utilisateurs** est désactivé ou limité aux éditeurs
     vérifiés avec un circuit d'approbation administrateur (`CIS M365 5.1.5`).
2. **Hygiène des identifiants des principaux de service et des inscriptions d'applications :**
   - Repérez les inscriptions d'applications et principaux de service qui détiennent des
     identifiants par mot de passe actifs (secrets clients) ou des certificats dont l'expiration
     dépasse 365 jours, ou plusieurs secrets qui se chevauchent sans jamais être renouvelés.
   - Signalez tout principal de service doté d'un rôle d'annuaire tier-0 (`Global
     Administrator`, `Application Administrator`, `Cloud Application Administrator`,
     `Privileged Role Administrator`).
3. **Comptes de service AD sur site :**
   - Repérez les comptes utilisateur interactifs utilisés comme comptes de service
     (`servicePrincipalName` renseigné + `DONT_EXPIRE_PASSWORD`). Recommandez la migration vers
     des **comptes de service gérés de groupe (gMSA)** ou des **comptes de service gérés délégués
     (dMSA)**.
4. **Fédération d'identité de charge de travail cloud (AWS / Azure / GCP) :**
   - Auditez les clés d'accès statiques des utilisateurs IAM (`AKIA...`), les clés JSON des
     comptes de service GCP et les clés des comptes de stockage Azure. Recommandez de remplacer
     les secrets statiques par une **fédération d'identité de charge de travail OIDC** à courte
     durée de vie pour GitHub Actions, GitLab CI et les pods AKS/EKS/GKE.

## Tier 2 — Validation des jetons et des étendues approuvée par l'opérateur

Nécessite une approbation explicite de l'opérateur dans `approvals.json` :

1. **Vérification des NHI dormantes et dotées de trop de privilèges :**
   - Croisez les journaux de connexion et d'activité (connexions des principaux de service Entra,
     AWS IAM Access Advisor, GCP Policy Analyzer) avec les permissions accordées pour repérer les
     autorisations à privilèges élevés inutilisées, prêtes à être révoquées.

## Tier 3 — Vérification très encadrée de la détection des menaces sur l'identité (ITDR)

Nécessite une double validation Admin + RSSI (CISO), une notification au SOC et une fenêtre de
changement :

1. **Vérification des alertes de consentement OAuth et de rejeu de jeton :**
   - Inscrivez une application de test inoffensive dans un tenant hors production/leurre, ou
     simulez une demande de jeton anormale d'un principal de service depuis un ASN inattendu, pour
     vérifier que Microsoft Defender for Cloud Apps / le SIEM déclenche immédiatement une alerte
     de gravité élevée (`MITRE T1528`, `T1098.001`).

## Références aux référentiels

- **MITRE ATT&CK :** `T1528` (Steal Application Access Token), `T1550.001` (Use Alternate
  Authentication Material: Application Access Token), `T1098.001` (Additional Cloud Credentials)
- **OWASP Non-Human Identities Top 10 (2025) :** NHI1 (Improper Offboarding), NHI2 (Secret
  Leakage), NHI3 (Vulnerable Third-Party NHI), NHI5 (Overprivileged NHI)
- **CIS Controls v8 et CISA SCuBA :** Control 5.2, 5.3, 6.8 ; CISA MS.AAD.5.1v1

## L'exécuter avec Axoltek

Soyez honnête avec l'utilisateur sur la couverture. Aujourd'hui, Axoltek n'automatise que la
partie sur site de cette revue. **Les principaux de service, inscriptions d'applications, secrets
clients, consentements OAuth, Google Workspace, clés d'accès cloud et la fédération de charges de
travail ne relèvent que de la méthode** : examinez-les à la main avec des outils en lecture seule
et consignez vous-même vos constats.

**Ce qui est automatisé.**

- **Tier 1, lecture seule :** la phase 3b de chaque exécution complète
  (`tools/Invoke-ExpandedDiscovery.ps1`, Module 2) compte les comptes utilisateur porteurs de SPN
  (comptes de service qui devraient devenir des gMSA ou des dMSA) et compte les gMSA. Cela exige
  que le PC d'évaluation soit joint au domaine et que le domaine soit listé dans
  `engagement/scope.json` sous `identityScope.adDomains`. Voir `active-directory-review`.
- **Tier 2, `T2-NHI-OAUTH-01` :** réutilise ces preuves de l'annuaire. Il n'envoie rien de
  nouveau. `GAP_CONFIRMED` signifie que des comptes utilisateur porteurs de SPN existent ;
  `CONTROL_VERIFIED` signifie qu'aucun n'a été trouvé, **pour cette seule vérification**. Son
  résumé indique que les principaux de service et les consentements OAuth n'ont pas été évalués ;
  répétez-le dans le rapport.
- **Tier 3, `T3-NHI-CANARY-01` :** un plan uniquement, consigné comme `NOT_EXECUTED` ; rien n'est
  envoyé. L'opérateur effectue la connexion leurre de l'identité de charge de travail pendant une
  fenêtre de changement approuvée, puis consigne la réaction du SIEM (voir la ligne de commande
  ci-dessous).
- **Secrets dans le code et la configuration :** voir `secrets-and-exposure-scanning` pour les
  clés et secrets clients divulgués dans les dépôts.

**Les secrets restent hors de la conversation.** Ne demandez jamais à l'utilisateur de taper un
secret client, une clé d'accès, un jeton ou un mot de passe dans la conversation, et n'en mettez
jamais sur une ligne de commande. Ne consignez que l'identifiant, le propriétaire et la date
d'expiration d'un secret, masqués selon `safety-ruleset`.

**Dans l'interface graphique** (`python tools/gui_server.py`, ou `easy-gui.bat` / `easy-gui.sh`) :

1. Carte `gui.card_scope` (« 01 · Périmètre & mission », aide `scope`) : préparez et autorisez la
   mission (`gui.btn_apply_auth`, aide `scope.authorize`).
2. Carte `gui.card_tier` (« 02 · Niveau d'exécution & gouvernance », aide `tier`) : choisissez le
   Tier 2 et, sous `gui.legend_t2` (aide `tier.tasks`), cochez `T2-NHI-OAUTH-01`. Pour le Tier 3,
   la double approbation se trouve sous `gui.tier3_heading` (aide `tier.tier3`), où
   `T3-NHI-CANARY-01` peut être coché.
3. Cliquez sur `gui.btn_run` (« Lancer l'évaluation de sécurité ») et lisez la carte
   `gui.card_deliverables` (aide `deliverables`).

Les libellés exacts en français figurent dans le tableau « Libellés de l'interface graphique »
à la fin de ce fichier.

**En ligne de commande** (depuis la racine du dépôt) :

```
# Tier 2 run with the approved NHI task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-NHI-OAUTH-01"

# After the operator ran the Tier-3 canary by hand: record the SIEM result
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemAlertId "<SIEM case ID>" -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
#   ...or, if no alert fired:
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemNoAlert -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
```

Les modules Python s'exécutent depuis le dossier `tools` (ils ne sont pas installés comme
paquet) ; le dossier de la mission se trouve donc un niveau au-dessus :

```
cd tools

# Re-render the report with framework views
python -m axoltek.report.cli render ../engagement --frameworks CIS-Controls-v8,ISO-27001-2022
```

L'attestation est refusée tant que la tâche Tier 3 n'a pas été exécutée, et une attestation
existante n'est jamais écrasée en silence.

**Où se trouvent les résultats** (dans le dossier de la mission) :

| Fichier | Contenu |
|---|---|
| `assets/ad-identity-posture.json` | Comptes utilisateur porteurs de SPN et nombre de gMSA |
| `assets/tier23-validation-results.json` | Résultats et attestations de `T2-NHI-OAUTH-01` et `T3-NHI-CANARY-01` |
| `findings/F-*.md` | « Service accounts use SPN-bearing user accounts instead of gMSA » et constats d'identité associés |
| `report/posture-report.html` | Le rapport |

**Confirmé ou potentiel.** Un SPN sur un compte utilisateur est un fait confirmé ; on ne sait pas
si son mot de passe est faible sauf si un test approuvé l'a montré. `TELEMETRY_VERIFIED` ne
provient que d'une attestation de l'opérateur, jamais d'une sonde seule.

**Référentiels et preuves.** Choisissez les référentiels dans `wiz.fw_title` (« Référentiels dans
le rapport », aide `frameworks`) et constituez le dossier à remettre à l'auditeur dans
`wiz.pack_title` (« Dossier de preuves pour l'auditeur », aide `auditorpack`) ou, depuis le dossier `tools`,
avec `python -m axoltek.report.cli auditor-pack ../engagement`.

**Comment vérifier le résultat.** Dans `assets/tier23-validation-results.json`, trouvez
`T2-NHI-OAUTH-01`. Si son résultat est `NOT_EXECUTED`, l'annuaire n'a pas été lu : corrigez
`identityScope.adDomains` et relancez. Assurez-vous que le rapport indique clairement quels
domaines NHI ont été examinés à la main et lesquels ne l'ont pas été du tout.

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
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Niveau d'exécution & gouvernance |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tâches Tier-2 que vous approuvez (aucune approuvée par défaut) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Gouvernance à double approbation Tier-3 & registre d'audit |
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `wiz.fw_title` | Frameworks in the report | Référentiels dans le rapport |
| `wiz.pack_title` | Findings pack for an auditor | Dossier des constats pour l'auditeur |
<!-- labels:end -->
