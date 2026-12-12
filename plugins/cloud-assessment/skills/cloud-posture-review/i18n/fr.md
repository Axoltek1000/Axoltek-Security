<!-- translation: lang=fr source=plugins/cloud-assessment/skills/cloud-posture-review/SKILL.md source-sha256=abddcf3f1576 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Revue de la posture cloud

La plupart des compromissions cloud viennent d'une configuration, pas d'un exploit astucieux :
un bucket ouvert, un rôle trop permissif, une base de données publique, une journalisation
désactivée. Cette compétence examine le *plan de contrôle et la configuration* des abonnements,
comptes et projets de l'organisation pour trouver ces lacunes avant quelqu'un d'autre. C'est une
revue de référentiel en lecture seule, pas une attaque.

**Prérequis :** périmètre validé, comptes/abonnements/projets du périmètre listés dans
`engagement/scope.md`, et travail sous `safety-ruleset`. La revue en lecture seule de la
configuration/des API au moyen d'un rôle d'audit à privilèges minimaux (par exemple AWS
`SecurityAudit`/`ViewOnlyAccess`, Azure `Reader`/`Security Reader`, GCP `roles/viewer` +
`securityReviewer`) relève du Tier 1 et est autonome. Toute modification d'une ressource, ou
l'exploitation d'un constat, relève du Tier 2 (approbation humaine). Le déni de service, les
actions destructrices et l'exfiltration de données sont interdits à tous les tiers. Respectez la
politique de tests d'intrusion du fournisseur : AWS, Azure et GCP publient chacun leurs règles,
et certains tests exigent une notification préalable ; la revue passive de configuration n'en
exige généralement pas, mais vérifiez-le avant toute étape active.

## Examiner le plan de contrôle

1. **Identités et accès (moindre privilège).** Énumérez IAM/RBAC : rôles trop permissifs,
   actions/ressources génériques (`*`), clés d'accès inutilisées ou de longue durée, principaux
   obsolètes, relations de confiance entre comptes et chemins d'élévation de privilèges.
   Confirmez la MFA sur les comptes root/d'urgence et toutes les identités privilégiées ;
   signalez les droits d'administration permanents qui devraient être attribués juste-à-temps.
2. **Exposition publique.** Stockage ouvert (buckets S3 publics / conteneurs blob Azure /
   buckets GCS), instantanés de disque/AMI/images publics, groupes de sécurité / NSG / règles de
   pare-feu ouverts à `0.0.0.0/0`, et bases de données ou ports d'administration joignables
   depuis Internet.
3. **Chiffrement et gestion des clés.** Chiffrement au repos du stockage, des volumes et des
   bases de données, et chiffrement en transit ; clés gérées par le client ou par le
   fournisseur, rotation des clés et stratégie d'accès au coffre (KMS / Key Vault / Cloud KMS).
4. **Journalisation et surveillance.** CloudTrail / Azure Monitor + Activity Log / Cloud Logging
   activés sur tous les comptes et toutes les régions, intégrité et conservation des journaux,
   et remontée des constats dans le service de posture natif.
5. **Segmentation réseau.** Conception des VPC/VNet, isolement des sous-réseaux et des niveaux,
   appairages et chemins de sortie, et segmentation adaptée des charges de travail sensibles.
6. **Secrets et métadonnées.** Secrets intégrés dans les user-data/métadonnées des instances,
   les modèles de lancement, la configuration d'environnement ou l'IaC ; posture du service de
   métadonnées des instances (par exemple IMDSv2 imposé).

## Outillage (utilisé par l'équipe, en lecture seule, à titre d'exemple)

Des auditeurs multicloud comme ScoutSuite ou Prowler, et les services de posture natifs — AWS
Security Hub, Microsoft Defender for Cloud, GCP Security Command Center — s'exécutent avec le
rôle d'audit. Rattachez les résultats au référentiel CIS cloud concerné (AWS/Azure/GCP
Foundations) pour mesurer les écarts. Consignez l'outil, sa version et la version du référentiel
pour le rapport. Tout cela est en lecture seule (Tier 1).

## Consigner les constats

Écrivez chacun dans `engagement/findings/` selon le schéma de `risk-scoring` : quoi, où
(identifiants de comptes/ressources masqués), preuve (appel d'API ou chemin dans la console, et
vérification du référentiel en échec), impact métier, correction (changement de configuration
précis) et références aux référentiels : identifiants des contrôles du référentiel CIS cloud,
plus CIS Controls v8 3 (Data Protection), 4 (Secure Configuration), 5 (Account Management),
6 (Access Control) ; recommandations de sécurité cloud du NZISM ; NZ PSR ; NIST CSF 2.0.
Dédupliquez par cause racine (un garde-fou mal configuré sur 40 ressources est un seul constat,
avec un nombre de ressources touchées). Marquez les résultats non vérifiés comme `candidate`
(plausibles) jusqu'à confirmation.

## Garde-fous

- Lecture seule par défaut. Ne modifiez, ne désactivez et ne supprimez jamais une ressource pour
  démontrer un constat : attendez l'approbation Tier 2 et privilégiez une preuve en lecture
  seule.
- Respectez la politique de tests d'intrusion du fournisseur et notifiez-le si nécessaire ; une
  revue passive n'est pas une excuse pour s'en dispenser.
- N'extrayez ni ne copiez jamais de données réelles depuis le stockage ou les bases de données
  pour prouver une exposition (interdit) ; décrivez plutôt l'exposition à partir de la
  configuration.
- Traitez les identifiants du rôle d'audit selon `safety-ruleset` et ne les collez jamais nulle
  part. Consignez chaque compte/projet touché dans `activity-log.md`.
- Transmettez les expositions côté Internet à `external-exposure-and-ddos-resilience`,
  approfondissez les identités avec `identity-assessment`, tirez le périmètre de
  `asset-discovery`, notez via `risk-scoring` et rendez compte de l'avancement à
  `engagement-orchestrator`.

## L'exécuter avec Axoltek

Axoltek automatise la partie collecte en lecture seule de cette revue pour **AWS** et
**Microsoft Azure**, plus une sonde de connexion de base pour **Entra ID** et **Google Cloud**.
Le guide détaillé des collecteurs (ce que chacun lit, ses limites et comment le dépanner) se
trouve dans la compétence `cloud-control-plane-collection`. Les étapes de jugement ci-dessus
(conception du moindre privilège, segmentation, rattachement aux référentiels, déduplication par
cause racine) restent les vôtres.

**Tier.** La collecte cloud est une vérification authentifiée de **Tier 2**, même si elle ne
fait que lire. Elle ne s'exécute que si toutes ces conditions sont réunies : l'exécution est en
Tier 2 ou plus, le fournisseur est coché comme autorisé dans `scope.json`
(`credentialedScope.cloudTenants`), et un identifiant en lecture seule pour ce fournisseur est
présent pour cette exécution. S'il en manque une, ce fournisseur est ignoré et la raison est
consignée. Elle ne modifie jamais une ressource cloud.

**Identifiants.** Ne demandez jamais à l'utilisateur de taper ou de coller une clé cloud, un
secret client ou un mot de passe dans cette conversation, et n'en mettez jamais sur une ligne de
commande, dans un script ou dans un fichier du dépôt. L'utilisateur le saisit dans les champs de
l'interface graphique (ou dans sa propre session de terminal, sous forme de variables
d'environnement standard du fournisseur). Il n'est utilisé que pour cette exécution, puis
effacé. Demandez à l'utilisateur de créer une identité dédiée en lecture seule : AWS
`SecurityAudit` + `ViewOnlyAccess` ; Azure `Reader` + `Security Reader` et Entra `Global
Reader` ; GCP `Security Reviewer` + `Cloud Asset Viewer`.

**Dans l'interface graphique.** Ouvrez l'interface graphique (`easy-gui.bat` sous Windows,
`./easy-gui.sh` sous Linux/macOS).

1. Dans **01 · Périmètre & mission** (`gui.card_scope`, help id `scope`), choisissez ou créez la
   mission.
2. Dans **02 · Niveau d'exécution & gouvernance** (`gui.card_tier`, help id `tier`), choisissez
   le Tier 2.
3. Dans **Examiner l'intérieur de vos ordinateurs (contrôles authentifiés)** (`wiz.cw_title`,
   help id `cred.wizard`), repérez **Environnement cloud / hybride détecté**
   (`gui.env_cloud_detected`, help id `cloud.cloud`). Si votre cloud n'a pas été détecté, ouvrez
   **Mon environnement comprend aussi…** (`gui.env_more_summary`, help id `cloud.manual`) et
   cochez **AWS**, **Microsoft Entra / Azure** ou **Google Cloud**.
4. Cochez **Autoriser la découverte en lecture seule de {provider}** (`js.cloud_authorize`) et
   remplissez les champs d'identifiants en lecture seule qui apparaissent.
5. Cliquez sur **Lancer l'évaluation de sécurité** (`gui.btn_run`).
6. Lisez les résultats dans **04 · Livrables & hub exécutif** (`gui.card_deliverables`, help id
   `deliverables`). Utilisez **Référentiels dans le rapport** (`wiz.fw_title`, help id
   `frameworks`) pour rattacher les constats cloud à ISO 27001:2022, SOC 2, PCI DSS v4.0.1,
   NIST CSF 2.0 ou NZISM, et **Dossier de preuves pour l'auditeur** (`wiz.pack_title`, help id
   `auditorpack`) pour remettre les preuves à un auditeur.

**En ligne de commande.** Exécutez depuis le dossier `tools` du dépôt.

| Tâche | Commande |
|---|---|
| Exécution guidée complète avec collecte cloud | `./easy-run.ps1 -Tier 2` (identifiants en variables d'environnement dans votre propre session) |
| Collecte cloud seule, sur une mission existante | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| Marquage de démonstration (usage développeur ; se connecte quand même au vrai cloud avec de vrais identifiants, et les résultats F-CPOST marqués sont filtrés des vrais rapports) | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| Consigner qu'un compte cloud vous appartient | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| Régénérer le rapport | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` |
| Constituer le dossier de preuves pour l'auditeur | `python -m axoltek.report.cli auditor-pack <engagement>` |

En ligne de commande, ajoutez d'abord le tenant à `scope.json`, par exemple
`"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}`.

Il n'existe pas de mode hors ligne avec données d'exemple pour les collecteurs cloud ;
`--demo-mode` n'empêche pas les vrais appels d'API. Pour l'enregistrement de propriété, le
dossier de la mission est déduit de `--scope` ; le préfixe de fournisseur de `--cloud-target`
doit être `aws`, `azure` ou `gcp` (utilisez `azure` avec l'ID de tenant pour un tenant Entra),
`--recorded-by` ne doit pas être vide, et la commande doit afficher `PASS`.

**Où se trouvent les résultats** (dans le dossier de la mission) :

- `findings/F-CLOUD-NN.md` : fondamentaux d'identité AWS issus du résumé du compte (MFA du compte
  root, clés d'accès root, utilisateurs IAM sans MFA). Pour Entra et Google Cloud, la sonde par
  défaut confirme seulement que la connexion en lecture seule fonctionne ; elle ne produit pas de
  constats à elle seule (utilisez `entra-m365-review` pour approfondir Entra).
- `findings/F-CPOST-NN.md` : posture du plan de contrôle (Security Hub, Inspector, Config,
  Defender for Cloud, Resource Graph, groupes de sécurité / NSG ouverts sur Internet,
  identifiants de publication Kudu/FTP, accès par clé partagée au stockage, `iam:PassRole` sans
  condition de service, anciennes clés d'accès).
- `assets/cloud-tenant-posture.json` : décomptes par fournisseur et éventuelles erreurs de
  collecte.
- `assets/inventory.json` : ressources cloud fusionnées dans la liste des actifs.
- `findings/telemetry-prereqs.json` : si CloudTrail et les paramètres de diagnostic Azure sont
  activés (réussi, échoué ou non évalué).
- `report/` : le rapport généré et, s'il a été constitué, `report/auditor-evidence-pack.zip`.

**Comment vérifier.** Le journal d'exécution affiche une ligne par étape, par exemple
`cloud control-plane posture: N finding(s), M asset(s) (...)`. Ouvrez
`assets/cloud-tenant-posture.json` : une entrée `errors` pour un fournisseur signifie que cette
partie n'a pas été évaluée (CLI manquante, échec de connexion ou délai dépassé), ce qui n'est pas
la même chose que « aucun problème ». Indiquez-le dans le rapport. Les constats cloud sont écrits
avec le statut `candidate` et la confiance `confirmed (credentialed read-only)` : l'API du
fournisseur a signalé la situation, mais une personne doit encore la confirmer lors du tri avant
qu'elle compte comme constat confirmé. Tout ce qui est déduit reste aussi `candidate`. Les
résultats marqués synthétiques par `--demo-mode` (uniquement les constats et actifs F-CPOST, pas
F-CLOUD) sont filtrés des vrais rapports, même s'ils proviennent du vrai compte cloud.

**Limites, en toute honnêteté.** Les exécuteurs CLI par défaut n'ont pas été testés sur un
compte cloud réel ; les règles sont testées avec des réponses de fournisseurs enregistrées. La
vérification AWS exige des variables d'environnement de clé (un profil ou une connexion SSO
seuls ne franchissent pas le contrôle des identifiants). Les commandes Azure utilisent la
session connectée propre de la CLI `az` : connectez d'abord `az` à l'identité en lecture seule.
Google Cloud ne reçoit qu'une sonde de projet de base (pas encore de collecteur approfondi) :
examinez GCP avec son Security Command Center natif. Les résultats sont plafonnés (par exemple
200 constats Security Hub, 500 ressources) ; les très grands parcs nécessitent donc aussi le
service de posture natif.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers
et noms de compétences restent en anglais. Le fichier `SKILL.md` en anglais fait foi.

## Libellés de l'interface graphique

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Périmètre & mission |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Périmètre & mission |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Niveau d'exécution & gouvernance |
| `help.tier.title` | 02 · Execution Tier | 02 · Niveau d'exécution |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Examiner l'intérieur de vos ordinateurs (contrôles authentifiés) |
| `help.cred.wizard.title` | Look inside your computers | Examiner l'intérieur de vos ordinateurs |
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | Environnement cloud / hybride détecté |
| `help.cloud.cloud.title` | Cloud accounts | Comptes cloud |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | Mon environnement comprend aussi… (révéler manuellement si non détecté automatiquement) |
| `help.cloud.manual.title` | My environment also includes... | Mon environnement comprend aussi... |
| `js.cloud_authorize` | Authorize read-only discovery of {provider} | Autoriser la découverte en lecture seule de {provider} |
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
| `wiz.fw_title` | Frameworks in the report | Référentiels dans le rapport |
| `help.frameworks.title` | Frameworks in the report | Référentiels dans le rapport |
| `wiz.pack_title` | Findings pack for an auditor | Dossier des constats pour l'auditeur |
| `help.auditorpack.title` | Auditor evidence pack | Dossier de preuves pour l'auditeur |
<!-- labels:end -->
