<!-- translation: lang=fr source=plugins/cloud-assessment/skills/cloud-control-plane-collection/SKILL.md source-sha256=d420f20f504e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Collecte sur le plan de contrôle cloud

Les adresses cloud changent sans cesse et se trouvent derrière du NAT : analyser les plages IP
cloud est lent et laisse échapper l'essentiel. Axoltek interroge plutôt l'API de gestion du
fournisseur cloud lui-même, avec une identité **en lecture seule**, pour savoir ce qui est
configuré. Cette compétence pilote ces collecteurs. `cloud-posture-review` est la méthode plus
large (quoi chercher et comment en juger) ; cette compétence-ci en est le complément « comment
lancer l'outil et lire ses résultats ».

**Prérequis :** périmètre validé, comptes ou abonnements cloud listés dans
`engagement/scope.md`, et travail sous `safety-ruleset`. La collecte est une vérification
authentifiée de **Tier 2** : elle ne fait que lire, mais elle se connecte au cloud du client,
donc une personne l'approuve. Elle ne crée, ne modifie et ne supprime jamais rien. Exploiter un
constat ou modifier une ressource est hors du champ de cette compétence.

## Ce que lisent les collecteurs

Chaque commande passe par une liste d'autorisation en lecture seule avant de s'exécuter (verbes
`get`, `list`, `describe`, `show`, `query` uniquement) ; tout ce qui ressemble à une écriture est
refusé.

| Fournisseur | Sources en lecture seule | Devient |
|---|---|---|
| AWS | `sts get-caller-identity`, constats actifs de Security Hub, constats actifs d'Inspector2, règles Config non conformes, instances EC2 et groupes de sécurité, détails d'autorisation IAM, le dernier rapport d'identifiants IAM (jamais généré par l'outil), trails CloudTrail et sélecteurs d'événements | `findings/F-CPOST-NN.md`, actifs cloud, vérifications de télémétrie |
| AWS | `iam get-account-summary` | `findings/F-CLOUD-NN.md` (MFA du compte root, clés d'accès root, utilisateurs IAM sans MFA) |
| Azure (cocher « Microsoft Entra / Azure ») | `account show`, évaluations Defender for Cloud, Resource Graph (ressources, NSG, applications web, comptes de stockage), paramètres de diagnostic des abonnements | `findings/F-CPOST-NN.md`, actifs cloud, vérifications de télémétrie |
| Entra ID, Google Cloud | une sonde de connexion chacun | confirme seulement l'accès ; la sonde seule ne produit aucun constat |

Règles de plan de contrôle appliquées à ces données :

- Azure App Service autorisant les identifiants de publication de base SCM/Kudu ou FTP.
- Azure Storage dont l'accès par clé partagée n'est pas désactivé.
- Stratégies AWS IAM autorisant `iam:PassRole` sans condition `iam:PassedToService`.
- Clés d'accès AWS de plus de 90 jours, et toute clé d'accès root.
- Groupes de sécurité / NSG ouverts à `0.0.0.0/0` sur des ports d'administration ou de base de
  données (SSH, RDP, SMB, SQL et similaires), affichés à la fois comme constat et sur l'actif.

Prérequis de télémétrie (écrits comme des vérifications, `pass` / `fail` / `not_assessed`) :
`D0-AWS-CLOUDTRAIL-MULTIREGION`, `D0-AWS-CLOUDTRAIL-DATA-EVENTS`,
`D0-AZ-ACTIVITY-LOG-DIAG` et `D0-ENTRA-DIAG-SETTINGS` (toujours `not_assessed`, car les verbes de
lecture autorisés ne permettent pas de le lire).

## Identifiants : manipulation sûre

- **Ne demandez jamais à l'utilisateur de taper ou de coller une clé, un secret client ou un mot
  de passe dans cette conversation.** N'en mettez jamais sur une ligne de commande, dans un
  script, dans `scope.json` ni dans aucun fichier du dépôt. Si l'utilisateur en propose un dans
  la conversation, dites-lui de ne pas le faire et suggérez-lui de le renouveler.
- Demandez une identité dédiée en lecture seule : AWS `SecurityAudit` + `ViewOnlyAccess` ;
  Azure `Reader` + `Security Reader`, Entra `Global Reader` ; GCP `Security Reviewer` +
  `Cloud Asset Viewer`. Jamais une identité propriétaire ou administrateur.
- Dans l'interface graphique, les champs d'identifiants sont remplis au moment de l'exécution,
  transmis à l'exécution sous forme de variables d'environnement standard du fournisseur, jamais
  enregistrés, et effacés à la fin de l'exécution.
- `scope.json` n'enregistre que *quels* fournisseurs sont autorisés
  (`credentialedScope.cloudTenants`), jamais un secret.

## L'exécuter avec Axoltek

**Dans l'interface graphique.** Ouvrez l'interface graphique (`easy-gui.bat` sous Windows,
`./easy-gui.sh` sous Linux/macOS).

1. **01 · Périmètre & mission** (`gui.card_scope`, help id `scope`) : choisissez la mission.
2. **02 · Niveau d'exécution & gouvernance** (`gui.card_tier`, help id `tier`) : choisissez le
   Tier 2. En dessous du Tier 2, les collecteurs se désactivent d'eux-mêmes.
3. **Examiner l'intérieur de vos ordinateurs (contrôles authentifiés)** (`wiz.cw_title`, help id
   `cred.wizard`) : le panneau **Environnement cloud / hybride détecté**
   (`gui.env_cloud_detected`, help id `cloud.cloud`) liste les clouds détectés. Si le vôtre
   manque, ouvrez **Mon environnement comprend aussi…** (`gui.env_more_summary`, help id
   `cloud.manual`) et cochez **AWS**, **Microsoft Entra / Azure** ou **Google Cloud**.
4. Cochez **Autoriser la découverte en lecture seule de {provider}** (`js.cloud_authorize`).
   Cela enregistre l'autorisation dans `scope.json`. Remplissez les champs d'identifiants en
   lecture seule qui apparaissent (ID de clé AWS, secret et région facultative ; ID client, ID
   de tenant et secret Azure ; ou le chemin d'un fichier de clé de compte de service GCP).
5. Cliquez sur **Lancer l'évaluation de sécurité** (`gui.btn_run`).
6. Examinez les résultats dans **04 · Livrables & hub exécutif** (`gui.card_deliverables`, help
   id `deliverables`) ; rattachez les constats aux référentiels avec **Référentiels dans le
   rapport** (`wiz.fw_title`, help id `frameworks`) et remettez les preuves avec **Dossier de
   preuves pour l'auditeur** (`wiz.pack_title`, help id `auditorpack`).

**En ligne de commande.** Exécutez depuis le dossier `tools`. Ajoutez d'abord l'autorisation à
`scope.json`, par exemple `"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}`
(fournisseurs : `aws` ; `azure` ou `entra`, qui lancent tous deux le collecteur Azure
Defender/Resource Graph, `entra` lançant en plus la sonde de connexion Entra ; `gcp`. La case
« Microsoft Entra / Azure » de l'interface graphique écrit `entra`). Définissez les variables
d'environnement standard du fournisseur dans votre propre session de terminal (pas dans un
fichier ni dans la conversation). Pour Azure, connectez aussi la CLI `az` à l'identité en lecture
seule, car les commandes Azure utilisent la session propre de la CLI.

| Tâche | Commande |
|---|---|
| Exécution guidée complète | `./easy-run.ps1 -Tier 2` |
| Collecteurs seuls, mission existante | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| Marquage de démonstration (usage développeur ; se connecte quand même au vrai cloud avec de vrais identifiants, et les résultats F-CPOST marqués sont filtrés des vrais rapports) | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| Consigner que le compte cloud vous appartient | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| Régénérer le rapport | `python -m axoltek.report.cli render <engagement>` |
| Pistes de portails oubliés à partir d'un export Certificate Transparency que vous avez enregistré (hors ligne ; domaines vérifiés uniquement) | `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>` |

Il n'existe pas de mode hors ligne avec données d'exemple pour les collecteurs cloud ;
`--demo-mode` n'empêche pas les vrais appels d'API. Pour l'enregistrement de propriété, le
dossier de la mission est déduit de `--scope` ; le préfixe de fournisseur de `--cloud-target`
doit être `aws`, `azure` ou `gcp` (utilisez `azure` avec l'ID de tenant pour un tenant Entra),
`--recorded-by` ne doit pas être vide, et la commande doit afficher `PASS`.

Le runner appelle le même module pendant sa phase de corrélation, uniquement lors d'une vraie
exécution Tier 2 ou plus et uniquement si une variable d'identifiant cloud est présente.

**Où se trouvent les résultats** (dans le dossier de la mission) :

- `findings/F-CLOUD-NN.md` et `findings/F-CPOST-NN.md` : constats au format du rapport, avec
  identifiants de comptes et de ressources masqués.
- `assets/cloud-tenant-posture.json` : par fournisseur, le compte (masqué), les décomptes et les
  `errors`.
- `assets/inventory.json` : ressources cloud fusionnées dans la liste des actifs.
- `findings/telemetry-prereqs.json` : les vérifications de télémétrie D-0, fusionnées avec les
  vérifications d'hôtes écrites par les autres phases (chaque producteur ne remplace que ses
  propres identifiants de vérification).
- `assets/cloud-posture.json` : une vérification Tier 1 distincte et plus ancienne, qui
  n'examine que les sessions CLI cloud déjà connectées sur cet ordinateur pour les identifiants
  listés dans `cloudScope` de `scope.json`. Ne confondez pas les deux.

**Comment vérifier.**

1. L'exécution affiche `cloud IAM posture: ...` et
   `cloud control-plane posture: N finding(s), M asset(s) (...)`. Une note comme
   `needs Tier 2+; skipped`, `no authorized AWS/Azure tenants in scope; skipped` ou
   `skipped (no creds)` vous indique précisément quelle condition n'était pas remplie.
2. Ouvrez `assets/cloud-tenant-posture.json`. Toute entrée `errors` (CLI non installée, échec de
   connexion, délai dépassé, sortie illisible) signifie que cette source n'a **pas été évaluée**.
   Signalez-la comme une lacune de couverture, jamais comme « aucun constat ».
3. Les constats cloud sont écrits avec le statut `candidate` et la confiance `confirmed
   (credentialed read-only)` : l'API du fournisseur a signalé la situation, mais une personne
   doit encore la confirmer lors du tri avant qu'elle compte comme constat confirmé. Tout ce que
   vous déduisez au-delà des données reste aussi `candidate` jusqu'à confirmation humaine.
4. Les constats ou actifs marqués `synthetic` proviennent de `--demo-mode` et ne doivent jamais
   apparaître dans un vrai rapport. Notez que `--demo-mode` ne marque que les constats F-CPOST,
   les actifs et les vérifications de télémétrie ; les constats F-CLOUD ne sont pas marqués par
   `--demo-mode`, et chaque exécution (démonstration ou non) interroge le vrai compte cloud.

## Découverte de portails par la transparence des certificats (ébauche verrouillée)

`axoltek.cloud.ct_portals` transforme des enregistrements Certificate Transparency en une liste de pistes de portails oubliés. Il ne contacte jamais lui-même un journal CT : il n'a ni client réseau ni bouton dans l'interface. Lancez-le avec `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>` ; le fichier est une liste JSON d'enregistrements CT que vous avez enregistrée au préalable (par exemple un export d'un site de recherche CT, enregistré à la main), chacun avec `hostname`, `common_name`, `name_value` et, en option, `first_seen` et `issuer`. Il ne fonctionne que pour les domaines disposant d'une preuve de propriété valide (de moins de 30 jours, faite avec le jeton de la mission en cours), écarte tout nom d'hôte hors du domaine vérifié et écrit `assets/ct-portal-candidates.json` avec le statut `assessed` ou `not_assessed`. Sans `--ct-export` ou sans preuve, chaque domaine est `not_assessed`. Les candidats sont des pistes qu'une personne examine et ajoute délibérément au périmètre ; rien ne les analyse. L'obtention de l'export lui-même correspond à la découverte CT manuelle décrite dans `external-exposure-and-ddos-resilience`.

## Limites, en toute honnêteté

- Les exécuteurs CLI par défaut n'ont pas été validés sur un compte cloud réel. Les règles sont
  testées unitairement avec des réponses de fournisseurs enregistrées.
- AWS exige des variables d'environnement de clé ; un profil ou une connexion SSO seuls ne
  franchissent pas le contrôle des identifiants.
- Google Cloud et Entra ne reçoivent qu'une sonde de connexion. Utilisez les services de posture
  natifs (Security Command Center, Entra ID Protection) et `entra-m365-review` pour aller plus
  loin.
- Les résultats sont plafonnés (200 constats Security Hub, 100 constats Inspector,
  500 ressources, 40 applications web, 10 trails). Les grands parcs nécessitent aussi la console
  native.

## Garde-fous

- Toujours en lecture seule. Ne suggérez jamais de commande d'écriture pour « prouver » un
  constat.
- Les identifiants passent uniquement par les champs de l'interface graphique ou par la session
  de terminal de l'utilisateur, jamais par cette conversation ; consignez les comptes touchés
  dans `activity-log.md`.
- Respectez la politique de tests d'intrusion de chaque fournisseur.
- Transmettez les règles ouvertes sur Internet à `external-exposure-and-ddos-resilience`,
  l'approfondissement des identités à `entra-m365-review` et
  `non-human-identity-and-oauth-review`, notez avec `risk-scoring` et rendez compte de
  l'avancement à `engagement-orchestrator`.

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
