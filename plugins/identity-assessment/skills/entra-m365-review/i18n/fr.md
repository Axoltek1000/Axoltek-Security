<!-- translation: lang=fr source=plugins/identity-assessment/skills/entra-m365-review/SKILL.md source-sha256=e196fae17374 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Revue d'Entra ID / M365

L'identité cloud est le joyau de la couronne d'un tenant moderne : Entra ID contrôle l'accès aux
boîtes aux lettres, aux fichiers et à chaque application SaaS derrière l'authentification unique.
Un seul Global Admin permanent, une voie d'authentification héritée non protégée ou un
consentement OAuth illicite peut discrètement livrer tout le tenant. Cette revue trouve ces
lacunes dans une optique défensive et associe à chacune sa correction.

**Prérequis :** périmètre validé, tenant(s) cible(s) listé(s) dans `engagement/scope.md`, et
travail sous `safety-ruleset`. La revue en lecture seule via Microsoft Graph et les portails
d'administration avec un rôle de lecteur à privilèges minimaux relève du Tier 1 (autonome). Toute
modification de stratégie, activation de rôle ou test d'identifiants/MFA relève du Tier 2
(approbation humaine explicite, sans risque de verrouillage, preuve en lecture seule de
préférence). Les actions destructrices, le déni de service ou l'exfiltration de données sont
interdits à tous les tiers. Les tenants hybrides interagissent avec l'environnement sur site :
associez cette revue à `active-directory-review`.

## Rôles privilégiés et accès conditionnel

- Examinez les attributions de rôles privilégiés : comptez les Global Admins (visez un petit
  groupe nominatif) et vérifiez si les rôles sont **permanents** ou **éligibles** via PIM, avec
  approbation et limites d'activation. Correction : passer les administrateurs permanents en
  éligible/juste-à-temps, exiger la MFA à l'activation, garder deux à quatre Global Admins.
- Évaluez les lacunes de couverture de l'accès conditionnel (Conditional Access) : MFA exigée
  partout (pas seulement pour certaines applications), authentification héritée bloquée,
  exigences de conformité / d'appareil géré, stratégies de connexion basées sur le risque, et
  aucune exclusion accidentelle de « tous les utilisateurs ». Correction : finaliser les
  stratégies en mode rapport seul ou non attribuées ; vérifier l'absence de trous de couverture.
- Confirmez l'usage des paramètres de sécurité par défaut ou d'un accès conditionnel
  personnalisé : un tenant qui n'a ni l'un ni l'autre est exposé. Correction : sans accès
  conditionnel personnalisé, activer les paramètres de sécurité par défaut.

## Méthodes d'authentification, comptes d'urgence et authentification héritée

- Examinez les méthodes MFA/sans mot de passe enregistrées ; orientez vers des méthodes
  résistantes à l'hameçonnage (FIDO2/clés d'accès, Windows Hello, certificats) et éloignez-vous
  du SMS/de l'appel vocal. Correction : régler la stratégie Authentication Methods pour
  privilégier les facteurs résistants à l'hameçonnage.
- Vérifiez que des comptes d'urgence (break-glass) existent, qu'ils sont exclus des stratégies
  d'accès conditionnel qui pourraient les bloquer, qu'ils utilisent des identifiants longs et
  uniques et qu'ils sont surveillés. Correction : deux comptes d'urgence uniquement cloud, avec
  alerte à chaque utilisation.
- Détectez les protocoles d'authentification hérités (IMAP/POP/SMTP AUTH, anciennes versions
  d'Office). Ils contournent la MFA. Correction : bloquer l'authentification héritée via l'accès
  conditionnel et désactiver ces protocoles.

## Invités, applications, consentement et synchronisation hybride

- Examinez l'accès invité/externe (B2B) et les paramètres inter-tenants : droits d'invitation
  trop larges et invités obsolètes. Correction : restreindre qui peut inviter, revoir les
  paramètres de collaboration externe, faire expirer les invités obsolètes.
- Examinez les inscriptions d'applications et les principaux de service, ainsi que les
  consentements OAuth, pour repérer un risque de consentement illicite (applications non
  vérifiées ou dotées de trop de permissions déléguées/d'application). Correction : exiger le
  consentement administrateur pour les étendues à risque, restreindre le consentement des
  utilisateurs.
- Examinez l'exposition d'Entra Connect / de la synchronisation cloud : le serveur de
  synchronisation est un actif tier-0 ; vérifiez la synchronisation du hachage de mot de passe
  ou l'authentification directe, et qu'un administrateur sur site ne peut pas rebondir vers le
  cloud. Correction : durcir l'hôte de synchronisation et le protéger comme un actif tier-0.

Outillage en lecture seule que l'équipe utilise avec autorisation, à titre d'exemple : Microsoft
Secure Score, Maester, ScubaGear (référentiels CISA SCuBA) et requêtes Graph en lecture seule.
Consignez l'outil et sa version. Activer réellement un rôle ou tester un identifiant relève du
Tier 2.

## Consigner les constats

Écrivez chacun dans `engagement/findings/` selon le schéma de `risk-scoring` : quoi, où
(identifiants de comptes/applications masqués), preuve (sortie du portail/de Graph ou
identifiant de l'outil, plus votre note), impact métier, correction (paramètre précis) et
références aux référentiels (Essential Eight « Multi-factor authentication » et « Restrict
administrative privileges », CIS Controls 5 et 6, NZISM, NZ PSR, NIST CSF 2.0 Protect/Detect).
Les organismes publics néo-zélandais doivent aussi s'aligner sur les référentiels de durcissement
M365 pertinents. Traitez tout identifiant découvert selon `safety-ruleset` : masquez-le, ne le
collez jamais.

## L'exécuter avec Axoltek

Soyez honnête avec l'utilisateur sur la couverture : **aujourd'hui, l'essentiel de cette revue
n'est qu'une méthode.** Axoltek ne lit pas encore l'accès conditionnel, PIM, les méthodes
d'authentification, les invités, les consentements OAuth, les connexions par authentification
héritée, les comptes d'urgence ni les paramètres d'Entra Connect. Faites ces vérifications à la
main avec les outils en lecture seule cités plus haut et consignez vous-même les constats.

**Ce qu'Axoltek automatise (Tier 2, lecture seule).** Le collecteur cloud
(`axoltek.cloud.cloud_posture`) s'exécute à la phase 5 d'une exécution Tier 2 lorsque Microsoft
Entra / Azure est autorisé dans le périmètre de la mission et que les informations du lecteur
sont fournies. Il :

- lance une sonde en lecture seule pour confirmer que l'accès lecteur fonctionne, et applique
  deux règles de base (ni Security Defaults ni MFA par accès conditionnel ; plus de cinq Global
  Administrators) uniquement lorsque ces signaux sont disponibles ;
- lit les ressources des abonnements Azure via Resource Graph et Defender for Cloud (par exemple
  l'accès par clé partagée au stockage, les identifiants de publication de base des applications
  web, les ports d'administration ouverts) ;
- consigne « Entra ID sign-in and audit logs exported by a diagnostic setting »
  (`D0-ENTRA-DIAG-SETTINGS`) comme **non évalué**, car la liste d'autorisation en lecture seule
  ne permet pas de le lire. Vérifiez-le dans le centre d'administration Entra.

Le collecteur utilise Azure CLI (`az`). Assurez-vous que `az` est installé et que l'opérateur s'y
est connecté, dans son propre terminal, au tenant autorisé avec un rôle de lecteur uniquement.

**Les identifiants restent hors de la conversation.** Le secret client de l'inscription
d'application se saisit uniquement dans l'interface graphique. Il est transmis à l'exécution
pour cette seule exécution et n'est jamais enregistré. **Ne demandez jamais à l'utilisateur de
taper un secret, un mot de passe ou un jeton dans la conversation**, et n'en mettez jamais sur
une ligne de commande. Si l'utilisateur commence à en partager un, arrêtez-le et indiquez-lui le
champ de l'interface graphique.

**Dans l'interface graphique** (`python tools/gui_server.py`, ou `easy-gui.bat` / `easy-gui.sh`) :

1. Carte `gui.card_scope` (« 01 · Périmètre & mission », aide `scope`) : préparez et autorisez la
   mission (`gui.btn_apply_auth`, aide `scope.authorize`).
2. Carte `wiz.cw_title` (« Examiner l'intérieur de vos ordinateurs (contrôles authentifiés) », aide
   `cred.wizard`) : si `gui.env_cloud_detected` (« Environnement cloud / hybride détecté », aide
   `cloud.cloud`) n'apparaît pas, ouvrez `gui.env_more_summary` (aide `cloud.manual`) et cochez
   `gui.env_opt_entra` (« Microsoft Entra / Azure »). Cochez « Autoriser la découverte en lecture seule de
   Microsoft Entra / Azure » et renseignez Azure Client ID, Azure Tenant ID et Azure Client
   Secret pour une inscription d'application **en lecture seule**.
3. Carte `gui.card_tier` (« 02 · Niveau d'exécution & gouvernance », aide `tier`) : choisissez le
   Tier 2.
4. Cliquez sur `gui.btn_run` (« Lancer l'évaluation de sécurité ») et lisez la carte
   `gui.card_deliverables` (aide `deliverables`).

Les libellés exacts en français figurent dans le tableau « Libellés de l'interface graphique »
à la fin de ce fichier.

Pour les tenants hybrides, exécutez aussi `active-directory-review` ; le serveur Entra Connect est
un actif tier-0.

**En ligne de commande** (depuis le dossier `tools`, car les modules Python ne sont pas installés
comme paquet ; le dossier de la mission se trouve donc un niveau au-dessus. L'exécution n'a lieu
qu'en Tier 2 ou plus, si le tenant est autorisé dans `scope.json` sous
`credentialedScope.cloudTenants` et si les informations du lecteur sont présentes dans
l'environnement du processus, ce que l'interface graphique fait pour une seule exécution) :

```
cd tools

python -m axoltek.cloud.cloud_posture ../engagement --tier 2

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

Si aucune information de lecteur n'est présente, le module affiche une note « skipped » et
n'écrit rien. C'est sûr et attendu.

**Où se trouvent les résultats** (dans le dossier de la mission) :

| Fichier | Contenu |
|---|---|
| `assets/cloud-tenant-posture.json` | Résultats normalisés du plan de contrôle, avec leur provenance |
| `findings/F-CLOUD-*.md` | Règles d'identité de base (MFA de référence, nombre de Global Admins) quand les signaux existent |
| `findings/F-CPOST-*.md` | Constats sur le plan de contrôle Azure |
| `findings/telemetry-prereqs.json` | Prérequis de journalisation, dont le paramètre de diagnostic Entra non évalué |
| `report/posture-report.html` | Le rapport, avec les vues d'écarts par référentiel |

**Confirmé ou potentiel.** Un paramètre lu dans le tenant est un fait confirmé. Une vérification
que le collecteur n'a pas pu lire est « non évaluée », jamais « réussie ». Les constats manuels
que vous ajoutez doivent indiquer quel outil, et quelle version, a produit la preuve.

**Référentiels et preuves.** Choisissez les référentiels dans `wiz.fw_title` (« Référentiels dans
le rapport », aide `frameworks`). Constituez le dossier à remettre à l'auditeur dans
`wiz.pack_title` (« Dossier de preuves pour l'auditeur », aide `auditorpack`) ou, depuis le dossier `tools`,
avec `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022`.

**Comment vérifier le résultat.** Ouvrez `assets/cloud-tenant-posture.json` et confirmez que le
tenant Entra/Azure apparaît sans note d'erreur. Si le journal d'exécution indique « no authorized
cloud tenants in scope » ou « no credentials in environment », corrigez l'autorisation ou les
informations du lecteur, puis relancez.

## Garde-fous

- Par défaut, revue en lecture seule avec un lecteur à privilèges minimaux ; ne modifiez jamais
  les stratégies d'accès conditionnel, les rôles ni les paramètres du tenant pendant la revue.
- Aucun test d'identifiants ou de MFA, ni aucune pulvérisation de mots de passe, sans
  approbation Tier 2 et sans plan évitant les verrouillages (respectez Smart Lockout ; limitez le
  rythme).
- N'exfiltrez jamais de données ni de jetons du tenant. Consignez chaque action dans
  `activity-log.md` ; faites remonter toute étape incertaine via `engagement-orchestrator`.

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
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | Environnement cloud / hybride détecté |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | Mon environnement comprend aussi… (révéler manuellement si non détecté automatiquement) |
| `gui.env_opt_entra` | Microsoft Entra / Azure | Microsoft Entra / Azure |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Niveau d'exécution & gouvernance |
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `wiz.fw_title` | Frameworks in the report | Référentiels dans le rapport |
| `wiz.pack_title` | Findings pack for an auditor | Dossier des constats pour l'auditeur |
<!-- labels:end -->
