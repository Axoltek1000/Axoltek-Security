<!-- translation: lang=fr source=plugins/application-security/skills/secrets-and-exposure-scanning/SKILL.md source-sha256=fc4147f7ca04 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Recherche de secrets et d'expositions

Une seule clé AWS ou un seul mot de passe de base de données commité peut annuler toutes les
autres mesures de sécurité. Les secrets fuient dans l'historique git, des fichiers de
configuration oubliés, les journaux CI et les couches figées des images de conteneurs, et ils
persistent longtemps après que le fichier visible a été « corrigé ». Cette compétence passe au
crible les dépôts et espaces de stockage de l'organisation pour les trouver, afin qu'ils soient
renouvelés avant que quelqu'un d'autre ne les utilise.

**Prérequis :** périmètre validé, dépôts/partages/registres/systèmes CI du périmètre listés dans
`engagement/scope.md`, et travail sous `safety-ruleset`. L'analyse du code, des partages et des
images de l'organisation relève du Tier 1 et est autonome. Valider qu'un identifiant découvert
est actif (en faisant un appel authentifié avec lui) relève du Tier 2 (approbation humaine).
Utiliser un identifiant découvert pour accéder à des données ou les déplacer au-delà d'une
vérification minimale d'activité est interdit à tous les tiers.

## Analyser les sources

1. **Analysez l'historique, pas seulement HEAD.** Un secret retiré du fichier actuel reste dans
   l'historique git et reste valide tant qu'il n'est pas renouvelé. Analysez tout l'historique et
   toutes les branches. Couvrez les partages de fichiers, les dépôts de configuration, l'IaC, les
   variables et journaux CI/CD, et les images de conteneurs.
2. **Privilégiez les résultats vérifiés plutôt que les correspondances de motifs.** Les
   détections par entropie et par expression régulière sont bruitées. Préférez les outils qui
   vérifient qu'un secret est actif, pour classer l'exposition réelle avant les valeurs expirées
   ou d'exemple.
3. **Classez selon le rayon d'impact.** Une clé cloud de production, un compte de service de
   domaine ou une clé de signature passent avant un vieux jeton de développement. Notez à quoi le
   secret donne accès et s'il est encore valide.

## Outillage (utilisé par l'équipe, à titre d'exemple)

TruffleHog (analyse l'historique et vérifie les identifiants actifs auprès des fournisseurs),
Gitleaks (détection rapide par motifs et entropie dans tout l'historique) et Trivy en mode
secret (dépôts, systèmes de fichiers et images de conteneurs). Consignez l'outil, sa version et
la date du jeu de règles. Transmettez les constats sur les images à
`container-and-kubernetes-security`.

## Traitement des secrets découverts

Selon `safety-ruleset` : masquez chaque secret dans les notes et les rapports (par exemple
`AKIA****`, seulement les quatre derniers caractères), ne collez jamais un secret complet nulle
part, et prouvez un constat par l'emplacement et le type plutôt que par la valeur. Confirmer
qu'un secret est actif relève du Tier 2 et doit rester minimal : un seul appel authentifié de
métadonnées/d'identité, rien de plus. Faites remonter immédiatement toute clé de production
active et valide au responsable de la mission pour un renouvellement hors bande ; n'attendez pas
le rapport.

## Consigner les constats

Écrivez chacun dans `engagement/findings/` selon le schéma de `risk-scoring` : quoi (type de
secret, masqué), où (dépôt + chemin + commit, ou partage/image), preuve (nom du détecteur,
vérifié/non vérifié, correspondance masquée), impact métier (ce qu'il permet d'ouvrir),
correction (renouveler d'abord l'identifiant, puis purger l'historique et le déplacer dans un
gestionnaire de secrets) et références aux référentiels : CIS Controls v8 (3 Data Protection,
5 Account Management, 6 Access Control), gestion des clés et identifiants du NZISM, NIST CSF 2.0
Protect. Dédupliquez par cause racine ; une clé renouvelée n'est close qu'une fois invalidée.

## Garde-fous

- La correction, c'est le renouvellement, pas la suppression : retirer le fichier laisse
  l'historique et l'accès actif intacts.
- Ne stockez, ne collez et ne transmettez jamais un secret actif en clair ; masquez-le dans
  chaque document produit. La validation d'activité relève du Tier 2 ; tout ce qui va au-delà
  est interdit.
- Consignez chaque source analysée dans `activity-log.md`. Tirez le périmètre de
  `asset-discovery`, notez via `risk-scoring`, rendez compte à `engagement-orchestrator` et
  installez les outils via `tool-installer`.

## L'exécuter avec Axoltek

**Tier :** l'analyse des dossiers et dépôts du périmètre avec gitleaks, trufflehog ou Trivy (mode
secret) relève du Tier 1, via la protection. La protection désactive la vérification des secrets
actifs en ajoutant `--no-verification` à trufflehog. Vérifier si un secret trouvé est encore
actif exige les trois conditions : Tier 2, `liveSecretVerification.enabled = true` dans
`scope.json`, et une approbation liée à la commande exacte. Ne demandez jamais à l'utilisateur de
taper ou de partager un secret ou un mot de passe dans cette conversation. Ne rapportez que la
valeur masquée et l'endroit où elle a été trouvée.

**Dans l'interface graphique :** il n'y a pas encore de carte pour la recherche de secrets.
L'interface graphique exécute uniquement l'évaluation normale (« Lancer l'évaluation de
sécurité », `gui.btn_run`, help id `run.controls`). Utilisez la ligne de commande ci-dessous, et
dites clairement à l'utilisateur que cette partie n'est pour l'instant disponible qu'en ligne de
commande.

**En ligne de commande :** listez les dossiers que vous pouvez analyser dans `scope.json` sous
`inScopePaths` (chemins locaux uniquement ; les URL et les partages réseau sont refusés). Puis
exécutez via la protection :

- `tools/runner/Invoke-SafeScan.ps1 -Tool gitleaks -Target <repo folder> -ToolArgs git -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (la protection ajoute `--redact` et la sortie JSON).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trufflehog -Target <repo folder> -ToolArgs git -OutputFile <engagement>/evidence/trufflehog-<name>.jsonl -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (trufflehog écrit des lignes JSON dans la console ; `-OutputFile` les place là où l'étape des
  constats les lit ; la protection vide les champs secrets `Raw` et `RawV2`).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <folder> -ToolArgs fs -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  pour les fichiers, ou `-ToolArgs image` avec une image listée dans `inScopeImages`.

**Où se trouvent les résultats :** le JSON de gitleaks et de Trivy dans
`evidence/defensive/<tool>/` ; le fichier de trufflehog là où pointe `-OutputFile` ; chaque
exécution est consignée dans `activity-log.md` et dans le fichier chaîné par empreintes
`evidence/evidence-manifest.jsonl`. Les constats n'enregistrent que la règle ou le détecteur, le
fichier et la ligne. La valeur du secret n'est jamais stockée. Régénérez les constats et le
rapport après avoir ajouté des preuves : `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>`
puis `tools/build-report.ps1 -EngagementDir <engagement>`.

**À propos des résultats d'outils exécutés via la protection (lacune connue).** La protection
enregistre le JSON de chaque outil sous `evidence/defensive/<tool>/`, mais
`tools/ConvertTo-Findings.ps1` ne lit actuellement le JSON des outils qu'à la racine de
`evidence/`, et uniquement lorsque le nom du fichier contient le nom de l'outil (par exemple
`evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`,
`evidence/testssl-host.json`). En attendant la correction, copiez le fichier un niveau plus haut
en gardant le nom de l'outil dans son nom, puis régénérez les constats et le rapport. Dites à
l'utilisateur que vous l'avez fait ; ne le cachez pas. Copiez, ne déplacez pas. L'original sous
`evidence/defensive/<tool>/` reste la preuve inscrite au manifeste. Notez la copie, avec son
SHA-256 (`Get-FileHash`), dans `activity-log.md`.

**Comment vérifier :** chaque constat de secret indique l'outil, la règle et l'emplacement, et
précise si l'outil l'a signalé comme actif. Un constat reste ouvert tant que l'identifiant n'a
pas été renouvelé et que l'ancienne valeur fonctionne encore ; supprimer le fichier n'est pas une
correction. Faites remonter immédiatement tout identifiant de production actif au responsable de
la mission, en dehors du rapport.

Pour rattacher les constats à ISO 27001, SOC 2, PCI DSS ou à une loi sur la protection des
données, utilisez « Référentiels dans le rapport » (`wiz.fw_title`, help id `frameworks`) dans la
carte « 04 · Livrables & hub exécutif » (`gui.card_deliverables`, help id `deliverables`). Pour un
auditeur, constituez le « Dossier de preuves pour l'auditeur » (`wiz.pack_title`, help id
`auditorpack`) ou exécutez
`python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1`
depuis le dossier `tools`. Ce rattachement est indicatif ; ne le présentez jamais comme une
certification ou une conformité.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers
et noms de compétences restent en anglais. Le fichier `SKILL.md` en anglais fait foi.

## Libellés de l'interface graphique

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Lancer, Arrêt d'urgence et Recommencer |
| `wiz.fw_title` | Frameworks in the report | Référentiels dans le rapport |
| `help.frameworks.title` | Frameworks in the report | Référentiels dans le rapport |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
| `wiz.pack_title` | Findings pack for an auditor | Dossier des constats pour l'auditeur |
| `help.auditorpack.title` | Auditor evidence pack | Dossier de preuves pour l'auditeur |
<!-- labels:end -->
