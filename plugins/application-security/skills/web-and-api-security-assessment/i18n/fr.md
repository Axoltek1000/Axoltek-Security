<!-- translation: lang=fr source=plugins/application-security/skills/web-and-api-security-assessment/SKILL.md source-sha256=6f8d8ba8c3ca status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Évaluation de la sécurité web et des API

Les applications web et les API constituent la surface d'attaque la plus exposée de
l'organisation, et pour une organisation de données et de géomatique, les API *sont* le produit :
points d'accès de données en masse, services de cartes/tuiles et flux d'intégration portent plus
de risques que n'importe quelle interface. Cette compétence teste les applications et services de
l'organisation pour les catégories de failles réellement exploitées par les attaquants, puis
confie chaque lacune à la correction. Ce sont des tests internes autorisés, pas du piratage
opportuniste.

**Prérequis :** périmètre validé, applications/API du périmètre et leurs environnements (de
préférence une préproduction identique à la production) listés dans `engagement/scope.md`, et
travail sous `safety-ruleset`. La revue passive, l'exploration (spidering), l'inspection TLS et
le DAST en mode sûr relèvent du Tier 1. Le fuzzing/l'injection actifs contre des applications en
service relèvent du Tier 2 (approbation humaine) : privilégiez une preuve non destructive en
lecture seule ; n'envoyez jamais de charges destructrices et n'exfiltrez jamais de données. Le
déni de service et les actions destructrices sont interdits à tous les tiers.

## Concevoir l'évaluation

1. **Cartographiez d'abord.** Suivez l'OWASP WSTG : énumérez les points d'accès, méthodes,
   paramètres, flux d'authentification et rôles. Pour les API, récupérez la spécification
   OpenAPI/Swagger et le schéma GraphQL ; ce sont les points d'accès non testés qui se font
   compromettre.
2. **Testez avec et sans authentification.** Commencez sans authentification pour voir ce
   qu'atteint un attaquant anonyme, puis avec authentification, en utilisant des comptes de test
   à privilèges minimaux pour chaque rôle, afin de révéler les failles de contrôle d'accès (un
   utilisateur peu privilégié qui atteint des données à privilèges élevés).
3. **Couvrez les Top 10.** OWASP Top 10 : injection, contrôle d'accès défaillant, mauvaise
   configuration de sécurité, SSRF, défaillances cryptographiques. OWASP API Security Top 10 :
   en particulier BOLA/autorisation défaillante au niveau des objets (changez un identifiant
   d'objet, vérifiez si l'enregistrement d'un autre locataire est renvoyé), authentification
   défaillante et autorisation défaillante au niveau des propriétés d'objets.
4. **Vérifiez TLS et la logique métier.** Validez les versions TLS, les suites de chiffrement, la
   chaîne de certificats et HSTS. Testez ensuite les failles de logique que les outils ne voient
   pas : contournement de workflow, affectation en masse, abus des limites de débit et des quotas
   sur les points d'accès d'export de données.

## Outillage (utilisé par l'équipe, à titre d'exemple)

OWASP ZAP (exploration + analyse active en mode sûr), Nikto (mauvaises configurations de
serveur), nuclei (vérifications à base de modèles) et testssl.sh (posture TLS). Burp Suite est
commercial : vérifiez les conditions de licence avant de vous y fier. Consignez l'outil, sa
version et la date du jeu de règles/des modèles pour le rapport. Éliminez le bruit ; la sortie
d'un analyseur est une liste de pistes, pas de constats.

## Consigner les constats

Écrivez chacun dans `engagement/findings/` selon le schéma de `risk-scoring` : quoi, où (point
d'accès/hôte masqué), preuve (extrait de requête/réponse avec toute donnée sensible masquée, plus
votre note de validation), impact métier, correction (mesure de sécurité précise : requêtes
paramétrées, contrôle d'autorisation au niveau des objets, changement d'en-tête/de
configuration) et références aux référentiels : identifiants OWASP Top 10 et API Security Top 10,
identifiants des tests OWASP WSTG, CIS Controls v8 (16 Application Software Security), NZISM,
NIST CSF 2.0. Dédupliquez par cause racine ; marquez les résultats non vérifiés comme
`candidate` (plausibles) jusqu'à confirmation.

## Garde-fous

- L'injection/le fuzzing actifs relèvent du Tier 2 : attendez l'approbation, privilégiez la
  préproduction et prouvez en lecture seule (récupérez un enregistrement, ne modifiez pas et ne
  videz pas la table).
- N'envoyez jamais de charges destructrices (DROP, DELETE en masse, XSS stocké visant de vrais
  utilisateurs) et n'exfiltrez jamais de données pour démontrer un constat (interdit).
- Surveillez toute dégradation ; ralentissez si une application peine. Consignez chaque session
  de test dans `activity-log.md`.
- Tirez le périmètre de `asset-discovery`, coordonnez les problèmes d'infrastructure avec
  `vulnerability-scanning`, notez via `risk-scoring`, rendez compte à `engagement-orchestrator`
  et installez les outils via `tool-installer`.

## L'exécuter avec Axoltek

**Tier :** la vérification web intégrée est une analyse d'exposition nuclei de chaque hôte du
périmètre qui répond sur un port web ou TLS. Par défaut, elle relève du Tier 1 et s'exécute
automatiquement ; la protection retire toujours les étiquettes de modèles `dos`, `intrusive`,
`fuzz` et `brute` et refuse les modèles qui envoient des charges d'exploitation. Le runner peut
à la place la mettre en file d'attente en Tier 2 (`-NucleiTier 2` sur
`tools/runner/run-engagement.ps1`), avec une tâche `T2-NUCLEI-<host>` par hôte, exécutée
uniquement après l'approbation d'une personne. `T2-APPSEC-SCAN-01` est une tâche récapitulative
Tier 2 : elle compte ce que nuclei a trouvé. Elle n'exécute ni ZAP, ni Nikto, ni aucun test
authentifié. Le DAST authentifié, les tests de logique métier et les vérifications BOLA/IDOR
**ne relèvent que de la méthode** ; Axoltek n'a aucune automatisation intégrée pour eux.

**Dans l'interface graphique :** remplissez la carte « 01 · Périmètre & mission »
(`gui.card_scope`, help id `scope`), puis cliquez sur « Lancer l'évaluation de sécurité »
(`gui.btn_run`, help id `run.controls`). L'analyse web Tier 1 s'exécute dans le cadre de
l'évaluation normale. Pour la tâche récapitulative Tier 2 : dans la carte « 02 · Niveau
d'exécution & gouvernance » (clé de libellé `gui.card_tier`, help id `tier`), choisissez
« Validation active contrôlée » (`gui.tier2_desc`), puis, sous « Tâches Tier-2 que vous
approuvez (aucune approuvée par défaut) » (`gui.legend_t2`, help id `tier.tasks`), cochez
`T2-APPSEC-SCAN-01`. Cliquez sur « Lancer l'évaluation de sécurité » (`gui.btn_run`, help id
`run.controls`).

**En ligne de commande :** `tools/easy-run.ps1` exécute la même évaluation. Pour le Tier 2,
ajoutez `-Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-APPSEC-SCAN-01"`. La
posture TLS peut être vérifiée via la protection (Tier 1) :
`tools/runner/Invoke-SafeScan.ps1 -Tool testssl.sh -Target <in-scope host> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`.
Ajouter `--phone-out` fait passer la vérification au Tier 2 (elle contacte des serveurs CRL/OCSP
tiers). `-ToolArgs --phone-out` exige `-Tier 2 -TaskId <task id>` et une approbation de cette
tâche dans `<engagement>/approvals.json`. Sans cela, la protection refuse l'exécution. Les cibles
publiques (exposées sur Internet) exigent d'abord un enregistrement de propriété
(`tools/Test-Ownership.ps1`).

**Où se trouvent les résultats :** la sortie de nuclei dans `evidence/nuclei_<host>.jsonl` ; le
JSON de testssl.sh dans `evidence/defensive/testssl.sh/` ; les résultats Tier 2 dans
`assets/tier23-validation-results.json` ; les constats dans `findings/` ; le rapport dans
`report/posture-report.html`. Régénérez les constats et le rapport après avoir ajouté des
preuves : `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` puis
`tools/build-report.ps1 -EngagementDir <engagement>`.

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

**Comment vérifier :** chaque constat web du rapport indique son modèle nuclei ou sa
vérification testssl. Les détections des analyseurs commencent comme `candidate` ; confirmez
chacune à la main (une seule requête en lecture seule) avant de la déclarer confirmée. Si aucun
hôte n'exposait de port web, le rapport indique que l'analyse web ne s'est pas exécutée. Cela
signifie « non évalué », pas « sûr ». Dites-le à l'utilisateur. Un résultat `CONTROL_VERIFIED`
pour `T2-APPSEC-SCAN-01` signifie seulement qu'aucune ligne nuclei n'a été trouvée dans les
fichiers `evidence/nuclei_*.jsonl`. Il donne le même résultat si nuclei ne s'est jamais exécuté,
et il compte le fichier de chaque hôte, pas seulement celui de la cible. Avant de déclarer un
hôte vérifié, vérifiez que `evidence/nuclei_<host>.jsonl` existe pour lui. Sinon, signalez l'hôte
comme non évalué.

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
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Périmètre & mission |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Périmètre & mission |
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Lancer, Arrêt d'urgence et Recommencer |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Niveau d'exécution & gouvernance |
| `help.tier.title` | 02 · Execution Tier | 02 · Niveau d'exécution |
| `gui.tier2_desc` | Controlled Active Validation | Validation active contrôlée |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tâches Tier-2 que vous approuvez (aucune approuvée par défaut) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Approbation des tâches Tier 2 / Tier 3 |
| `wiz.fw_title` | Frameworks in the report | Référentiels dans le rapport |
| `help.frameworks.title` | Frameworks in the report | Référentiels dans le rapport |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
| `wiz.pack_title` | Findings pack for an auditor | Dossier des constats pour l'auditeur |
| `help.auditorpack.title` | Auditor evidence pack | Dossier de preuves pour l'auditeur |
<!-- labels:end -->
