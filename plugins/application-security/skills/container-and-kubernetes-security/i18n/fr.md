<!-- translation: lang=fr source=plugins/application-security/skills/container-and-kubernetes-security/SKILL.md source-sha256=e747d3bd4405 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Sécurité des conteneurs et de Kubernetes

La revue de la posture cloud s'arrête au plan de contrôle ; la couche conteneurs et Kubernetes
est celle où les charges de travail de l'organisation s'exécutent réellement, et elle a ses
propres faiblesses : un pod privilégié, un rôle RBAC générique, un réseau de pods à plat, un
secret intégré dans une image. Cette compétence examine les images et clusters de l'organisation
au regard de référentiels reconnus, pour faire ressortir ces lacunes d'exécution avant qu'un
attaquant ne s'en serve pour rebondir. C'est une revue en lecture seule, pas une attaque contre
le cluster.

**Prérequis :** périmètre validé, registres/clusters/espaces de noms du périmètre listés dans
`engagement/scope.md`, et travail sous `safety-ruleset`. La revue en lecture seule au moyen d'un
compte d'audit à privilèges minimaux (analyse d'images, `get`/`list` des objets du cluster,
vérifications de référentiel) relève du Tier 1 et est autonome. Déployer une charge de travail
de test, modifier une ressource ou exploiter une mauvaise configuration relève du Tier 2
(approbation humaine). Le déni de service, les actions destructrices et l'exfiltration de
données sont interdits à tous les tiers.

## Examiner les images

1. **Vulnérabilités et mauvaises configurations.** Analysez les images pour repérer les CVE du
   système et des bibliothèques ainsi que les mauvaises pratiques : exécution en root, absence
   d'empreintes (digests) épinglées, images de base surdimensionnées, secrets intégrés.
   Transmettez l'analyse approfondie des dépendances à `software-supply-chain-review`.
2. **IaC.** Examinez les Dockerfiles, les manifestes Kubernetes et les charts Helm comme du code :
   `securityContext` au moindre privilège, capacités retirées, système de fichiers racine en
   lecture seule, limites de ressources.

## Examiner le cluster

1. **Moindre privilège RBAC.** Énumérez les rôles et liaisons à la recherche de verbes ou de
   ressources génériques, de la prolifération de `cluster-admin` et de comptes de service dotés
   de plus de droits que nécessaire.
2. **Posture de pod dangereuse.** Signalez les conteneurs `privileged`, `hostPath`,
   `hostNetwork`/`hostPID` et l'autorisation d'élévation de privilèges ; imposez les règles via
   les Pod Security Standards / le contrôle d'admission.
3. **Stratégie réseau.** Confirmez un refus par défaut entre espaces de noms plutôt qu'un réseau
   de pods à plat, entièrement joignable.
4. **Secrets et contrôle d'admission.** Vérifiez comment les secrets sont stockés et montés
   (gestionnaire de secrets externe ou simples Kubernetes Secrets), le chiffrement d'etcd, et
   qu'un contrôleur d'admission (par exemple OPA/Gatekeeper, Kyverno) applique les stratégies.

## Outillage (utilisé par l'équipe, en lecture seule, à titre d'exemple)

Trivy (analyse d'images, d'IaC, de Kubernetes, KBOM et de secrets ; il remplace kube-hunter,
désormais obsolète), kube-bench (vérifications du CIS Kubernetes Benchmark) et Falco (détection à
l'exécution, en mode surveillance). Consignez l'outil, sa version et la version du référentiel.
Évaluez au regard des CIS Kubernetes et CIS Docker Benchmarks et du NSA/CISA Kubernetes Hardening
Guide.

## Consigner les constats

Écrivez chacun dans `engagement/findings/` selon le schéma de `risk-scoring` : quoi, où
(cluster/espace de noms/image masqués), preuve (chemin du manifeste ou lecture `kubectl`/API, et
vérification du référentiel en échec), impact métier, correction (changement précis de
manifeste, de RBAC ou de stratégie) et références aux référentiels : identifiants des contrôles
CIS Kubernetes/Docker Benchmark, NSA/CISA Kubernetes Hardening Guide, CIS Controls v8 (4 Secure
Configuration, 6 Access Control), NZISM, NIST CSF 2.0. Dédupliquez par cause racine (une mauvaise
image de base sur 30 pods est un seul constat, avec un nombre d'éléments touchés) ; marquez les
résultats non vérifiés comme `candidate` (plausibles) jusqu'à confirmation.

## Garde-fous

- Lecture seule par défaut : ne déployez jamais de pod de preuve, ne modifiez jamais le RBAC et
  n'exploitez jamais une mauvaise configuration pour démontrer un impact ; attendez le Tier 2 et
  privilégiez une preuve en lecture seule.
- Ne copiez jamais de données réelles hors d'un conteneur ou d'un volume pour prouver une
  exposition (interdit) ; décrivez-la à partir de la configuration.
- Masquez tout secret trouvé et transmettez-le à `secrets-and-exposure-scanning`. Traitez les
  identifiants d'audit selon `safety-ruleset` et ne les collez jamais.
- Consignez chaque cluster/registre touché dans `activity-log.md`. Faites le lien avec
  `cloud-posture-review` pour le plan de contrôle cloud environnant, notez via `risk-scoring`,
  rendez compte à `engagement-orchestrator` et installez les outils via `tool-installer`.

## L'exécuter avec Axoltek

**Tier :** l'analyse avec Trivy des images et dossiers IaC du périmètre relève du Tier 1, via la
protection. `T2-K8S-BENCH-01` est une tâche Tier 2, mais elle n'exécute pas encore de
référentiel : elle note seulement si kubescape ou Trivy est installé et consigne `TOOL_MISSING`
ou `NOT_EXECUTED`, jamais une réussite ou un échec. kube-bench, les analyses de cluster
kubescape, la revue RBAC et Falco **ne relèvent pour l'instant que de la méthode**.
`T3-K8S-CANARY-01` (Tier 3) n'a pas de sonde automatique : l'opérateur exécute le test approuvé
et consigne le résultat du SOC.

**Dans l'interface graphique :** pour l'enregistrement Tier 2 : dans la carte « 02 · Niveau
d'exécution & gouvernance » (clé de libellé `gui.card_tier`, help id `tier`), choisissez
« Validation active contrôlée » (`gui.tier2_desc`), puis, sous « Tâches Tier-2 que vous
approuvez (aucune approuvée par défaut) » (`gui.legend_t2`, help id `tier.tasks`), cochez
`T2-K8S-BENCH-01`. Cliquez sur « Lancer l'évaluation de sécurité » (`gui.btn_run`, help id
`run.controls`). Les analyses d'images et d'IaC n'ont pas encore de carte ; utilisez la ligne de
commande ci-dessous.

**En ligne de commande :**

- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <image reference> -ToolArgs image -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (listez d'abord l'image dans `inScopeImages` de `scope.json`).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <manifests folder> -ToolArgs config -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  pour les Dockerfiles, Kubernetes YAML et charts Helm (dossier listé dans `inScopePaths`).
- Tier 2 :
  `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-K8S-BENCH-01"`.

**Où se trouvent les résultats :** le JSON de Trivy dans `evidence/defensive/trivy/` ; les
enregistrements Tier 2/3 dans `assets/tier23-validation-results.json` ; les constats dans
`findings/` ; le rapport dans `report/posture-report.html`. Régénérez les constats et le rapport
après avoir ajouté des preuves : `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` puis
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

**Comment vérifier :** les constats Trivy indiquent l'image ou le fichier et l'identifiant de la
vérification. Un résultat `NOT_EXECUTED` ou `TOOL_MISSING` pour `T2-K8S-BENCH-01` signifie que le
cluster n'a **pas été évalué**. Dites-le clairement et ne présentez pas le cluster comme durci.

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
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Niveau d'exécution & gouvernance |
| `help.tier.title` | 02 · Execution Tier | 02 · Niveau d'exécution |
| `gui.tier2_desc` | Controlled Active Validation | Validation active contrôlée |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tâches Tier-2 que vous approuvez (aucune approuvée par défaut) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Approbation des tâches Tier 2 / Tier 3 |
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Lancer, Arrêt d'urgence et Recommencer |
| `wiz.fw_title` | Frameworks in the report | Référentiels dans le rapport |
| `help.frameworks.title` | Frameworks in the report | Référentiels dans le rapport |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
| `wiz.pack_title` | Findings pack for an auditor | Dossier des constats pour l'auditeur |
| `help.auditorpack.title` | Auditor evidence pack | Dossier de preuves pour l'auditeur |
<!-- labels:end -->
