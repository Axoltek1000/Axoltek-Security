<!-- translation: lang=fr source=plugins/application-security/skills/cicd-and-iac-security-review/SKILL.md source-sha256=129b9f7eea06 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Revue de sécurité des chaînes CI/CD, de l'IaC et des environnements de développement

Les attaquants modernes ciblent les chaînes d'ingénierie et les postes des développeurs, car une
seule GitHub Action compromise, un fichier d'état Terraform empoisonné ou un jeton
`.kube/config` volé donne un contrôle administratif total sur l'infrastructure cloud de
production.

**Prérequis :** `scope-and-authorization` validé et travail sous `safety-ruleset`.

## Tier 1 — Audit autonome en lecture seule des chaînes, de l'IaC et des postes

1. **Posture des workflows et chaînes CI/CD (OWASP CI/CD Top 10) :**
   - Inspectez les définitions `.github/workflows/*.yml`, `.gitlab-ci.yml`,
     `azure-pipelines.yml` et `Jenkinsfile`.
   - Signalez les workflows `pull_request_target` qui récupèrent du code de fork non fiable
     (`actions/checkout` avec la référence de tête de la PR) ou qui passent des entrées non
     fiables directement dans des blocs shell `run:` (injection de commandes).
   - Signalez les GitHub Actions tierces épinglées à des étiquettes modifiables (`@main`,
     `@v3`) au lieu de SHA de commit immuables complets de 40 caractères.
   - Vérifiez que les blocs `permissions:` des workflows appliquent le moindre privilège
     (`contents: read` par défaut, plutôt qu'un `GITHUB_TOKEN` en écriture totale).
   - Auditez les runners auto-hébergés : signalez les runners auto-hébergés persistants partagés
     entre dépôts publics et privés.
2. **Posture statique de l'Infrastructure-as-Code (IaC) (`trivy config` / `checkov` /
   `semgrep`) :**
   - Analysez les manifestes Terraform (`.tf`), Bicep, ARM, CloudFormation, Dockerfile et
     Kubernetes YAML à la recherche de buckets de stockage publics, de stratégies IAM
     génériques, de disques non chiffrés, de stratégies réseau manquantes et de conteneurs
     exécutés en `root` (`privileged: true`).
   - Vérifiez que les backends d'état Terraform (`terraform.tfstate`) sont stockés dans un
     stockage distant chiffré avec verrouillage d'état, jamais commités dans Git ni lisibles par
     l'ensemble des développeurs.
3. **Hygiène des identifiants sur les postes des développeurs :**
   - Auditez la posture de l'environnement de développement local (vérification des métadonnées
     en lecture seule) : détectez les identifiants en clair stockés dans `~/.aws/credentials`,
     `~/.azure/`, `~/.config/gcloud/`, `~/.kube/config`, `~/.npmrc`, `~/.pypirc`, les fichiers
     `.env`, ou des clés privées SSH non chiffrées (`id_rsa`, `id_ed25519` sans phrase secrète).

## Tier 2 — Validation des chaînes approuvée par l'opérateur

Nécessite une approbation explicite de l'opérateur dans `approvals.json` :

1. **Vérification de la protection des branches et du masquage des secrets :**
   - Interrogez les paramètres de l'API du dépôt (jeton en lecture seule) pour vérifier les
     revues de pull request obligatoires, les commits signés, les contrôles d'état et les
     barrières d'approbation d'environnement sur les branches de déploiement en production.

## Tier 3 — Vérification très encadrée de la télémétrie des chaînes par leurre

Nécessite une double validation Admin + RSSI (CISO), une notification au SOC et une fenêtre de
changement :

1. **Vérification d'un secret leurre et d'un honeytoken CI/CD :**
   - Déclenchez la lecture d'un jeton leurre inoffensif dans un workflow de test isolé pour
     vérifier que les alertes SIEM/GitGuardian/Defender se déclenchent dans le délai prévu (SLA).

## Références aux référentiels

- **OWASP Top 10 CI/CD Security Risks :** CICD-SEC-1 (Insufficient Flow Control), CICD-SEC-2
  (Inadequate Identity & Access Management), CICD-SEC-4 (Poisoned Pipeline Execution - PPE),
  CICD-SEC-6 (Insufficient Credential Hygiene), CICD-SEC-8 (Ungoverned Usage of 3rd Party
  Services)
- **SLSA (Supply-chain Levels for Software Artifacts) v1.0 et NIST SSDF (SP 800-218)**
- **CIS Software Supply Chain Security Guide v1.0**

## L'exécuter avec Axoltek

**Tier :** Tier 1 pour la lecture statique. Deux éléments sont automatisés :

1. L'analyseur de configurations d'agents IA lit les dépôts à la recherche de paramètres
   d'agents et d'éditeurs à risque (par exemple `.claude/settings*.json`, configurations MCP,
   `.vscode/tasks.json`, `.github/copilot*`, fichiers devcontainer et compose). Il ne fait
   qu'analyser les fichiers et n'exécute jamais ce qu'il lit.
2. Le mode `config` de Trivy vérifie Terraform, CloudFormation, les Dockerfiles, Kubernetes YAML
   et Helm via la protection.

La revue des workflows (`pull_request_target`, actions non épinglées, `permissions:`),
Checkov, Semgrep et les vérifications de protection des branches **ne relèvent que de la
méthode**. `T2-APPSEC-SCAN-01` rapporte les résultats web de nuclei ; il n'examine pas les
chaînes. `T3-APPSEC-CANARY-01` ne fait que planifier un honeytoken dans `deception/`. Il reste
`NOT_EXECUTED` tant que l'opérateur ne l'a pas posé et n'a pas consigné le résultat du SOC.

**Dans l'interface graphique :** pas encore de carte pour l'analyse des dépôts. L'analyse des
configurations d'agents s'exécute pendant une évaluation normale (« Lancer l'évaluation de
sécurité », `gui.btn_run`, help id `run.controls`) lorsque `scope.json` liste des dossiers sous
`aiConfigScan.paths` ou que cet ordinateur fait partie du périmètre. L'analyse lit les dossiers
listés dans `aiConfigScan.paths`. Elle lit aussi les configurations d'agents propres à chaque
utilisateur de cet ordinateur lorsque `aiConfigScan.userProfile` vaut `true` ou, si ce paramètre
est absent, chaque fois que cet ordinateur fait lui-même partie du périmètre. Réglez
`aiConfigScan.userProfile` sur `false` pour les ignorer. Sinon, utilisez la ligne de commande.

**En ligne de commande** (exécutez Python depuis le dossier `tools`) :

- `python -m axoltek.aiconfig.scanner --engagement <engagement> --path <repo folder>`
  (répétez `--path` pour chaque dépôt ; ajoutez `--user-profile` pour lire aussi les
  configurations d'agents propres à chaque utilisateur de cet ordinateur).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <repo folder> -ToolArgs config -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (dossier listé dans `inScopePaths`).

**Où se trouvent les résultats :** `findings/ai-config-scan.json` pour l'analyse des
configurations d'agents (les identifiants en clair n'y apparaissent que sous forme de nom de clé
et d'une courte empreinte) ; le JSON de Trivy dans `evidence/defensive/trivy/` ; le rapport dans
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

**Comment vérifier :** ouvrez `findings/ai-config-scan.json`. Chaque élément indique le chemin,
le problème et une courte ligne de preuve expurgée. Un dossier non listé n'a pas été analysé, et
le journal d'exécution indique « not assessed ». Transmettez-le plutôt que de laisser entendre
une couverture complète.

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
