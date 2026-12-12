<!-- translation: lang=fr source=plugins/application-security/skills/software-supply-chain-review/SKILL.md source-sha256=1386717a8f78 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Revue de la chaîne d'approvisionnement logicielle

La plupart du code qu'exécute l'organisation a été écrit par quelqu'un d'autre. Log4Shell a
montré comment une seule dépendance transitive enfouie devient un risque systémique pour chaque
service qui l'intègre. Cette compétence inventorie ce dont dépendent réellement les applications
de l'organisation, compare ces composants aux vulnérabilités connues et examine la façon dont les
logiciels sont construits, afin qu'une dépendance compromise ou non corrigée soit trouvée avant
d'être exploitée. C'est une analyse en lecture seule.

**Prérequis :** périmètre validé, dépôts/artefacts/systèmes de build du périmètre listés dans
`engagement/scope.md`, et travail sous `safety-ruleset`. Générer des SBOM, rapprocher les CVE et
examiner la configuration des chaînes sont tous des opérations en lecture seule relevant du
Tier 1. Il n'y a ici aucune étape intrusive ; tout ce qui modifierait un build ou exploiterait un
composant sort du cadre de cette compétence (Tier 2/3 ailleurs).

## Constituer l'inventaire

1. **Générez un SBOM.** Produisez une nomenclature logicielle CycloneDX ou SPDX par
   application/image, pour disposer de la liste complète des composants, directs et transitifs,
   avec leurs versions et licences. On ne peut pas évaluer ce qu'on n'a pas inventorié.
2. **Rapprochez les vulnérabilités connues.** Croisez le SBOM avec les bases de vulnérabilités
   pour faire ressortir les composants ayant des CVE publiées. Priorisez selon CISA KEV,
   l'atteignabilité et l'exposition, pas selon le score CVSS brut.
3. **Remontez la profondeur transitive.** La dépendance la plus risquée est généralement une
   dépendance que les développeurs n'ont jamais choisie directement. Cartographiez l'arbre des
   dépendances pour qu'un composant de type Log4j intégré trois niveaux plus bas soit visible et
   attribuable.
4. **Signalez les composants en mauvaise santé.** Les paquets obsolètes, non maintenus,
   abandonnés ou à mainteneur unique, et les noms proches du typosquatting, constituent un
   risque pour la chaîne d'approvisionnement même sans CVE actuelle.

## Examiner l'intégrité du build et des chaînes

Au niveau d'une revue, évaluez la provenance au regard de SLSA : existe-t-il un processus de
build vérifiable, les artefacts sont-ils produits par une chaîne de confiance résistante à la
falsification, les dépendances sont-elles épinglées et leur intégrité vérifiée, et chaque
artefact peut-il être rattaché à sa source ? Notez le niveau SLSA actuel et l'écart avec le
suivant.

## Outillage (utilisé par l'équipe, à titre d'exemple)

Syft (génère des SBOM CycloneDX/SPDX), Grype et OWASP Dependency-Check (rapprochent les
composants vulnérables connus), Trivy (SBOM + vulnérabilités + configuration) et OWASP
Dependency-Track (surveillance continue des SBOM). Consignez l'outil, sa version et la date du
flux d'avis de sécurité. Tout est en lecture seule.

## Consigner les constats

Écrivez chacun dans `engagement/findings/` selon le schéma de `risk-scoring` : quoi (composant +
version), où (quelle application/image/quel service, direct ou transitif), preuve (identifiant
CVE et chemin du SBOM, ou état de maintenance), impact métier, correction (passer à la version
corrigée, remplacer le paquet abandonné, épingler et vérifier) et références aux référentiels :
niveaux de build SLSA, recommandations NTIA/EO 14028 sur les éléments minimaux d'un SBOM, CIS
Controls v8 (16 Application Software Security, 2 Software Asset Inventory), NZISM, NIST CSF 2.0.
Dédupliquez par cause racine ; un composant vulnérable présent dans 12 services est un seul
constat, avec un nombre de services touchés.

## Garde-fous

- Analyse en lecture seule uniquement : inventoriez et évaluez, ne modifiez jamais un build et ne
  faites jamais de mise à niveau sur place pour « prouver » une correction.
- Les SBOM listent des composants ; traitez tout secret intégré découvert comme relevant de
  `secrets-and-exposure-scanning` et masquez-le.
- Consignez les artefacts analysés dans `activity-log.md`. Tirez le périmètre de
  `asset-discovery`, coordonnez les problèmes d'images/d'exécution avec
  `container-and-kubernetes-security`, notez via `risk-scoring`, rendez compte à
  `engagement-orchestrator` et installez les outils via `tool-installer`.

## L'exécuter avec Axoltek

**Tier :** Tier 1. OSV-Scanner et Trivy s'exécutent via la protection sur des dossiers et images
locaux du périmètre ; rien n'est envoyé à un système de build. La génération de SBOM avec Syft,
le rapprochement Grype et Dependency-Track **ne relèvent que de la méthode** : Axoltek les liste
dans la carte « Outils de sécurité » mais ne les exécute pas et n'analyse pas leurs résultats. La
revue de provenance SLSA ne relève que de la méthode.

**Dans l'interface graphique :** pas encore de carte dédiée. La carte « Outils de sécurité »
(`gui.card_tools`, help id `tools`) indique si OSV-Scanner, Trivy, Syft et Grype sont installés.
Lancez les analyses avec la ligne de commande ci-dessous et dites à l'utilisateur que cette
partie n'est pour l'instant disponible qu'en ligne de commande.

**En ligne de commande :** listez les dossiers dans `inScopePaths` de `scope.json` (et les
images dans `inScopeImages`), puis :

- `tools/runner/Invoke-SafeScan.ps1 -Tool osv-scanner -Target <repo folder> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <repo folder> -ToolArgs fs -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (ou `-ToolArgs image`, ou `-ToolArgs sbom` pour un fichier SBOM existant).

**Où se trouvent les résultats :** le JSON dans `evidence/defensive/osv-scanner/` et
`evidence/defensive/trivy/` ; les constats dans `findings/` ; le rapport dans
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

**Comment vérifier :** OSV-Scanner produit un constat par avis de sécurité (les 30 plus graves
par fichier) ; Trivy transforme les vulnérabilités critiques et élevées en constats et liste les
autres dans une note de couverture. Les deux commencent comme `candidate`, car ils rapprochent
des versions déclarées, pas du code réellement atteignable. Ne les confondez pas avec les
vérifications authentifiées des hôtes d'Axoltek, qui peuvent marquer comme confirmée une mise à
jour manquante du système d'exploitation (voir `vulnerability-content-and-correlation` dans
network-assessment). Les constats de dépendances de cette compétence ne sont jamais
« confirmés » à eux seuls.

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
| `gui.card_tools` | Security Tools | Outils de sécurité |
| `wiz.fw_title` | Frameworks in the report | Référentiels dans le rapport |
| `help.frameworks.title` | Frameworks in the report | Référentiels dans le rapport |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
| `wiz.pack_title` | Findings pack for an auditor | Dossier des constats pour l'auditeur |
| `help.auditorpack.title` | Auditor evidence pack | Dossier de preuves pour l'auditeur |
<!-- labels:end -->
