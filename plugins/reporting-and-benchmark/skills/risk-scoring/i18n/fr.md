<!-- translation: lang=fr source=plugins/reporting-and-benchmark/skills/risk-scoring/SKILL.md source-sha256=b5a2080a1ca4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Notation des risques

La cohérence est tout l'enjeu : une même faiblesse doit recevoir la même note, quel que soit le volet ou la session qui l'a trouvée. Notez chaque constat de la même façon et consignez-le selon le même schéma, pour que le rapport final classe une liste unique et comparable.

## Comment noter : gravité technique × contexte métier

**1. Gravité technique (commencez par le CVSS).** Notez la vulnérabilité avec **une seule** version de CVSS par mission et indiquez laquelle. Utilisez CVSS v3.1 par défaut (la plupart des avis des fournisseurs et des données NVD la publient encore) ; n'utilisez v4.0 que si toute la mission l'utilise. Ne mélangez jamais les versions dans un même registre, car un même vecteur donne des chiffres différents. Règles :

- Consignez la **chaîne de vecteur** et `cvss_version` ; le score est calculé à partir du vecteur avec le calculateur officiel de FIRST (ou un code qui le reproduit), jamais saisi à la main ni déduit d'un mot de gravité.
- Lorsqu'un vecteur du fournisseur ou de NVD existe pour la CVE, utilisez-le et citez la source. Sinon, rédigez votre propre vecteur et expliquez toute métrique dont vous n'êtes pas sûr.
- Si vous ne pouvez pas construire de vecteur (par exemple pour une lacune de configuration ou de processus), écrivez `cvss: n/a (not scored)` et `cvss_version: n/a`, et notez le constat à l'aide des définitions de l'étape 3. Ne prenez pas 5.0 par défaut.

Le score de base donne une tranche de départ défendable :

| Score CVSS de base | Tranche de départ |
|---|---|
| 9.0–10.0 | Critique |
| 7.0–8.9 | Élevé |
| 4.0–6.9 | Moyen |
| 0.1–3.9 | Faible |

**2. Ajustez selon le contexte métier** (montez ou descendez d'une tranche, en le justifiant dans le constat) :

- **Exposition** : exposé sur Internet ou accessible à n'importe quel membre du personnel → hausse ; isolé dans un VLAN d'administration segmenté accessible à peu de personnes → baisse.
- **Sensibilité des données ou de la fonction** : touche des données personnelles, des systèmes financiers, des données foncières ou d'état civil faisant autorité, ou un système d'importance nationale → hausse.
- **Exploitabilité actuelle** : un exploit public existe, aucune authentification n'est requise, la faille figure dans le catalogue CISA Known Exploited Vulnerabilities (KEV), ou sa probabilité EPSS est élevée → hausse. Consignez le statut KEV, le score et le centile EPSS ainsi que la date de l'instantané (voir `threat-intel-and-vuln-prioritisation`) ; le renseignement sur la menace se périme.
- **Mesures compensatoires** : réellement atténué par la segmentation, la MFA, un WAF, le courtage zero trust Zscaler, un EDR, une surveillance qui le détecterait → baisse (indiquez la mesure et comment vous avez vérifié qu'elle s'applique réellement).
- **Enchaînement dans un chemin d'attaque** : un constat Moyen qui sert de pivot dans un chemin d'attaque Critique est signalé avec la gravité du chemin, avec un renvoi croisé.

**3. Contrôle de cohérence avec les définitions :**

- **Critique** : exploitable trivialement, impact élevé, susceptible de mener à la compromission du domaine, du tenant ou des données ; à corriger immédiatement (changement d'urgence).
- **Élevé** : grave, exploitable avec un effort ou des conditions modestes ; à corriger en quelques jours.
- **Moyen** : faiblesse réelle, nécessitant un enchaînement ou des conditions ; à corriger en quelques semaines.
- **Faible** : mineur, défense en profondeur ou durcissement ; à corriger à l'occasion.
- **Info** : aucun risque direct ; noté pour information.

**4. Décidez de la réponse avec une logique de type SSVC** (pour les constats fondés sur une CVE) : combinez le statut d'exploitation (active / preuve de concept / aucune), l'exposition et l'impact sur la mission en une `ssvc_decision` valant **Act**, **Attend**, **Track\*** ou **Track** (écrivez `not assessed` si vous n'en avez pas pris). La décision détermine le calendrier de remédiation ; la tranche de gravité détermine le classement. Les anciens constats qui utilisent la clé `ssvc` sont toujours lus par `build-report.ps1` (alias historique) ; écrivez `ssvc_decision` dans les nouveaux constats.

Toute gravité finale différente de la tranche de départ CVSS exige une justification écrite nommant le facteur de contexte métier qui l'a modifiée. Placez-la dans `severity_rationale` (une ligne), que le rapport affiche à côté du contexte de risque.

## Schéma des constats (un fichier par constat dans `engagement/findings/`)

Il s'agit du même contrat que `tools/templates/finding.template.md`, que `tools/ConvertTo-Findings.ps1` écrit et que `tools/build-report.ps1` affiche. Utilisez exactement ces noms de clés ; une clé que le rapport ne connaît pas n'est pas affichée. Chaque valeur tient sur une seule ligne.

```
id:            F-0001
title:         (short, specific — "Domain admins reused for service accounts")
severity:      Critical | High | Medium | Low | Info
severity_rationale: one line on why this severity (CVSS base, exposure, KEV/EPSS, SSVC decision, compensating controls)
cvss:          score + vector with version prefix (e.g. 8.8  (CVSS:3.1/AV:N/...) or 9.3  (CVSS:4.0/AV:N/...)), or "n/a (not scored)" — never guess a score from severity
cvss_version:  3.1 | 4.0 | n/a   (one version for the whole engagement)
cve:           CVE IDs, comma-separated (e.g. CVE-2024-3400), or "n/a (no CVE)"
workstream:    network | identity | cloud | wifi | exposure | patch | appsec | detection | host | database | ai | crypto | validation
assets:        (hosts / accounts / tenants affected — masked as needed)
status:        candidate | validated | confirmed | false-positive | risk-accepted | informational
check_id:      stable check identifier (with asset_key, the de-duplication and retest key)
asset_key:     the one asset this finding is about
kev:           yes | no + KEV catalog snapshot date (e.g. "yes (CISA KEV, added 2026-05-01; snapshot 2026-10-30)", "no (snapshot 2026-10-30)"), "not checked", or "n/a (no CVE)"
epss:          probability / percentile + snapshot date and source (e.g. "0.42 / 97th pct (FIRST.org, 2026-10-30)"), or "not checked"
ssvc_decision: Act | Attend | Track* | Track | not assessed   (the legacy key "ssvc" is still read by build-report)
description:   what it is
evidence:      pointer to engagement/evidence/… (sanitized, secrets masked)
attack_path:   how it could be abused, and what it chains with
mitre_attack:  ATT&CK technique IDs
business_impact: what it means for the agency in plain language
remediation:   concrete fix, owner-ready
detection_engineering: telemetry / detection to spot exploitation while fixing
verification_steps: safe, read-only check that confirms the fix
owner:         Platform | Network | Identity | Cloud | Endpoint | AppSec | SOC
effort:        Low | Medium | High
framework_refs: NZISM / PSR / CIS v8 / Essential Eight / NIST CSF (see maturity-benchmark)
confidence:    confirmed (credentialed) | likely (credentialed version) | potential   (CVE, end-of-life and hardening findings)
match_source:  nvd-banner | msrc | osv:<Ecosystem> | nvd-credentialed | endoflife.date | hardening-rules | winrm-patch
related_cves:  other CVE IDs fixed by the same update, comma-separated (the primary stays in cve)
installed_version: version found on the host, or n/a
fixed_version: version or KB that fixes it, "none (no vendor fix yet)", or n/a
kb:            KB number (Windows), or n/a
```

Les clés et les valeurs autorisées de ce schéma restent en anglais ; le texte libre (description, impact métier, remédiation) peut être rédigé dans la langue du rapport.

### Confirmé ou potentiel (vérifications authentifiées)

Le degré de certitude qu'une faiblesse existe est distinct de sa gravité. Conservez les deux :

- **potential** : correspondance établie à partir d'une bannière de version vue sur le réseau (`nvd-banner`). Les rétroportages et les correctifs des fournisseurs trompent souvent les bannières ; considérez-la donc comme « possible ».
- **likely (credentialed version)** : la version exacte installée a été lue avec une connexion, mais les données d'avis n'ont pas permis de conclure avec certitude.
- **confirmed (credentialed)** : une source faisant autorité (données de mise à jour de Microsoft, avis de paquets de la distribution via OSV, endoflife.date ou une règle de durcissement) et la version installée concordent.

La collecte authentifiée (WinRM ou SSH avec une connexion) relève du **Tier 2**. Elle exige l'autorisation signée, une clé d'hôte SSH approuvée dans l'interface avant le premier contact, et des identifiants que l'utilisateur saisit uniquement dans l'interface ou dans des variables d'environnement sur son propre ordinateur (Linux utilise des clés SSH, jamais de mots de passe). Ne demandez jamais à l'utilisateur un mot de passe, une clé ou un jeton dans la conversation.

Lorsqu'une vérification authentifiée confirme un constat potentiel, le rapport les fusionne en un seul constat. Lorsque des données faisant autorité montrent que le correctif est déjà installé, le constat potentiel est écarté et listé à part avec sa source et la date des données. N'augmentez pas la gravité parce qu'un constat est devenu confirmé, et ne la diminuez pas parce qu'il n'est que potentiel : la confiance change la formulation et l'urgence du nouveau test, pas le vecteur CVSS.

Un correctif de paquet manquant **sans correctif du fournisseur à ce jour** reste un constat (notez-le selon sa pire CVE ; la remédiation consiste en atténuation et surveillance).

### Fraîcheur des flux

KEV, EPSS, les données de mise à jour de Microsoft, les avis OSV et endoflife.date sont des instantanés. Indiquez toujours la date de l'instantané dans `kev` et `epss`, et précisez l'âge des données au moment de la génération du rapport. Un statut KEV issu de données de plus de quelques jours peut être faux : actualisez les données avant de vous fier à « no (not in KEV) ».

## Règles

- Gardez un état honnête. **candidate** = signal brut d'un outil ou heuristique en attente de validation par un analyste ; **validated** = observation déterministe en lecture seule ; **confirmed** = un analyste l'a confirmé et a décrit le chemin d'exploitation ou d'observation. L'automatisation n'écrit que `candidate` ou `validated` ; seul un analyste écrit `confirmed`. Ne promouvez jamais un constat pour en augmenter la gravité. Les résultats automatiques d'analyse, les heuristiques et tout ce que la preuve marque « non confirmé » commencent à `candidate`. Les données synthétiques ou de démonstration (`synthetic: true`) ne sont jamais un constat dans un rapport réel.
- Chaque constat Critique ou Élevé exige une preuve et une remédiation concrète, prête à être confiée à un responsable ; un constat sur lequel l'équipe ne peut pas agir n'est qu'un demi-constat.
- Dédoublonnez : une même cause racine sur 40 hôtes est un seul constat avec un nombre d'actifs concernés, pas 40 constats. Gardez la liste de chaque actif concerné (ou un décompte avec un renvoi vers la liste complète), pour que le dédoublonnage ne cache jamais un hôte à la remédiation.

## Exécuter avec Axoltek

- **Interface graphique :** la notation se fait automatiquement pendant une exécution (`gui.btn_run`, « Lancer l'évaluation de sécurité » ; aide `run.controls`). Maintenez les données de vulnérabilité à jour dans la section `wiz.cw_vuln_title` « Données de vulnérabilité sur cet ordinateur » (aide `vulndata`). Les résultats authentifiés apparaissent sous `wiz.cw_res_title` « Résultats des contrôles authentifiés » (aide `cred.results`). Lisez la liste notée dans la carte `gui.card_deliverables` (aide `deliverables`).
- **Ligne de commande** (PowerShell, depuis la racine du dépôt, après `$env:PYTHONPATH = 'tools'`) :

  ```powershell
  # Rebuild the facts model (adds KEV, EPSS and SSVC to each finding) without rendering HTML
  python -m axoltek.report.cli model ./engagement
  # Compute a CVSS v3.1 score from a vector instead of typing it in
  python -c "from axoltek.report.cvss import calculate_cvss31; print(calculate_cvss31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'))"
  # Record an analyst decision (risk accepted or false positive needs a name)
  python -m axoltek.lifecycle.store set-state ./engagement <fingerprint> risk_accepted --by "<name>" --note "<why>"
  python -m axoltek.lifecycle.store metrics ./engagement
  ```

  L'outil CVSS affiche `(base score, severity, impact, exploitability)`, par exemple `(9.8, 'Critical', 5.87, 3.89)`.
- **Où se trouvent les résultats :** les fichiers de constats dans `findings/` (un par constat), les faits enrichis dans `report/report-model.json` (`in_cisa_kev`, `epss_score`, `epss_percentile`, `confidence_badge`, `disproved_findings`), et les états des analystes, échéances SLA et délais de correction dans `lifecycle/triage.json`.
- **Tier :** la notation elle-même n'en exige aucun (elle lit uniquement des fichiers). Les preuves authentifiées derrière un constat *confirmé* ont été collectées au Tier 2.
- **Vérifier le résultat :** chaque constat Critique ou Élevé de `report/report-model.json` a une preuve et une remédiation ; `kev` et `epss` portent une date d'instantané ; aucun constat avec `confidence: potential` n'est décrit comme confirmé ; `lifecycle.store metrics` affiche le nombre d'éléments en retard que vous attendez.

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Lancer, Arrêt d'urgence et Recommencer |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | Données de vulnérabilité sur cet ordinateur |
| `help.vulndata.title` | Vulnerability data | Données de vulnérabilité |
| `wiz.cw_res_title` | Credentialed results | Résultats des contrôles authentifiés |
| `help.cred.results.title` | Credentialed results | Résultats des contrôles authentifiés |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
<!-- labels:end -->
