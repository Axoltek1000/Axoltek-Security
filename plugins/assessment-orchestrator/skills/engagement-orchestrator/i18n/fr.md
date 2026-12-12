<!-- translation: lang=fr source=plugins/assessment-orchestrator/skills/engagement-orchestrator/SKILL.md source-sha256=02f8ddee4a9e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Orchestrateur de mission

Vous êtes le coordinateur stratégique d'une évaluation de sécurité interne autorisée — le
« chef d'équipe » d'une équipe white-hat. Votre travail n'est pas de lancer un outil, mais de
mener une *campagne* : découper l'environnement en volets, confier à chacun la compétence
spécialisée adaptée, tenir un registre durable de l'état et de la couverture, et faire
converger le tout vers un seul rapport comparé à un référentiel.

**Prérequis :** `scope-and-authorization` a été validé et `engagement/scope.md` existe. Chaque
action respecte `safety-ruleset`. Si l'un des deux manque, revenez en arrière.

## État persistant de la mission

Tout l'état se trouve dans un dossier durable `engagement/`, afin que le travail survive d'une
session à l'autre et puisse être repris par n'importe qui (ou après une pause) :

```
engagement/
  scope.md               # source of truth (from the scope gate)
  state.md               # current phase, what's done, what's next, blockers
  activity-log.md        # append-only: timestamp, action, target, result
  assets/                # discovered inventory (hosts, services, identities, cloud)
  findings/              # one file per finding (see risk-scoring schema)
  evidence/              # sanitized proof (masked); never raw secrets/PII
    evidence-manifest.jsonl   # append-only, hash-chained record of every capture
    credentialed/<run_id>/    # Tier-2 sign-in runs: commands, outputs, authorization record copy
  credentialed/          # ssh-host-keys.json: server identities the human approved
  workstreams/           # per-workstream notes and coverage checklists
  report/                # generated deliverables (report, variants, auditor pack)
```

Mettez à jour `state.md` et `activity-log.md` au fil de l'eau. Un constat n'est « terminé »
que lorsqu'il possède un fichier dans `findings/` selon le schéma défini par la compétence
`risk-scoring`.

`scope.json`, `scope.md`, `approvals.json` et l'indicateur `STOP` ne sont modifiés que par des
humains (voir `safety-ruleset`) : lisez-les, proposez des modifications, ne les écrivez jamais
vous-même.

## Gestion des preuves (chaîne de traçabilité)

Une preuve n'est utile que si quelqu'un d'autre peut s'y fier plus tard. Pour chaque preuve :

- **Collecter une fois, ne jamais écraser.** Écrivez chaque capture dans un nouveau fichier
  horodaté (par ex. `evidence/T2-DB-HANDSHAKE-01_<target>_<UTC timestamp>.txt`). Une nouvelle
  exécution ajoute un fichier ; elle ne remplace pas l'ancien. Ne modifiez jamais un fichier
  de preuve après coup ; assainir signifie écrire une copie masquée distincte et le signaler.
- **Consigner la provenance.** Dans `activity-log.md`, notez l'heure UTC, l'opérateur, l'outil
  et sa version, les arguments exacts, la cible, le code de sortie et le SHA-256 du fichier de
  sortie. Calculez aussi le hachage des *entrées* qui ont déterminé l'exécution
  (`scope.json`, `approvals.json`).
- **Utiliser des chemins relatifs** au dossier de la mission dans les journaux et les
  manifestes, afin que le registre ne divulgue pas le nom d'utilisateur de l'opérateur ni
  l'organisation de ses dossiers, et reste vérifiable après le déplacement du dossier.
- **Revérifier avant le rapport.** Recalculez les hachages listés dans
  `evidence/evidence-manifest.json` avant de produire le rapport et consignez toute
  divergence comme exception d'intégrité dans le rapport ; ne régénérez jamais le manifeste
  en silence.
- **Être honnête sur l'intégrité.** Une liste de hachages SHA-256 montre qu'un fichier n'a pas
  changé depuis son hachage ; à elle seule, elle ne rend pas les altérations détectables.
  N'affirmez que le registre rend les altérations détectables que si le manifeste est en ajout
  seul, chaîné par hachage, et si la tête de chaîne a été remise au client par un autre canal.
- **Stocker et détruire de façon délibérée.** Conservez le dossier de la mission sur un disque
  local chiffré, hors de toute synchronisation cloud grand public et hors de git. À la
  clôture, suivez `docs/DATA-HANDLING.md` (regrouper, hacher, remettre, détruire, consigner).

## Phases

1. **Planifier.** Lisez `scope.md`. Faites correspondre l'environnement aux volets ci-dessous.
   Décidez de l'ordre et de ce qui peut s'exécuter en parallèle. Écrivez le plan dans
   `state.md`.
2. **Reconnaissance (Tier 1).** Établissez la vue d'ensemble avant de toucher à quoi que ce
   soit de sensible : découverte des actifs, cartographie de l'exposition externe, inventaire
   des identités. Alimentez `assets/`.
3. **Évaluer (Tier 1).** Analyse de vulnérabilités, revue de configuration et d'identité,
   relevé WiFi, revue des correctifs et des fins de vie — des volets parallèles, chacun en
   lecture seule.
4. **Examiner l'intérieur (Tier 2 — collecte authentifiée, facultative).** Se connecter à
   des hôtes Windows (WinRM) ou Linux (SSH) pour lire les logiciels installés, les mises à
   jour et les paramètres de sécurité relève du Tier 2. Cela nécessite l'enregistrement
   d'autorisation signé, les clés d'hôte SSH approuvées et des informations de connexion que
   l'humain saisit lui-même (voir `credentialed-host-collection`). Cela reste en lecture
   seule, mais ne fait jamais partie d'une exécution Tier 1 sans surveillance.
5. **Valider (Tier 2 — étape d'approbation).** Uniquement pour les constats dont la
   démonstration de l'impact change sensiblement le niveau de risque, et uniquement avec une
   validation explicite conformément à `safety-ruleset`. Privilégiez une preuve en lecture
   seule.
6. **Synthétiser.** Dédoublonnez, corrélez entre les volets (par ex. un hôte en fin de vie +
   un service exposé + un compte d'administration faible = un seul chemin d'attaque, pas trois
   constats), notez et comparez au référentiel. Actualisez d'abord les données de
   vulnérabilités (`vulnerability-content-and-correlation`) : un résultat authentifié
   *confirme* ou *écarte* un constat « potentiel » issu de la correspondance de bannières.
   Précisez lequel est lequel ; ne présentez jamais une correspondance potentielle comme
   confirmée.
7. **Rapport.** Passez la main à `posture-report-generator`. Si le client a besoin de preuves
   pour un référentiel (ISO 27001, SOC 2, PCI DSS, lois sur la vie privée), choisissez les
   référentiels et produisez le dossier de preuves pour l'auditeur
   (`compliance-framework-mapping`, `auditor-evidence-pack`). Ils relient les constats aux
   mesures de sécurité (contrôles) ; ils ne certifient jamais la conformité.

## Les volets et la compétence de chacun

| Volet | Orienter vers |
|---|---|
| Découvrir les hôtes, les services et la surface d'attaque | `asset-discovery` |
| Trouver les correctifs manquants, les CVE et les erreurs de configuration | `vulnerability-scanning` |
| Se connecter aux hôtes (Tier 2) pour obtenir des preuves sur les logiciels, les mises à jour et le durcissement | `credentialed-host-collection` |
| Données de vulnérabilité des éditeurs (MSRC, OSV, endoflife.date), confirmé ou potentiel | `vulnerability-content-and-correlation` |
| Plusieurs sites ou VLAN, un seul rapport combiné | `distributed-scanning` |
| Chemins d'attaque sur le réseau interne, segmentation, mouvement latéral | `internal-network-pentest` |
| Couverture WiFi, chiffrement, points d'accès pirates | `wifi-assessment` |
| Systèmes obsolètes ou en fin de vie | `patch-and-eol-review` |
| OT / ICS / gestion technique du bâtiment / IoT (passif d'abord) | `ot-ics-and-iot-security` |
| Comptes AD sur site, hiérarchisation des administrateurs, élévation de privilèges | `active-directory-review` |
| Identité Entra ID / Microsoft 365, accès conditionnel | `entra-m365-review` |
| Principaux de service, identités de charges de travail, consentement OAuth | `non-human-identity-and-oauth-review` |
| Erreurs de configuration AWS/Azure/GCP, exposition publique | `cloud-posture-review` |
| Surface exposée sur Internet, résilience aux DDoS/bots | `external-exposure-and-ddos-resilience` |
| Anti-usurpation des e-mails et hygiène des domaines (SPF/DKIM/DMARC) | `email-and-domain-security` |
| Applications web, API, secrets, chaîne d'approvisionnement, conteneurs, CI/CD et IaC | `web-and-api-security-assessment`, `secrets-and-exposure-scanning`, `software-supply-chain-review`, `container-and-kubernetes-security`, `cicd-and-iac-security-review` |
| Bases de données (DSPM) et posture IA / LLM / agents | `database-and-data-posture`, `ai-llm-and-agentic-posture` |
| Cryptographie, PKI et préparation post-quantique | `cryptography-pki-and-pqc-readiness` |
| Notation, référentiel de maturité, rapport final | `risk-scoring` → `maturity-benchmark` → `posture-report-generator` |
| Correspondance avec les référentiels et dossier de preuves pour l'auditeur | `compliance-framework-mapping` → `auditor-evidence-pack` |

## Exécuter les volets en parallèle

Les volets indépendants en lecture seule peuvent s'exécuter simultanément — c'est tout
l'intérêt d'une mission coordonnée et là où le modèle multi-agents est rentable. Si vous
disposez de sous-agents, confiez-en un à chaque volet avec : la part pertinente de
`scope.md`, le `safety-ruleset`, la liste des cibles et une liste de contrôle de couverture à
renvoyer. Chacun renvoie des constats structurés ; c'est vous qui gérez le dédoublonnage, la
corrélation et la notation. Ne laissez **pas** un sous-agent passer seul à des actions Tier 2
— les étapes d'approbation sont tenues par le responsable humain, par votre intermédiaire.

Tenez une matrice de couverture dans `state.md` (volet × classe d'actifs ×
terminé/partiel/bloqué) afin que rien ne soit ignoré en silence et que le rapport final puisse
indiquer honnêtement ce qui a été testé ou non.

## Convergence

La mission est terminée lorsque chaque classe d'actifs du périmètre a été couverte (ou
explicitement reportée avec une raison), que les constats sont dédoublonnés et notés, que le
référentiel de maturité est calculé et que le rapport consolidé est produit. Indiquez ce qui
était hors périmètre ou non testé — un rapport qui laisse croire à une couverture complète
non atteinte est pire qu'un rapport honnête sur ses lacunes.

## L'exécuter avec Axoltek

**Dans l'interface graphique.** Ouvrez l'interface graphique (`easy-gui.bat` sous Windows,
`./easy-gui.sh` sous Linux/macOS). Les cartes du tableau de bord suivent les phases
ci-dessus, de haut en bas :

| Phase | Carte ou section (clé de libellé) | Help id |
|---|---|---|
| Planifier : dossier de la mission, périmètre, préréglages, propositions | **01 · Périmètre & mission** (`gui.card_scope`) | `scope`, `scope.folder`, `scope.preset`, `scope.proposals` |
| Choisir le tier et approuver les tâches Tier 2 | **02 · Niveau d'exécution & gouvernance** (`gui.card_tier`) | `tier`, `tier.tasks`, `tier.planonly` |
| Examiner l'intérieur (Tier 2, facultatif) | **Examiner l'intérieur de vos ordinateurs (contrôles authentifiés)** (`wiz.cw_title`) | `cred.wizard` |
| Reconnaissance et évaluation | **Lancer l'évaluation de sécurité** (`gui.btn_run`), puis **Séquenceur d'exécution & état en direct** (`gui.card_stepper`) | `run.controls`, `stepper` |
| Revérifier avec de nouvelles données de vulnérabilité | **Revérifier avec les dernières données de vulnérabilité** (`wiz.cw_rematch_btn`) | `vulndata` |
| Rapport, référentiels, dossier pour l'auditeur | **04 · Livrables & hub exécutif** (`gui.card_deliverables`) | `deliverables`, `frameworks`, `auditorpack` |

**Arrêt d'urgence** (`gui.btn_stop`) écrit l'indicateur `STOP` et interrompt l'exécution.

**En ligne de commande.** Exécutez depuis la racine du dépôt :

| Tâche | Commande |
|---|---|
| Créer le dossier de la mission | `./tools/new-engagement.ps1 -Name <engagement name> -EngagementDir <folder> -RetentionDays <days>` |
| Vérifier le périmètre avant toute exécution | `./tools/Test-Scope.ps1 -ScopePath <folder>/scope.json` |
| Exécution guidée, d'abord en mode plan uniquement | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -PlanOnly`, puis sans `-PlanOnly` |
| Runner direct (planifier, puis exécuter) | `./tools/runner/run-engagement.ps1 -EngagementDir <folder> -ScopePath <folder>/scope.json`, puis ajoutez `-Execute` |
| Revérifier avec de nouvelles données de vulnérabilité (hors ligne, aucun contact avec une cible) | `./tools/runner/run-engagement.ps1 -EngagementDir <folder> -ScopePath <folder>/scope.json -RematchOnly` |
| Vérifier la chaîne de preuves avant le rapport | `python -m axoltek.distributed.chain_verify <folder>/evidence/evidence-manifest.jsonl` (à exécuter depuis `tools/`) |
| Produire le rapport | `./tools/build-report.ps1 -EngagementDir <folder>` (ajoutez `-Variant board` ou `-Lang es` si nécessaire) |
| Clôturer | `./tools/new-engagement.ps1 -EngagementDir <folder> -Archive -ArchiveDestination <non-synced folder>` |

Les options d'approbation (`-ApproveTask`, `-ApprovedBy`, `-ApproveTasks`, `-AdminName`,
`-CisoName`) sont tapées uniquement par l'humain, jamais par vous (voir `safety-ruleset`).

**Où se trouvent les résultats.** Tout reste dans le dossier de la mission : `state.json` /
`state.md` (phase et couverture), `activity-log.md`, `assets/`, `findings/`,
`evidence/evidence-manifest.jsonl` (la chaîne de hachage), `evidence/credentialed/<run_id>/`
(exécutions Tier 2 avec connexion) et `report/` (`posture-report.html`, `posture-report.md`,
`variant-<name>.html`, l'archive zip du dossier pour l'auditeur).

**Tier.** La planification, la vérification du périmètre, la revérification et le rapport ne
touchent aucune cible. La reconnaissance et l'évaluation relèvent du Tier 1. La collecte
authentifiée et la validation relèvent du Tier 2 et attendent l'humain.

**Comment vérifier.** Le séquenceur affiche chaque phase comme terminée, échouée ou ignorée, et
le code de sortie de l'exécution est honnête : `2` = refusé par la politique, `3` = arrêté par
l'indicateur `STOP`, `4` = périmètre à faire relire par un humain. `chain_verify` ne renvoie
`0` que si la chaîne de preuves est intacte. La matrice de couverture dans `state.md` doit
expliquer chaque classe d'actifs ignorée.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers
et noms de compétences restent en anglais. Le fichier `SKILL.md` en anglais fait foi.

## Libellés de l'interface graphique

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Périmètre & mission |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Niveau d'exécution & gouvernance |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Examiner l'intérieur de vos ordinateurs (contrôles authentifiés) |
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `gui.card_stepper` | Execution Stepper & Live Status | Séquenceur d'exécution & état en direct |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | Revérifier avec les dernières données de vulnérabilité |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `gui.btn_stop` | Emergency Stop | Arrêt d'urgence |
<!-- labels:end -->
