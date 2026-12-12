<!-- translation: lang=fr source=plugins/security-architecture/skills/host-hardening-benchmark/SKILL.md source-sha256=fd8f0caa4d72 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Référentiel de durcissement des hôtes

Être à jour et pris en charge ne signifie pas être durci. Un hôte entièrement corrigé peut encore conserver des réglages par défaut peu sûrs : services inutiles, protocoles faibles, droits d'administrateur local trop larges, journalisation insuffisante. Cette compétence mesure la configuration par rapport à des référentiels reconnus et transforme l'écart en constats notés, en complément de `patch-and-eol-review` (qui couvre l'actualité des versions, pas les paramètres).

**Prérequis :** le périmètre est validé ; les hôtes cibles et les configurations de référence figurent dans `engagement/scope.md` ; un accès authentifié ou une configuration exportée est disponible ; vous travaillez sous `safety-ruleset`. Évaluer une configuration déjà exportée par l'organisation, et réévaluer des preuves déjà collectées, relève du Tier 1. Se connecter aux hôtes pour lire leurs paramètres (collecte authentifiée WinRM/SSH d'Axoltek) relève du **Tier 2** : il faut l'autorisation écrite consignée et une exécution Tier 2 approuvée (voir `credentialed-host-collection`). Toute modification de paramètre est hors du champ de cette compétence.

## Évaluer par rapport à un référentiel

1. **Choisissez la référence qui fait autorité pour chaque plateforme.** CIS Benchmarks ou DISA STIG pour le système ou le rôle ; l'image de référence de l'organisation lorsqu'elle existe. Notez le référentiel, sa version et le profil (par exemple CIS Level 1 ou Level 2) utilisés.
2. **Menez l'évaluation en lecture seule.** Outils (exécutés par l'équipe, à titre d'exemple) : CIS-CAT (Lite gratuit / Pro avec adhésion), Lynis pour Unix/Linux, OpenSCAP avec du contenu SCAP, et Microsoft Security Compliance Toolkit + Policy Analyzer pour comparer les GPO Windows aux références Microsoft.
3. **Restituez un score de conformité, pas seulement une liste réussite/échec.** Pourcentage de conformité par classe d'hôtes, avec les mesures en échec regroupées par cause racine.

## Rechercher les paramètres faibles courants

- Services inutiles et protocoles hérités activés (SMBv1, TLS 1.0/1.1, LLMNR/NBT-NS).
- Droits d'administrateur local excessifs ou non gérés ; aucune gestion des mots de passe d'administrateur local de type LAPS.
- Politique de journalisation ou d'audit faible ou absente ; pas de journalisation des lignes de commande ni de PowerShell.
- Verrouillage d'écran et délai d'inactivité non imposés ; Secure Boot / démarrage mesuré désactivé.
- Lacunes de durcissement des applications et du système : hôtes de scripts sans restriction, macros Office non bloquées ou non limitées à des sources de confiance ou signées.

## Consigner les constats

Écrivez chaque constat dans `engagement/findings/` selon le schéma `risk-scoring` : quoi, où (nombre d'hôtes par classe, masqué), preuve (identifiant de la mesure du référentiel + valeur mesurée), impact métier, remédiation (le changement de paramètre précis ou la référence à appliquer) et références (CIS Benchmarks et CIS Control 4 « Secure Configuration », DISA STIG, ASD Essential Eight « User Application Hardening » / « Configure Microsoft Office Macro Settings » / durcissement du système, durcissement des systèmes NZISM, NIST CSF Protéger). Transmettez les scores de conformité à `maturity-benchmark` ; notez via `risk-scoring`.

## Garde-fous

- Cette compétence évalue uniquement la configuration ; elle n'applique, n'annule ni ne teste l'effet d'aucun paramètre. Évaluer des preuves collectées relève du Tier 1 ; les collecter en se connectant aux hôtes relève du Tier 2. La remédiation passe par le processus de changement de l'organisation, sur sa propre référence.
- Préférez les lectures locales authentifiées aux déductions à distance ; indiquez lorsqu'un paramètre n'a pas pu être confirmé plutôt que de deviner.
- Les résultats nomment des hôtes faibles précis : traitez-les selon `safety-ruleset` et consignez chaque analyse dans `activity-log.md`.

## Exécuter avec Axoltek

Axoltek fournit ses propres règles de durcissement en lecture seule (21 pour Windows, 16 pour Linux, rédigées par Axoltek) dans `data/hardening/windows.json` et `data/hardening/linux.json`. Elles sont évaluées sur les paramètres lus par les collecteurs authentifiés. Les références aux référentiels dans les règles (`refs`) ne sont que des identifiants, livrés comme non vérifiés : les constats les affichent avec la mention « (unverified cross-reference) » (correspondance non vérifiée) jusqu'à ce que quelqu'un les vérifie sur une copie sous licence du référentiel. Ne présentez pas le résultat comme un score CIS-CAT ni comme un résultat certifié de référentiel.

**Dans l'interface.** Ouvrez l'interface (`easy-gui.bat` sous Windows, `./easy-gui.sh` sous Linux/macOS).

1. **« 02 · Niveau d'exécution & gouvernance »** (`gui.card_tier`, aide `tier`) : choisissez Tier 2. Se connecter aux hôtes est une action Tier 2.
2. Assistant des contrôles authentifiés (`wiz.cw_title`, aide `cred.wizard`) : suivez les cinq étapes. L'étape 1 consigne l'autorisation écrite (`cred.permission`, `cred.authrecord`). L'étape 2 règle la profondeur Windows (`cred.windows_depth`) et la connexion Linux (`cred.linux`). L'étape 3 demande à l'utilisateur de confirmer l'empreinte de la clé d'hôte de chaque serveur Linux (`cred.hostkeys`). L'étape 4 est la liste d'autorisation sudo, facultative et désactivée par défaut (`cred.sudo`). L'étape 5 récapitule l'exécution (`cred.review`).
3. Appuyez sur **« Lancer l'évaluation de sécurité »** (`gui.btn_run`, aide `run.controls`).
4. Lisez le résultat par ordinateur dans les résultats authentifiés (`wiz.cw_res_title`, aide `cred.results`). Le bouton de nouvelle vérification avec les dernières données de vulnérabilité (`wiz.cw_rematch_btn`) réexécute les règles de durcissement hors ligne, sans nouvelle connexion.

Les informations de connexion se saisissent uniquement dans les champs de l'interface. Ne demandez jamais à l'utilisateur de saisir ou de coller un mot de passe, une clé ou une phrase de passe dans la conversation. Pour Linux, la connexion par clé est privilégiée et il n'existe aucune option par mot de passe.

**En ligne de commande.** Lancez depuis la racine du dépôt. Avant les commandes `python -m axoltek...`, définissez `$env:PYTHONPATH='tools'` dans PowerShell ou `PYTHONPATH=tools` dans bash.

| Tâche | Commande |
|---|---|
| Collecter les paramètres pendant une exécution Tier 2 | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>"` (une exécution Tier 2 active les collecteurs authentifiés ; les informations de connexion proviennent de variables d'environnement définies par l'opérateur dans son propre shell, jamais de la conversation ni de la ligne de commande) |
| Réévaluer les règles hors ligne (aucun contact avec la cible) | `python -m axoltek.patch.hardening_rules <eng>` |
| Utiliser un autre dossier de règles | `python -m axoltek.patch.hardening_rules <eng> --rules-dir <folder>` |
| Vérifier uniquement les fichiers de règles | `python -m axoltek.patch.hardening_rules --validate-only` |
| Nouvelle correspondance hors ligne de tout (vulnérabilités, fin de vie, durcissement) ; la forme runner reconstruit aussi le rapport | `./tools/runner/run-engagement.ps1 -EngagementDir <eng> -ScopePath <eng>/scope.json -RematchOnly` or `python -m axoltek.intel.host_vuln_match <eng> --rematch` |
| Générer le rapport | `python -m axoltek.report.cli render <eng>` |

**Où se trouvent les résultats.** Paramètres collectés : `<eng>/assets/host-config.json`. Chaque commande distante exécutée par le collecteur : `<eng>/evidence/credentialed/<run_id>/commands.jsonl`. Un constat groupé par règle en échec : `<eng>/findings/f-harden-NN-*.md` (`F-HARDEN-NN`, `confidence: confirmed (credentialed)`). Un résultat par règle, réussites comprises : `<eng>/evidence/check-results.jsonl`. Le rapport les présente sous l'axe de travail des postes de travail, dans `<eng>/report/`.

**Niveau.** La collecte relève du Tier 2 (autorisation écrite, exécution approuvée, approbation de la clé d'hôte pour Linux, sudo uniquement avec double consentement). L'évaluation des règles relève du Tier 1 et se fait hors ligne.

**Comment vérifier.** La commande affiche `hardening: N finding(s)`. Ouvrez `evidence/check-results.jsonl` et vérifiez que chaque règle a un résultat. Une règle indique `not_evaluated` lorsque le paramètre n'a pas pu être lu : restituez-la comme « non vérifiée », jamais comme une réussite. Si un hôte manque dans `host-config.json`, sa connexion a échoué ; la raison figure dans les résultats authentifiés.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Niveau d'exécution & gouvernance |
| `help.tier.title` | 02 · Execution Tier | 02 · Niveau d'exécution |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Examiner l'intérieur de vos ordinateurs (contrôles authentifiés) |
| `help.cred.wizard.title` | Look inside your computers | Examiner l'intérieur de vos ordinateurs |
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Lancer, Arrêt d'urgence et Recommencer |
| `wiz.cw_res_title` | Credentialed results | Résultats des contrôles authentifiés |
| `help.cred.results.title` | Credentialed results | Résultats des contrôles authentifiés |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | Revérifier avec les dernières données de vulnérabilité |
<!-- labels:end -->
