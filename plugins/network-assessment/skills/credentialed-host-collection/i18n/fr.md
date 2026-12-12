<!-- translation: lang=fr source=plugins/network-assessment/skills/credentialed-host-collection/SKILL.md source-sha256=39be4bd30fc7 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Collecte authentifiée sur les hôtes

Une analyse depuis l'extérieur devine les versions à partir des bannières. Se connecter à un
hôte permet de lire ce qui est réellement installé, quels correctifs sont présents et comment
il est configuré. Cela transforme les constats « potentiels » en constats confirmés, écarte
les fausses alertes et rend tout simplement possibles les contrôles de durcissement. C'est
aussi l'opération la plus sensible d'Axoltek ; chaque étape est donc contrôlée, en lecture
seule et consignée.

**Prérequis :** périmètre validé, hôtes présents dans `engagement/scope.json`, exécution en
**Tier 2**, un enregistrement d'autorisation écrit couvre chaque hôte, et travail sous
`safety-ruleset`. Rien n'est jamais modifié sur une cible : chaque commande est en lecture
seule et listée dans le journal des preuves.

## Règles d'or pour la conversation

- **Ne demandez jamais de mot de passe, de clé privée ou de phrase secrète dans la
  conversation**, et n'en placez jamais sur une ligne de commande, dans un fichier ou dans un
  constat. L'utilisateur saisit les informations de connexion Windows uniquement dans
  l'assistant de l'interface graphique. Elles servent pour une seule exécution et ne sont
  jamais enregistrées.
- **Linux utilise uniquement des clés.** Un agent SSH (recommandé) ou un fichier de clé. Il
  n'existe pas d'option par mot de passe pour Linux, et c'est voulu.
- **Dites à l'utilisateur ce qui sera lu.** L'assistant liste chaque sonde et chaque
  commande. Rien en dehors de cette liste n'est exécuté.
- **Expliquez les refus simplement.** Si le contrôle refuse (pas d'enregistrement
  d'autorisation, fenêtre expirée, hôte non couvert, mauvaise méthode de connexion, identité
  de serveur non approuvée, indicateur STOP), rien n'a été contacté. Aidez à corriger la
  cause ; ne cherchez pas à la contourner.

## Planifier la collecte

1. **Obtenez d'abord une autorisation écrite.** Remplissez l'enregistrement d'autorisation :
   qui a donné l'autorisation, en tant que propriétaire ou par délégation (avec la référence
   de la délégation), la référence du document signé, sa date et son empreinte SHA-256, les
   dates de début et de fin, les plages d'hôtes Windows et Linux couvertes, le nom du compte
   d'analyse (jamais son mot de passe) et la méthode de connexion. Les systèmes gérés par
   quelqu'un d'autre (un prestataire informatique, un fournisseur cloud, l'appareil personnel
   d'un employé) nécessitent aussi le consentement de cette partie.
2. **Utilisez un compte dédié au moindre privilège.** Un compte d'analyse en lecture seule
   par plateforme, pas un compte personnel ni un compte d'administrateur du domaine.
3. **Windows (WinRM).** Choisissez HTTPS chiffré (recommandé), Kerberos ou Negotiate. Axoltek
   n'utilise jamais Basic, WinRM non chiffré, CredSSP ni de modification de TrustedHosts.
   Trois sondes en lecture seule s'exécutent par hôte : niveau de correctifs, logiciels
   installés (clés de registre de désinstallation, identifiants des correctifs) et paramètres
   de sécurité (antivirus, chiffrement du disque, pare-feu, bureau à distance, journalisation
   PowerShell, administrateurs locaux). Le mot de passe parvient au processus PowerShell local
   par l'entrée standard, jamais par sa ligne de commande.
4. **Linux/Unix (SSH).** Axoltek utilise le client OpenSSH du système avec exactement une
   clé : la clé d'agent que vous choisissez, ou un fichier de clé. L'assistant peut créer une
   clé d'analyse et fournit la ligne `authorized_keys` (limitée à cet ordinateur) pour
   l'administrateur du serveur. Seules les commandes en lecture seule figurant dans la liste
   d'autorisation s'exécutent.
5. **Approuvez l'identité de chaque serveur.** Avant toute connexion Linux, vérifiez les
   serveurs et comparez chaque empreinte d'identité avec celle que voit l'administrateur sur
   le serveur. Seuls les serveurs approuvés sont contactés. Un serveur dont l'identité a
   changé est immédiatement bloqué et ne peut plus être approuvé sans un remplacement
   explicite.
6. **Les vérifications administrateur sont facultatives.** Certains paramètres Linux
   (paramètres SSH effectifs, règles de pare-feu, règles d'audit) nécessitent sudo. Elles ne
   s'exécutent que si le périmètre autorise sudo **et** que l'exécution l'active, et
   uniquement pour les commandes en lecture seule listées, via `sudo -n`. Les laisser
   désactivées est sans risque : ces paramètres apparaissent alors comme « non évalués ».

## Lire les résultats

- **Par hôte :** chaque ordinateur indique comment il a été joint (WinRM, SSH, SSH+sudo) et un
  résultat : `ok`, `auth_failed`, `hostkey_mismatch`, `timeout`, `error` ou `not_attempted`,
  avec une indication simple « What to do » (que faire).
- **Ce qu'alimentent les données :** `vulnerability-content-and-correlation` met en
  correspondance l'inventaire logiciel avec les données des éditeurs ; `patch-and-eol-review`
  utilise le niveau de correctifs et les fins de vie ; les règles de durcissement évaluent les
  paramètres collectés. Les collecteurs n'écrivent aucun constat eux-mêmes.
- **Une information manquante n'est pas une réussite.** Un paramètre qui n'a pas pu être lu
  est « non évalué », jamais « conforme ». Indiquez honnêtement la couverture, y compris les
  hôtes auxquels la connexion a échoué.

## Consigner les constats

Les constats proviennent des moteurs de correspondance, selon le schéma de `risk-scoring` :
`f-vuln-cred-*` (correctifs manquants), `f-eol-*` (fin de support), `f-patch-remote-*` (âge
des correctifs Windows et mises à jour en attente) et `f-harden-*` (un par règle de
durcissement en échec), chacun avec `confidence: confirmed (credentialed)` ou
`likely (credentialed version)`. Les références aux référentiels incluent CIS Control 4
« Secure Configuration » et Control 7 « Continuous Vulnerability Management », les
correctifs de l'Essential Eight, le NZISM et les référentiels choisis pour le rapport. Notez
via `risk-scoring` ; ordonnancez via `engagement-orchestrator`.

## Garde-fous

- Tier 2 uniquement. Le tier, l'enregistrement d'autorisation, l'appartenance au périmètre,
  la fenêtre de test, la conservation, les exclusions, l'indicateur STOP et (pour SSH) les
  identités de serveurs approuvées sont revérifiés avant chaque hôte et chaque commande. Tout
  échec arrête le processus avant le contact.
- Toujours en lecture seule. Aucune installation, aucune modification de service, aucun
  redémarrage, aucune écriture sur une cible.
- Les secrets restent hors du registre : si une sortie enregistrée en contient un, ce fichier
  de preuve est remplacé par `[redacted: secret detected]`.
- Les systèmes hors périmètre et à ne jamais toucher restent intacts. Consignez l'exécution
  dans `activity-log.md`.

## L'exécuter avec Axoltek

**Dans l'interface graphique.** Ouvrez l'interface graphique (`easy-gui.bat` sous Windows,
`./easy-gui.sh` sous Linux/macOS).

1. Dans **02 · Niveau d'exécution & gouvernance** (clé de libellé `gui.card_tier`, help id
   `tier`), choisissez Tier 2.
2. Ouvrez **Examiner l'intérieur de vos ordinateurs (contrôles authentifiés)** (`wiz.cw_title`, help id
   `cred.wizard`) et suivez ses cinq étapes :
   - **Étape 1 sur 5 : Autorisation** (`wiz.cw_s1_title`, help id `cred.permission`) : cochez les types d'ordinateurs autorisés, puis remplissez **Autorisation écrite (enregistrement d'autorisation)** (`wiz.cw_auth_legend`, help id `cred.authrecord`) et cliquez sur **Enregistrer l'autorisation**
     (`wiz.cw_auth_save`).
   - **Étape 2 sur 5 : Informations de connexion** (`wiz.cw_s2_title`) :
     **Ordinateurs Windows** (`wiz.cw_2a_title`, help id `cred.windows_depth` ; help id du
     domaine `cloud.domain`) et **Serveurs Linux / Unix** (`wiz.cw_2b_title`, help id
     `cred.linux`). Utilisez d'abord **Tester sur un ordinateur** (`wiz.cw_test_btn`). Par sécurité, le champ de mot de passe Windows est vidé après un test.
   - **Étape 3 sur 5 : Confirmer l'identité de vos serveurs** (`wiz.cw_s3_title`, help id
     `cred.hostkeys`) : **Vérifier les serveurs**
     (`wiz.cw_ks_btn`), comparez les empreintes, puis **Enregistrer les serveurs de confiance** (`wiz.cw_pins_save`).
   - **Étape 4 sur 5 : Contrôles administrateur (facultatif)**
     (`wiz.cw_s4_title`, help id `cred.sudo`).
   - **Étape 5 sur 5 : Vérifier et lancer** (`wiz.cw_s5_title`, help id `cred.review`) : vérifiez les données de vulnérabilité (help id `vulndata`), puis cliquez sur
     **Lancer l'évaluation de sécurité** (`gui.btn_run`, help id `run.controls`).
3. Lisez **Résultats des contrôles authentifiés** (`wiz.cw_res_title`, help id `cred.results`).

**En ligne de commande.** L'interface graphique est la voie recommandée. Une exécution en
ligne de commande se lance avec `./tools/easy-run.ps1 -Tier 2`. Elle ne démarre les
collecteurs que lors d'une exécution Tier 2 ou 3 réelle, et uniquement si les variables de
connexion à usage unique décrites dans `docs/CONFIGURATION.md` sont définies. L'utilisateur
définit ces variables dans son propre terminal ; ne les définissez, ne les lisez et ne les
affichez jamais à sa place. Linux nécessite `AXOLTEK_SSH_USER` plus `AXOLTEK_SSH_KEY` (chemin
d'un fichier de clé) ou `AXOLTEK_SSH_AGENT=1` avec `AXOLTEK_SSH_AGENT_PUB` ; il n'existe
aucune variable de mot de passe pour Linux. Les étapes individuelles s'exécutent depuis le
dossier `tools` :

| Tâche | Commande |
|---|---|
| Collecte Linux uniquement | `python -m axoltek.patch.linux_ssh ../engagement --tier 2` |
| Collecte Windows uniquement (connexion définie par l'exécution depuis l'interface graphique) | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| Évaluer les règles de durcissement sur les paramètres collectés (hors ligne) | `python -m axoltek.patch.hardening_rules ../engagement` |
| Vérifier uniquement les fichiers de règles de durcissement | `python -m axoltek.patch.hardening_rules --validate-only` |

**Où se trouvent les résultats (dossier de la mission).**

- `assets/software-inventory.json` et `assets/host-config.json` (fusionnés par adresse IP
  entre WinRM et SSH), et `assets/remote-patch-results.json` (Windows).
- `credentialed/ssh-host-keys.json` (identités de serveurs approuvées), avec des instantanés
  dans `evidence/credentialed/pins/`.
- `evidence/credentialed/<run_id>/commands.jsonl` : chaque commande exécutée, par hôte.
- `evidence/check-results.jsonl` : preuves positives pour les contrôles réussis.
- `scope.json` : l'enregistrement d'autorisation et les plateformes autorisées.

**Tier.** Tier 2 pour toute connexion. L'évaluation hors ligne du durcissement relève du
Tier 1.

**Comment vérifier.** Dans **Résultats des contrôles authentifiés**, chaque hôte du périmètre doit afficher
`ok` ou une raison. Ouvrez `evidence/credentialed/<run_id>/commands.jsonl` et vérifiez que
seules des commandes en lecture seule listées ont été exécutées. Vérifiez qu'aucun fichier de
la mission ne contient le mot de passe.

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
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Examiner l'intérieur de vos ordinateurs (contrôles authentifiés) |
| `help.cred.wizard.title` | Look inside your computers | Examiner l'intérieur de vos ordinateurs |
| `wiz.cw_s1_title` | Step 1 of 5: Permission | Étape 1 sur 5 : Autorisation |
| `help.cred.permission.title` | Permission | Autorisation |
| `wiz.cw_auth_legend` | Written permission (authorization record) | Autorisation écrite (enregistrement d'autorisation) |
| `help.cred.authrecord.title` | Written permission record | Enregistrement de l'autorisation écrite |
| `wiz.cw_auth_save` | Save the permission record | Enregistrer l'autorisation |
| `wiz.cw_s2_title` | Step 2 of 5: Sign-in details | Étape 2 sur 5 : Informations de connexion |
| `wiz.cw_2a_title` | Windows computers | Ordinateurs Windows |
| `help.cred.windows_depth.title` | Windows sign-in | Connexion Windows |
| `help.cloud.domain.title` | Windows domain login | Connexion au domaine Windows |
| `wiz.cw_2b_title` | Linux / Unix servers | Serveurs Linux / Unix |
| `help.cred.linux.title` | Linux sign-in | Connexion Linux |
| `wiz.cw_test_btn` | Test on one computer | Tester sur un ordinateur |
| `wiz.cw_s3_title` | Step 3 of 5: Confirm your servers' identity | Étape 3 sur 5 : Confirmer l'identité de vos serveurs |
| `help.cred.hostkeys.title` | Server identity | Identité du serveur |
| `wiz.cw_ks_btn` | Check servers | Vérifier les serveurs |
| `wiz.cw_pins_save` | Save trusted servers | Enregistrer les serveurs de confiance |
| `wiz.cw_s4_title` | Step 4 of 5: Administrator checks (optional) | Étape 4 sur 5 : Contrôles administrateur (facultatif) |
| `help.cred.sudo.title` | Administrator checks (sudo) | Contrôles administrateur (sudo) |
| `wiz.cw_s5_title` | Step 5 of 5: Review & run | Étape 5 sur 5 : Vérifier et lancer |
| `help.cred.review.title` | Review before you run | Vérifier avant de lancer |
| `help.vulndata.title` | Vulnerability data | Données de vulnérabilité |
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Lancer, Arrêt d'urgence et Recommencer |
| `wiz.cw_res_title` | Credentialed results | Résultats des contrôles authentifiés |
| `help.cred.results.title` | Credentialed results | Résultats des contrôles authentifiés |
<!-- labels:end -->
