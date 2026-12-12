<!-- translation: lang=fr source=plugins/purple-team/skills/password-and-credential-audit/SKILL.md source-sha256=ec8798128a43 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Audit des mots de passe et des identifiants

La politique de mots de passe dit ce qui est autorisé ; un audit des identifiants montre ce que les gens ont réellement choisi. En cassant hors ligne des extraits d'empreintes (hashes) autorisés, cette compétence mesure la faiblesse réelle (combien de mots de passe tombent rapidement, quelle part de réutilisation et de mots de passe saisonniers) et la restitue sous forme de statistiques qui font avancer la MFA et la politique, jamais sous forme de liste des mots de passe de quiconque.

**Prérequis :** le périmètre est validé ; la source des identifiants (par exemple le NTDS.dit d'AD ou un export d'empreintes approuvé) et son processus d'extraction autorisé sont nommés dans `engagement/scope.md` ; vous travaillez sous `safety-ruleset`. **Cette compétence relève du Tier 2 de bout en bout** : obtenir les empreintes comme les casser exige une approbation humaine explicite. L'extraction doit suivre uniquement le processus approuvé et documenté. Exfiltrer NTDS ou tout matériel d'identification, stocker ou coller du texte en clair, ou casser sur des systèmes partagés ou en réseau est interdit à tous les niveaux. Traitez tout ce matériel selon `safety-ruleset` : masquer, ne jamais stocker ni coller de texte en clair, détruire à la fin de la mission.

## Obtenir les empreintes selon un processus approuvé

- Ne prenez les empreintes que par la méthode approuvée et documentée, avec un approbateur nommé et un ticket. N'improvisez pas l'extraction et ne copiez pas les bases sources au-delà du périmètre convenu.
- Transférez le matériel vers le système d'analyse hors ligne par le canal convenu et consignez la chaîne de possession. N'envoyez jamais les fichiers NTDS ou d'empreintes par e-mail, ne les téléversez pas et ne les laissez pas sur des systèmes d'usage général.

## Casser hors ligne sur un système isolé approuvé

- Ne cassez que sur un système approuvé, isolé et hors ligne, dédié à la mission : déconnecté ou strictement segmenté, disque chiffré, accès contrôlé.
- Outils exécutés par l'équipe : Hashcat et John the Ripper pour tester la robustesse avec des listes de mots, des règles et des masques. Notez l'outil, sa version et le jeu de règles utilisé.
- L'objectif est de mesurer la faiblesse, pas de récupérer des comptes : arrêtez-vous dès que les statistiques sont représentatives ; inutile de casser toutes les empreintes.

## Restituer selon la politique de divulgation

Les statistiques sont la sortie par défaut et la plus sûre ; divulguer des valeurs réelles de mots de passe est un choix délibéré et configuré (`scope.reporting.credentialDisclosure`). Montrer que de vrais comptes, y compris des administrateurs, utilisent `Password1` est un moyen légitime et puissant de relever le niveau en interne ; cette compétence le permet donc sous garde-fous.

- **`masked`** (par défaut) : uniquement des agrégats (pourcentage cassé par tranche de temps, réutilisation entre comptes, motifs faibles, saisonniers ou de clavier, et concentration de la faiblesse dans les comptes à privilèges ou de service). Aucun texte en clair nulle part.
- **`values`** : affiche en plus les *valeurs* réelles des mots de passe faibles ou courants, avec leur fréquence et le contexte de privilège, par exemple « `Password1` : 14 comptes, dont 2 Domain Admins ; `Winter2026!` : 9 comptes ». Le message passe sans devenir une liste de connexion : **les valeurs ne sont jamais associées à des noms d'utilisateur ou identités précis.** Le rapport doit porter sa classification et son accès doit être contrôlé.
- **`full`** : texte en clair associé à des comptes précis. Produit uniquement sous forme d'**annexe de remédiation séparée, chiffrée et à accès contrôlé** (jamais le rapport principal), seulement si `disclosureApprovedBy` est renseigné, remise à l'équipe identité pour piloter les réinitialisations, puis détruite de façon sûre après la remédiation.

Quel que soit le mode : ne divulguez de préférence les valeurs qu'une fois **la réinitialisation planifiée ou imposée** (`requireResetBeforeDisclosure`), afin que tout mot de passe exposé soit déjà invalide ; et vérifiez l'exposition aux listes de mots de passe divulgués par une méthode respectueuse de la vie privée (API de plage HIBP Pwned Passwords à k-anonymat : envoyez un préfixe d'empreinte, jamais une empreinte complète ni un mot de passe). Transmettez la faiblesse des comptes à privilèges ou de service à `active-directory-review` pour la hiérarchisation et la remédiation gMSA.

## Consigner les constats

Écrivez chaque constat dans `engagement/findings/` selon le schéma `risk-scoring` : quoi, où (effectifs de comptes masqués, jamais d'identités associées à des mots de passe), preuve (statistiques agrégées, taux de cassage, mesures de réutilisation, aucun texte en clair), impact métier, remédiation (imposer la MFA, politique de phrases de passe, blocage des mots de passe divulgués, gMSA) et références (ASD Essential Eight « Multi-factor authentication », CIS Controls 5 et 6, mesures d'authentification et de mots de passe NZISM, recommandations NIST SP 800-63B). Faites le lien avec `active-directory-review`.

## Exécuter avec Axoltek

Axoltek dispose d'une tâche Tier 2 intégrée pour cette compétence, `T2-CRED-AUDIT-01`. C'est un contrôle léger, pas un cassage complet. Expliquez clairement à l'utilisateur ce qu'elle fait et ne fait pas.

**Ce que `T2-CRED-AUDIT-01` vérifie, sur l'ordinateur qui exécute Axoltek :**

- la longueur minimale des mots de passe (référence : 14 caractères ou plus) ;
- si WDigest conserve des mots de passe en clair en mémoire ;
- si Windows LAPS est configuré ;
- les comptes locaux activés qui n'exigent pas de mot de passe.

Si un extrait d'empreintes autorisé a été placé dans `evidence/credential-hashes.txt` du dossier de la mission, elle compare aussi les empreintes NTLM à une courte liste intégrée de mots de passe très courants (vide, `password`, `admin`, `123456` et quelques autres). Elle **n'exécute pas** Hashcat ni John the Ripper ; elle indique seulement s'ils sont installés. Un audit complet de robustesse reste une étape menée par l'équipe sur le système isolé approuvé, comme décrit plus haut.

**Dans l'interface (lancez le tableau de bord avec `tools/easy-run.ps1 -Gui`) :**

1. Carte **« 02 · Niveau d'exécution & gouvernance »** (libellé `gui.card_tier`, aide `tier`) : choisissez Tier 2.
2. **« Tâches Tier-2 que vous approuvez (aucune approuvée par défaut) »** (libellé `gui.legend_t2`, aide `tier.tasks`) : cochez `T2-CRED-AUDIT-01` uniquement si l'approbation la couvre.
3. La carte **« Outils de sécurité »** (libellé `gui.card_tools`, aide `tools`) peut installer Hashcat et John the Ripper. Ils sont proposés avec un avertissement d'usage autorisé. Installez-les uniquement sur le système isolé approuvé.
4. Lisez le résultat dans la carte **« 04 · Livrables & hub exécutif »** (libellé `gui.card_deliverables`, aide `deliverables`).

**En ligne de commande :**

```powershell
./tools/easy-run.ps1 -Tier 2 -NonInteractive -AdminName "<approver>" -ApproveTasks "T2-CRED-AUDIT-01"
./tools/build-report.ps1 -EngagementDir ./engagement
```

**Où se trouvent les résultats (dossier de la mission) :** l'enregistrement de la tâche est dans `assets/tier23-validation-results.json` et les rapports générés dans `report/`.

**Niveau :** Tier 2 (un approbateur nommé). L'extrait d'empreintes exige toujours son propre processus d'extraction approuvé et documenté.

**Comment vérifier le résultat, et limites connues :**

- Le résultat vaut `GAP_CONFIRMED` ou `CONTROL_VERIFIED` uniquement pour les contrôles réellement exécutés. Un résultat propre signifie seulement « aucun des quelques mots de passe courants intégrés ne correspond », pas « les mots de passe sont robustes ».
- **Limite connue :** lorsqu'un mot de passe courant correspond, le résumé de la tâche nomme actuellement le compte à côté du mot de passe trouvé. Cela enfreint la règle « ne jamais associer valeurs et identités » ci-dessus. Traitez `assets/tier23-validation-results.json` comme classifié. Avant tout partage, vérifiez que le rapport généré est masqué (la valeur par défaut de `reporting.credentialDisclosure` est `masked`).
- Ne construisez jamais un pack de preuves pour l'auditeur avec `--include-evidence` tant qu'un extrait d'empreintes se trouve dans `evidence/`. Détruisez l'extrait et la sortie de la tâche à la clôture de la mission, et consignez la destruction.

**À ne pas confondre avec les contrôles authentifiés.** La carte des contrôles authentifiés (libellé `wiz.cw_title`, aide `cred.wizard`) se connecte aux hôtes pour lire les mises à jour, les logiciels et les paramètres. Elle n'audite pas la robustesse des mots de passe. Elle relève aussi du Tier 2 et exige une autorisation écrite consignée (aide `cred.authrecord`). Les serveurs Linux utilisent uniquement des clés SSH, et vous approuvez l'empreinte de la clé d'hôte de chaque serveur à l'étape 3 sur 5 de l'assistant, consacrée à l'identité des serveurs (aide `cred.hostkeys`). Le mot de passe d'un compte de service Windows se saisit uniquement dans le tableau de bord ; il sert pour cette exécution seulement et n'est jamais enregistré. **Ne demandez jamais à l'utilisateur de saisir ou de communiquer un mot de passe dans cette conversation**, et n'en mettez jamais sur une ligne de commande.

## Garde-fous

- N'exfiltrez jamais NTDS.dit ni aucun matériel d'identification. Ne collez jamais de mots de passe en clair dans la conversation, dans un système externe ou dans un fichier suivi par git (`activity-log.md` et `findings/` restent masqués). La divulgation de valeurs n'a lieu que dans le rapport ou l'annexe classifiés, uniquement si la politique le permet, selon les modes ci-dessus.
- L'annexe `full` (liée aux identités) est l'artefact le plus risqué de toute la mission : chiffrez-la, limitez l'accès à l'équipe chargée des réinitialisations et détruisez-la après celles-ci. N'en faites jamais le rapport principal et ne la diffusez jamais par e-mail.
- L'extraction et le cassage relèvent du Tier 2 : attendez une approbation explicite, utilisez uniquement le système hors ligne isolé approuvé, et arrêtez-vous si le périmètre ou la chaîne de possession n'est pas clair.
- Détruisez de façon sûre les empreintes, les résultats de cassage et les fichiers dérivés à la clôture de la mission, et consignez la destruction. Consignez chaque action dans `activity-log.md` ; faites remonter via `engagement-orchestrator`.

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Niveau d'exécution & gouvernance |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tâches Tier-2 que vous approuvez (aucune approuvée par défaut) |
| `gui.card_tools` | Security Tools | Outils de sécurité |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Examiner l'intérieur de vos ordinateurs (contrôles authentifiés) |
<!-- labels:end -->
