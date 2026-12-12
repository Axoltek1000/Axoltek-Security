<!-- translation: lang=fr source=plugins/resilience-and-response/skills/alerting-and-approved-auto-response/SKILL.md source-sha256=1cf5dd0ef97b status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Alertes et réponse automatique approuvée

Une alerte que personne ne voit ne sert à rien, et un blocage automatique qui coupe la passerelle du bureau est pire que l'attaque. Cette compétence met en place un petit service d'alertes qui prévient rapidement les bonnes personnes, permet à deux d'entre elles d'approuver une réponse depuis leur téléphone, et n'agit seul que dans un seul cas, étroit et réversible, qu'une personne nommée a activé.

**Prérequis :** le périmètre est validé, le dossier de mission existe et vous travaillez sous `safety-ruleset`. Lire l'état, vérifier le journal d'audit et envoyer une notification de test relèvent du Tier 1. Faire tourner le service pour qu'il reçoive des alertes relève du Tier 2 (il écoute sur le réseau et envoie des messages). Tout confinement d'un actif réel relève du Tier 3 et passe par `containment-and-dfir`.

## Fonctionnement

- **Réception.** Les sources SIEM et canari signent chaque requête (HMAC avec horodatage et nonce) ; l'appareil portable signe avec sa propre clé d'appareil. Les requêtes non signées, rejouées, trop volumineuses ou mal formées sont rejetées. Des limites de débit s'appliquent.
- **Les notifications** contiennent exactement cinq champs : identifiant court de la mission, gravité, classe d'événement, identifiant du paquet et un lien. Les noms d'hôtes, noms d'utilisateurs, adresses IP et valeurs des leurres ne peuvent jamais atteindre un canal tiers. SMTP utilise toujours STARTTLS.
- **Approbations.** Une proposition de confinement devient un paquet doté d'un SHA-256. Chaque approbateur reçoit son propre lien à usage unique (2 heures par défaut, jamais plus que les 4 heures du paquet). Ouvrir le lien affiche seulement une page de confirmation ; approuver exige que l'approbateur saisisse son nom et un motif, et trois tentatives erronées invalident le lien. Deux personnes nommées et différentes font passer le paquet à l'état APPROVED ; les contrôles de confinement décident ensuite, et au plus un paquet d'exécution est écrit pour qu'une personne le lance.
- **Règle des deux personnes au démarrage.** Le service refuse de démarrer si les approbateurs ne sont pas deux personnes réelles et différentes, ou s'ils partagent un canal.
- **Réponse automatique aux leurres (désactivée par défaut).** Uniquement si une personne nommée l'a activée, avec son nom et la date, dans `scope.json` ou `alerting.json`. Elle ne peut faire que deux choses : désactiver l'objet leurre nommé dans le registre de leurres (jamais un compte ou un hôte nommé dans l'alerte), et bloquer une adresse source externe pendant 1 heure, renouvelable une fois, jamais au-delà de 2 heures. Les passerelles, serveurs DNS, contrôleurs de domaine, hôtes à ne jamais toucher, réseaux des approbateurs, adresses privées et de bouclage ne sont jamais bloqués. Les blocages expirés sont retirés et ce retrait est vérifié ; un retrait non vérifié déclenche une alerte urgente jusqu'à ce qu'une personne le confirme.
- **Audit.** Chaque événement est inscrit dans un journal chaîné par hachage dont la tête est ancrée dans le manifeste de preuves, de sorte que toute modification ou suppression est détectée.

## Consigner les constats

Consignez les lacunes de préparation dans `engagement/findings/` (schéma `risk-scoring`) : alertes sans destinataire humain, un seul approbateur, approbateurs partageant un téléphone ou un canal, aucune notification de test lors du dernier exercice. Références : NIST CSF 2.0 DE.AE / RS.CO, CIS Control 17. Une notification que vous avez vue arriver est confirmée ; une notification supposée fonctionner reste `candidate`.

## Garde-fous

- N'activez jamais vous-même l'exécution réelle (`execution.live`) ni la réponse automatique aux leurres. Les deux exigent la décision d'une personne nommée, consignée avec son nom et la date.
- N'inventez jamais de noms d'approbateurs et ne laissez jamais une seule personne occuper les deux places d'approbateur.
- Les secrets (secrets HMAC du SIEM, jetons ntfy, URL de webhook, clé d'appareil) restent dans des variables d'environnement désignées par les clés `*Env` ou dans le dossier de mission exclu de git. Ne demandez jamais à l'utilisateur de les coller dans la conversation et ne répétez jamais une clé d'appareil affichée par l'outil.
- Liez le service à l'adresse de bouclage, sauf si l'utilisateur a explicitement besoin d'une écoute sur le réseau local et a réglé `service.allowNonLoopbackBind` sur true.
- À associer à `deception-and-canary-tokens` (ce que sont les leurres) et à `containment-and-dfir` (ce que fait un paquet approuvé).

## Exécuter avec Axoltek

**Via l'interface graphique.** Ouvrez l'interface (`easy-gui.bat` sous Windows, `./easy-gui.sh` sous Linux/macOS) puis le panneau **Alertes et approbations** (`dev28.alert_title`, aide `rf.alerting`) dans la carte **Outils Wi-Fi, réseau et radio** (`dev28.card_title`, aide `rf.v28`).

1. Appuyez sur **Actualiser** (`dev28.refresh`). Le panneau indique si le service tourne, son adresse, les appareils reliés, les approbateurs, et le mode simulation ou réel.
2. La plateforme ne démarre jamais le service à votre place. Copiez la commande de démarrage affichée par le panneau (**Copier**, `dev28.copy`) et lancez-la dans un terminal.
3. Avec l'appareil portable appairé en USB, **Relier l'appareil au service d'alertes** (`dev28.alert_link`) crée la clé d'appareil et la transmet à l'appareil par le câble. **Envoyer un événement de test** (`dev28.alert_test`) vérifie le chemin de bout en bout.
4. **Demandes de confinement en attente de deux approbateurs** (`dev28.alert_pending`) liste les paquets ouverts. Les liens d'approbation n'y sont jamais affichés ; ils sont envoyés uniquement au téléphone de chaque approbateur.
5. **Réponse automatique lorsqu'un leurre est touché** (`dev28.alert_decoy`) est en lecture seule.

**En ligne de commande.** Copiez d'abord `data/alerting/alerting.template.json` vers `engagement/alerting.json` et remplacez chaque valeur `REPLACE` par de vrais noms et de longs sujets aléatoires. Ensuite, depuis le dossier `tools` :

| Tâche | Commande |
|---|---|
| Vérifier la configuration, les activations, les blocages et les paquets | `python -m axoltek.alerting status --engagement ../engagement` |
| Envoyer une notification de test à tous les canaux (ou à un seul) | `python -m axoltek.alerting test-notify --engagement ../engagement --channel ntfy-approver-1` |
| Démarrer le service (bouclage par défaut) | `python -m axoltek.alerting serve --engagement ../engagement` |
| Écoute sur le réseau local (exige aussi l'activation dans la configuration) | ajoutez `--bind <address> --port 8711` |
| Retirer maintenant les blocages expirés | `python -m axoltek.alerting sweep --engagement ../engagement` |
| Vérifier le journal d'audit | `python -m axoltek.alerting verify --engagement ../engagement` |
| Une personne confirme le retrait non vérifié d'un blocage | `python -m axoltek.alerting confirm-removal --engagement ../engagement --block-id <id> --by "<full name>" --note "<what you checked>"` |
| Créer une clé d'appareil sans l'interface | `python -m axoltek.alerting provision-device --engagement ../engagement --label handheld` |

`provision-device` affiche la clé une seule fois. Préférez le bouton de l'interface, qui transmet la clé directement à l'appareil. Si vous utilisez la commande, l'utilisateur transmet la clé à l'appareil par la liaison série appairée ; elle ne doit être ni collée dans la conversation ni enregistrée ailleurs.

**Où se trouvent les résultats.** `engagement/alerting.json` (configuration et clés d'appareil, exclu de git), `engagement/alerts/packages/<PKG-ID>.json`, `engagement/alerts/approvals/tokens.json` (uniquement les hachages des liens), `engagement/alerts/state/blocks.json`, `engagement/alerts/audit.jsonl`, et les ancres d'audit dans `engagement/evidence/evidence-manifest.jsonl`.

**Tier.** Tier 1 pour `status`, `verify` et `test-notify`. Tier 2 pour faire tourner le service. Tier 3, avec deux approbateurs nommés, pour tout ce qui confine un actif réel. La réponse automatique aux leurres est la seule action automatique, et seulement après l'activation par une personne nommée.

**Comment vérifier.** `status` affiche `execution_live: false` et `decoy_auto_response: false`, sauf si quelqu'un les a délibérément modifiés, avec les motifs indiqués. `serve` se termine avec le code 2 et en explique la raison si la règle des deux personnes n'est pas respectée. `verify` renvoie `"ok": true`. `test-notify` renvoie `ok` pour chaque canal et les approbateurs confirment que le message est bien arrivé.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `dev28.alert_title` | Alerts and approvals | Alertes et approbations |
| `help.rf.alerting.title` | Alerts and approvals | Alertes et approbations |
| `dev28.card_title` | Wi-Fi, network & radio tools | Outils Wi-Fi, réseau et radio |
| `help.rf.v28.title` | Wi-Fi, network and radio tools | Outils Wi-Fi, réseau et radio |
| `dev28.refresh` | Refresh | Actualiser |
| `dev28.copy` | Copy | Copier |
| `dev28.alert_link` | Link device to alert service | Relier l'appareil au service d'alertes |
| `dev28.alert_test` | Send test event | Envoyer un événement de test |
| `dev28.alert_pending` | Containment requests waiting for two approvers | Demandes de confinement en attente de deux approbateurs |
| `dev28.alert_decoy` | Automatic response when a decoy is touched | Réponse automatique lorsqu'un leurre est touché |
<!-- labels:end -->
