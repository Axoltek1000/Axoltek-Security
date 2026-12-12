<!-- translation: lang=fr source=plugins/resilience-and-response/skills/containment-and-dfir/SKILL.md source-sha256=5a39401bfd43 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Confinement et DFIR

Quand quelque chose ne va pas, les gens agissent vite et cassent des choses : ils isolent le contrôleur de domaine, effacent les preuves ou manquent une échéance légale. Cette compétence fournit aux intervenants des étapes relues et paramétrées, un plan de collecte forensique et les délais de notification, et garde la trace de qui a décidé quoi. Elle prépare et documente ; ce sont des personnes qui exécutent les étapes.

**Prérequis :** le périmètre est validé ; l'incident ou l'exercice est indiqué dans `engagement/scope.md`, et vous travaillez sous `safety-ruleset`. Générer des plans, des kits de tri, des registres de chaîne de possession et des minuteurs relève du Tier 1 (uniquement des fichiers dans le dossier de mission). Lancer une collecte Velociraptor en production relève du Tier 2, en coordination avec l'équipe défensive (blue team). Exécuter une étape de confinement, quelle qu'elle soit, relève du Tier 3.

## Procédures de confinement et leurs contrôles

Les procédures (runbooks) couvrent : désactiver un compte AD, désactiver un compte Entra, révoquer des sessions Entra, désactiver une clé d'accès AWS, isoler un appareil dans Defender, CrowdStrike ou SentinelOne, et bloquer une catégorie de sortie. Une demande de confinement est un petit fichier JSON écrit **par une personne**. Elle est vérifiée, dans le code, par les contrôles suivants :

1. **Jamais déclenchée par une sortie d'IA.** L'origine de la demande doit être `human` ou `operator`. Vous, l'assistant, êtes une IA : vous pouvez expliquer le format ou montrer l'exemple, mais c'est la personne qui renseigne la cible, les signaux, le ticket et les approbations, puis enregistre le fichier. N'écrivez jamais `"origin": "human"` à sa place et n'inventez jamais de noms d'approbateurs.
2. **Les actifs à ne jamais toucher sont refusés**, quelles que soient les approbations : contrôleurs de domaine, serveurs de sauvegarde, hyperviseurs, OT, et tout ce qui figure dans `scope.neverTouchAssets`. Les isoler peut faire plus de dégâts que l'attaquant.
3. **Preuves :** au moins deux signaux indépendants provenant de détecteurs différents, ou un déclenchement par une personne nommée.
4. **Gouvernance Tier 3 :** `scope.tier3Governance` activé, SOC informé, un vrai ticket de changement.
5. **Règle des deux personnes :** deux approbateurs nommés et différents, chaque approbation datant d'au plus 4 heures.
6. **Demande explicite :** sans `--execute`, le résultat est toujours une simulation (dry run).

Même lorsque tous les contrôles sont satisfaits, Axoltek écrit seulement un paquet d'exécution lié à un SHA-256. Il n'exécute jamais de commande et n'appelle jamais d'API ; c'est une personne qui le lance.

## Tri DFIR et chaîne de possession

- Le kit de tri liste les artefacts Velociraptor par système d'exploitation, dans l'ordre RFC 3227 du plus volatil au moins volatil (mémoire et état réseau avant le disque). L'opérateur les exécute sur son propre serveur Velociraptor ; Axoltek ne collecte rien. Les noms d'artefacts suivent la référence Velociraptor ; vérifiez-les par rapport à la version de votre serveur.
- La liste de contrôle de conservation des journaux demande si les journaux dont une enquête a besoin existent, sont conservés assez longtemps et ne peuvent pas être modifiés.
- Chaque remise de preuve est un événement de chaîne de possession (de, à, finalité, heure UTC, stockage, SHA-256 facultatif) ajouté au manifeste de preuves chaîné par hachage.

## Délais de notification des violations

À partir des dates fournies par l'utilisateur (`aware_at`, `suspected_at`, `believed_at`, et ce qui a déjà été notifié), Axoltek calcule des délais de planification pour le NZ Privacy Act 2020 (s 114, dès que raisonnablement possible ; objectif interne de 72 h affiché à titre indicatif), le régime australien NDB (évaluation sous 30 jours, puis dès que raisonnablement possible) et le RGPD (72 h vis-à-vis de l'autorité). Chaque résultat porte la mention « à vérifier avec un conseiller juridique ». Il ne décide pas si une violation doit être notifiée. Les modèles se trouvent dans `docs/templates/`.

## Consigner les constats

Les lacunes relevées pendant la préparation (procédure sans responsable, pas de second approbateur, journaux non conservés, pas de processus de chaîne de possession) vont dans `engagement/findings/` selon le schéma `risk-scoring`, avec la phase NIST SP 800-61, NIST CSF 2.0 Respond/Recover, CIS Control 17 et les références NZISM. Une lacune confirmée en essayant le processus est confirmée ; une lacune issue d'un seul entretien reste `candidate`.

## Garde-fous

- N'exécutez jamais d'étape de confinement depuis cette compétence et ne passez jamais `--execute`, sauf si l'utilisateur demande un paquet d'exécution et que les approbations sont les siennes.
- Ne touchez jamais à la catégorie des actifs à ne jamais toucher. Ne détruisez ni ne modifiez jamais de preuves.
- Ne demandez jamais de mots de passe EDR, SIEM, cloud ou d'annuaire dans la conversation. Les noms des approbateurs et les numéros de ticket sont saisis par l'utilisateur.
- Traitez les délais de notification comme des aides à la planification ; dites à l'utilisateur de les confirmer avec un conseiller juridique.
- À associer à `incident-response-readiness`, `compromise-assessment` et `alerting-and-approved-auto-response` (liens d'approbation pour les mêmes paquets).

## Exécuter avec Axoltek

**Via l'interface graphique.** Ouvrez l'interface (`easy-gui.bat` sous Windows, `./easy-gui.sh` sous Linux/macOS). Le panneau **Alertes et approbations** (`dev28.alert_title`, aide `rf.alerting`) de la carte **Outils Wi-Fi, réseau et radio** (`dev28.card_title`, aide `rf.v28`) liste les demandes de confinement en attente de deux approbateurs. Les liens d'approbation sont envoyés uniquement au téléphone de chaque approbateur et ne sont jamais affichés dans l'interface. Par conception, aucun bouton de l'interface ne lance un confinement. Les procédures, kits DFIR, la chaîne de possession et les minuteurs passent par la ligne de commande.

**En ligne de commande.** Depuis le dossier `tools` (le dossier de mission se trouve à côté) :

| Tâche | Commande |
|---|---|
| Lister les procédures et leurs paramètres | `python -m axoltek.response runbooks` |
| Vérifier une demande écrite par une personne (simulation) | `python -m axoltek.response contain --engagement ../engagement --request request.json` |
| Demander un paquet d'exécution (tous les contrôles doivent être satisfaits) | ajoutez `--execute` |
| Construire le kit de tri DFIR | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |
| Ajouter les informations de conservation déjà connues | ajoutez `--retention retention-facts.json` |
| Consigner une remise dans la chaîne de possession | `python -m axoltek.response custody --engagement ../engagement --path evidence/disk-01.e01 --from "<collector full name>" --to "<receiver full name>" --purpose "Forensic analysis" --storage "Locked evidence safe" --sha256 <hash>` |
| Délais de notification | `python -m axoltek.response timers --facts facts.json --regimes nz,au,gdpr` |

Un exemple de demande avec des valeurs fictives se trouve dans `tools/axoltek/tests/fixtures/respond/containment-request.sample.json`. La chaîne de possession exige de vraies personnes nommées (les valeurs de substitution sont refusées). `--path` est toujours un chemin relatif au dossier de mission et situé à l'intérieur de celui-ci (pour une preuve conservée ailleurs, utilisez un chemin de substitution qui la désigne, comme `evidence/offsite/disk-01.e01`). Lorsque le fichier n'est pas dans le dossier, indiquez `--sha256` sous forme de 64 caractères hexadécimaux en minuscules. Le code de sortie 3 signifie que la demande ou l'enregistrement de chaîne de possession a été refusé ; la sortie JSON en donne la raison.

**Où se trouvent les résultats.** `engagement/response/runbooks/<runbook>-<time>.md` (les étapes générées), `engagement/response/decisions/decision-<time>.json` (chaque décision, refusée ou non), `engagement/response/approved/<runbook>-<time>.json` (uniquement lorsque tous les contrôles sont satisfaits), `engagement/response/dfir-triage-pack.json` et `.md`, `engagement/response/log-retention-assessment.json`, `engagement/response/custody-log.jsonl` et les entrées de chaîne de possession dans `engagement/evidence/evidence-manifest.jsonl`. Les minuteurs s'affichent uniquement à l'écran.

**Tier.** Tier 1 pour générer et consigner. Tier 2 pour lancer une collecte Velociraptor. Tier 3, avec deux approbateurs nommés, pour exécuter toute étape de confinement.

**Comment vérifier.** Lisez le champ `decision` : `DRY_RUN`, `REFUSED` ou `EXECUTION_PACKAGE_APPROVED`, avec `gate_failures` et `hard_refusals` qui listent chaque motif. Une demande visant un actif à ne jamais toucher doit revenir `REFUSED`. Ouvrez la procédure générée et vérifiez ses étapes de contrôle préalable, de retour arrière et de contrôle final avant que quiconque ne l'utilise.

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
<!-- labels:end -->
