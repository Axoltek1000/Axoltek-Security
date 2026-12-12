<!-- translation: lang=fr source=plugins/resilience-and-response/skills/incident-response-readiness/SKILL.md source-sha256=42b12bfbb9c4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Préparation à la réponse aux incidents

Un incident n'est pas le moment de découvrir que le plan est périmé et que personne ne sait qui appeler. Cette compétence évalue si l'organisation pourrait réellement gérer un incident de bout en bout (le détecter, décider, le contenir, rétablir et en tirer les leçons) selon le cycle de vie NIST SP 800-61 : préparation ; détection et analyse ; confinement, éradication et rétablissement ; et activités post-incident.

**Prérequis :** le périmètre est validé ; la documentation de réponse aux incidents, les contrats SOC/MDR et les outils de gestion de cas et de DFIR concernés sont indiqués dans `engagement/scope.md`, et vous travaillez sous `safety-ruleset`. Examiner les plans, procédures, contrats et comptes rendus d'exercices relève du Tier 1 (lecture seule, autonome). Toute chasse aux menaces en direct ou collecte DFIR en production est intrusive, se coordonne avec l'équipe défensive (blue team) et relève du Tier 2 (approbation humaine explicite). Aucune désactivation de mesures de sécurité, aucune destruction de preuves, et rien qui simule un incident réel ou une action destructrice (interdit à tous les tiers).

## Évaluer la préparation

- **Plan et procédures.** Confirmez qu'un plan de réponse aux incidents existe, qu'il est à jour (relu dans un délai raisonnable) et qu'il s'appuie sur des procédures par scénario : rançongiciel, compromission de messagerie professionnelle, violation de données, compromission de compte cloud. Un plan sans étapes concrètes est une intention, pas un outil opérationnel.
- **Rôles et escalade.** Qui dirige la gestion de l'incident ? Les plannings d'astreinte, les chemins d'escalade, les contacts hors bande et les pouvoirs de décision (isoler, mettre des systèmes hors ligne, notifier) sont-ils définis et joignables ? Vérifiez que le juridique, la communication, la protection des données et l'information de la direction sont bien intégrés, y compris les obligations néo-zélandaises de notification et de signalement des violations.
- **Dispositif SOC/MDR.** La surveillance est-elle interne, externalisée ou hybride ; quelles sont les heures de couverture, les niveaux de service de réponse et le passage de relais entre le prestataire et l'organisation ? Confirmez que le contrat autorise les actions que supposent les procédures.

## Évaluer la détection, l'analyse et la préparation forensique

- Confirmez que le chemin entre une alerte et un incident trié fonctionne ; c'est là que cette compétence s'appuie sur `detection-and-logging-coverage` pour savoir si le signal permettant de détecter l'incident existe seulement.
- **Préparation forensique.** Les sources de journaux, la durée de conservation et les accès nécessaires à une enquête sont-ils disponibles avant un incident ? Existe-t-il un processus documenté et solide de traitement des preuves et de chaîne de possession, pour que les conclusions résistent à un examen ?
- Outils menés par l'équipe, à titre d'illustration : Velociraptor (DFIR et chasse sur les postes), TheHive avec Cortex (gestion de cas et analyse des observables ; notez que TheHive 5 est commercial, Cortex est open source), Wazuh (SIEM/XDR ouvert pour une télémétrie de référence). Notez l'outil et sa version ; ces outils soutiennent l'examen et les chasses coordonnées, ils n'attaquent pas et ne simulent pas d'incident.

## Évaluer le rétablissement et le retour d'expérience

- Le rétablissement s'articule avec `backup-and-ransomware-resilience` : le plan de réponse doit renvoyer à des procédures de restauration testées, pas seulement supposer que les sauvegardes fonctionnent.
- **Rythme des exercices sur table.** Les exercices ont-ils lieu à intervalles réguliers, impliquent-ils les décideurs autant que les intervenants, et les enseignements sont-ils suivis jusqu'à leur clôture ?
- Confirmez qu'une véritable étape post-incident (retour d'expérience) réinjecte les corrections dans les détections, les procédures et les mesures de sécurité : la boucle qui transforme un incident en moins d'incidents futurs.

## Consigner les constats

Écrivez chaque constat dans `engagement/findings/` selon le schéma `risk-scoring` : quoi, où (référence masquée du système, de l'équipe ou du contrat), preuve (extrait du plan, compte rendu d'exercice ou note de chasse coordonnée, jamais le résultat d'un incident simulé), impact métier (détection plus lente, rétablissement raté, obligations non respectées), remédiation et références : phase du cycle de vie NIST SP 800-61 ; NIST CSF 2.0 Respond et Recover ; CIS Control 17 (Incident Response Management) ; NZISM ; NZ PSR. Dédoublonnez par cause racine et marquez les éléments non vérifiés comme `candidate` (plausibles).

## Garde-fous

- Examen par défaut. Rien ici ne simule un incident réel, ne déploie de vrai rançongiciel ni n'effectue d'action destructrice (interdit à tous les tiers) ; la préparation se juge sur la documentation, les processus et un examen coordonné.
- Toute chasse en direct ou collecte DFIR en production relève du Tier 2, se coordonne avec l'équipe défensive et est consignée dans `activity-log.md` ; traitez tout secret ou toute donnée personnelle captés selon `safety-ruleset` (masquez-les, ne les collez jamais).
- À associer à `detection-and-logging-coverage` pour le volet détection et à `backup-and-ransomware-resilience` pour le rétablissement ; notation via `risk-scoring`, comparaison via `maturity-benchmark`, et compte rendu à `engagement-orchestrator`.

## Exécuter avec Axoltek

L'examen de préparation (plan, rôles, contrat SOC/MDR, comptes rendus d'exercices sur table) relève de la **méthodologie uniquement** : lisez les documents et consignez les constats. Axoltek ajoute quatre outils qui transforment le plan sur papier en quelque chose que vous pouvez tester. Chacun a sa propre compétence avec les détails : `containment-and-dfir`, `compromise-assessment`, `deception-and-canary-tokens` et `alerting-and-approved-auto-response`.

**Via l'interface graphique.** Ouvrez l'interface (`easy-gui.bat` sous Windows, `./easy-gui.sh` sous Linux/macOS).

- **Alertes et approbations** (`dev28.alert_title`, aide `rf.alerting`), un panneau de la carte **Outils Wi-Fi, réseau et radio** (`dev28.card_title`, aide `rf.v28`). Appuyez sur **Actualiser** pour voir si le service d'alertes tourne, combien d'approbateurs sont configurés et quelles demandes de confinement attendent deux approbateurs. L'absence d'un second approbateur est en soi un constat de préparation.
- **04 · Livrables & hub exécutif** (`gui.card_deliverables`, aide `deliverables`) : sous **Référentiels dans le rapport** (`wiz.fw_title`, aide `frameworks`), choisissez NIST CSF 2.0, CIS Controls v8 ou NZISM pour rattacher les constats de réponse aux incidents, et générez le **Dossier de preuves pour l'auditeur** (`wiz.pack_title`, aide `auditorpack`) pour les preuves de plans et d'exercices. Il s'agit uniquement d'un rattachement, jamais d'un avis de conformité.

Il n'existe pas encore de carte dédiée à la réponse aux incidents ; pour le reste, utilisez la ligne de commande ci-dessous.

**En ligne de commande.** Depuis le dossier `tools` (le dossier de mission se trouve à côté) :

| Tâche | Commande |
|---|---|
| Kit de préparation forensique et liste de contrôle de conservation des journaux | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |
| Quelles procédures de confinement existent (le plan les couvre-t-il ?) | `python -m axoltek.response runbooks` |
| Délais de notification de violation pour un exercice sur table | `python -m axoltek.response timers --facts facts.json --regimes nz,au,gdpr` |
| Les alertes sont-elles configurées de façon sûre ? | `python -m axoltek.alerting status --engagement ../engagement` |
| La piste d'audit des alertes est-elle intacte ? | `python -m axoltek.alerting verify --engagement ../engagement` |

`facts.json` ne contient que les dates que vous fournissez, par exemple `{"aware_at": "2026-01-10T09:00:00Z"}`. La sortie des minuteurs est une aide à la planification portant la mention « à vérifier avec un conseiller juridique » ; ce n'est pas un avis juridique et elle ne décide pas si une violation doit être notifiée. Les modèles pour chaque régime se trouvent dans `docs/templates/`.

**Où se trouvent les résultats.** `engagement/response/dfir-triage-pack.json` et `.md` (la liste des artefacts Velociraptor et l'ordre de collecte du plus volatil au moins volatil), `engagement/response/log-retention-assessment.json` (les questions de conservation auxquelles répondre), vos constats dans `engagement/findings/`, le rapport dans `engagement/report/`.

**Tier.** Examiner les documents et générer le kit DFIR, la liste des procédures et les minuteurs relève du Tier 1 : ces outils écrivent uniquement des fichiers dans le dossier de mission et ne touchent aucun système. Lancer une chasse en direct ou une collecte Velociraptor en production relève du Tier 2, en coordination avec l'équipe défensive. Toute action de confinement relève du Tier 3 avec deux approbateurs humains nommés (voir `containment-and-dfir`). Ne demandez jamais à l'utilisateur ses mots de passe SOC, EDR ou SIEM dans la conversation ; la collecte authentifiée passe uniquement par l'assistant de l'interface (`credentialed-host-collection`).

**Comment vérifier.** Ouvrez `dfir-triage-pack.md` et confrontez-y le plan du client : peut-il réellement collecter chaque artefact, et les réponses sur la conservation des journaux couvrent-elles les besoins d'une enquête ? Un contrôle de conservation que vous n'avez pas pu confirmer reste `candidate`, pas confirmé. `alerting verify` doit renvoyer `"ok": true`.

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
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
| `wiz.fw_title` | Frameworks in the report | Référentiels dans le rapport |
| `help.frameworks.title` | Frameworks in the report | Référentiels dans le rapport |
| `wiz.pack_title` | Findings pack for an auditor | Dossier des constats pour l'auditeur |
| `help.auditorpack.title` | Auditor evidence pack | Dossier de preuves pour l'auditeur |
<!-- labels:end -->
