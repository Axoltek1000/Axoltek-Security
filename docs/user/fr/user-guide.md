<!-- translation: lang=fr source=docs/user/en/user-guide.md source-sha256=018a9d5d7031 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Utiliser la fenêtre Axoltek

[Retour au sommaire du guide](index.md)

*Les captures d'écran sont en cours d'ajout. En attendant, les images de cette page peuvent ne pas s'afficher.*

Cette page vous accompagne du premier démarrage jusqu'à votre premier rapport. Les noms des cartes
sont indiqués en **gras**, exactement comme ils apparaissent dans la fenêtre.

<!-- section: before-you-start -->
## Avant de commencer

- Installez Axoltek comme décrit dans le [guide d'installation](install.md). Le
  [démarrage rapide](quickstart.md) reprend les mêmes étapes pour les personnes qui préfèrent la
  ligne de commande.
- Assurez-vous d'avoir le droit de vérifier le réseau. Pour votre propre réseau domestique, c'est
  le cas. Pour une entreprise, obtenez d'abord l'autorisation écrite du propriétaire.
- Fermez les autres programmes qui utilisent beaucoup le réseau. Une analyse peut durer de quelques
  minutes à une heure, selon la taille du réseau et le profil de vitesse.

<!-- section: open-gui -->
## Ouvrir la fenêtre

Sous Windows, double-cliquez sur `easy-gui.bat` dans le dossier Axoltek. Sous macOS ou Linux,
exécutez `./easy-gui.sh` depuis le dossier Axoltek. Une petite fenêtre de console s'ouvre, puis
votre navigateur web affiche la fenêtre Axoltek. Elle fonctionne uniquement sur votre propre
ordinateur ; ce n'est pas un site web sur Internet.

`easy-run.bat` (ou `./easy-run.sh` sous macOS ou Linux) ouvre la même fenêtre. Tout se saisit dans
la fenêtre : le nom de l'approbateur, ce qu'il faut tester, la liste « ne jamais toucher », la fenêtre
de test et les confirmations de niveau 3. Vous n'avez jamais besoin d'ouvrir ni de modifier un
fichier. Avant une exécution, la liste **Prêt à lancer ?** indique ce qui manque encore, et son bouton
**Corriger** vous mène au bon endroit. L'exécuteur en console (texte seul) est réservé à un usage
avancé (`easy-run.bat --console`).

Le navigateur ouvre Axoltek au moyen d'un lien de connexion privé. Chaque lien ne fonctionne qu'une
seule fois et expire au bout de 5 minutes ; tout autre navigateur voit une page verrouillée. Si
vous avez besoin d'un nouveau lien, appuyez sur Entrée dans la fenêtre de console et ouvrez le lien
qu'elle affiche. Laissez la fenêtre de console ouverte pendant que vous utilisez Axoltek.

Si Axoltek est déjà en cours d'exécution pour ce dossier, un second démarrage s'arrête et vous
indique où se trouve l'instance déjà ouverte.

<!-- section: setup-wizard -->
## L'assistant de configuration (premier démarrage)

La première fois que vous ouvrez Axoltek, l'**Assistant de configuration** apparaît. Vous pouvez le rouvrir
à tout moment avec le bouton **Assistant de configuration** en haut de la fenêtre.

1. **0. Utilisation acceptable (obligatoire).** Lisez les règles, qui sont courtes. Cochez **J'ai lu la politique d'utilisation acceptable et j'accepte de la respecter**,
   puis appuyez sur **Accepter et continuer**. Rien d'autre ne fonctionne tant que vous n'avez pas
   accepté.
2. **1. Matériel système & niveau local.** Axoltek examine la mémoire et la carte graphique de votre ordinateur pour
   suggérer les modèles d'IA locaux qu'il peut faire tourner. Vous n'avez rien à modifier.
3. **2. État des fournisseurs vérifiés.** Indique quels assistants d'IA sont disponibles. L'IA est facultative. Si
   vous souhaitez une IA privée sur votre propre ordinateur, l'assistant vous montre comment
   installer Ollama.
4. **3. Juridiction & profil de politique des modèles d'IA.** Choisissez les règles qui s'appliquent là où vous vous trouvez, afin que
   seuls des modèles d'IA adaptés vous soient suggérés.
5. **4. Modèles recommandés (par rôle).** Facultatif. Télécharge un modèle d'IA local suggéré, uniquement après votre
   accord.
6. Appuyez sur **Appliquer la configuration**, ou sur **Fermer** pour ignorer les parties
   facultatives.

![La première étape de l'assistant de configuration : les règles d'utilisation acceptable](../../../tools/axoltek/tutorial/img/fr/setup-wizard-aup.png)

<!-- section: language -->
## Choisir votre langue

Utilisez la liste des langues en haut de la fenêtre. La fenêtre change de langue immédiatement. Les
rapports que vous créez ensuite utilisent la même langue pour leurs titres et leurs libellés.

![La liste des langues en haut de la fenêtre](../../../tools/axoltek/tutorial/img/fr/language-select.png)

<!-- section: start-guide -->
## « Par où commencer ? »

Le panneau **Par où commencer ?** en haut de la fenêtre présente des objectifs courants, par exemple
**Vérifier mon réseau domestique ou de petit bureau** ou **Partager les résultats avec la direction, un auditeur ou un assureur**. Chaque objectif vous indique quelles cartes utiliser,
dans quel ordre, et quelles cartes vous pouvez ignorer. Vous n'avez besoin que de quelques cartes.

Le bouton **Visite guidée** en haut de la fenêtre présente le même parcours sous la forme d'un court
diaporama.

![Le panneau « Par où commencer ? » et sa liste d'objectifs](../../../tools/axoltek/tutorial/img/fr/start-guide.png)

<!-- section: scope -->
## Étape 1 : périmètre et mission

La carte **01 · Périmètre & mission** enregistre ce que vous vérifiez et qui l'a autorisé.

1. Saisissez le **Nom de l'organisation / du parc évalué**, par exemple le nom de votre entreprise ou « Réseau domestique ».
2. Saisissez le **Nom & titre de l'approbateur autorisé** : la personne qui a autorisé la vérification. Pour votre
   propre domicile, c'est vous.
3. L'e-mail de contact et l'adresse sont facultatifs.
4. Cochez **Je confirme être autorisé à évaluer l'organisation / le parc nommé ci-dessus et j'accepte les règles d'engagement de cette évaluation.**
5. Appuyez sur **Appliquer l'autorisation**. La carte indique maintenant que le périmètre est
   autorisé.

Axoltek trouve votre réseau tout seul. Si le réseau est étendu, vous pouvez saisir une plage
d'adresses dans **Limiter l'analyse à un sous-réseau (facultatif)**. Une plage saisie n'est jamais analysée immédiatement : elle
apparaît sous **Propositions de périmètre en attente**, et vous devez d'abord l'accepter. Rien n'élargit le
périmètre automatiquement.

![La carte Périmètre & mission avec la case d'autorisation cochée](../../../tools/axoltek/tutorial/img/fr/scope-card.png)

<!-- section: tier -->
## Étape 2 : niveau d'exécution

La carte **02 · Niveau d'exécution & gouvernance** détermine jusqu'où la vérification peut aller.

- **Tier 1 (Analyse de posture autonome en lecture seule)** se contente d'observer. Il trouve les appareils et les faiblesses
  connues sans essayer de s'introduire dans les systèmes. Choisissez le Tier 1 pour votre premier
  passage.
- **Tier 2 (Validation active contrôlée)** ajoute des tests concrets, mais uniquement pour les tâches que vous
  cochez. Il est aussi nécessaire pour les contrôles avec connexion décrits dans
  [Examiner l'intérieur de vos ordinateurs](credentialed-collection.md).
- **Tier 3 (Durcissement final & revue purple-team)** exige la validation de deux personnes différentes et est destiné
  aux revues formelles.

**Plan uniquement (simulation)** montre ce qui serait exécuté sans rien toucher. Ce mode ne produit
pas de rapport.

![La carte Niveau d'exécution avec le Tier 1 sélectionné](../../../tools/axoltek/tutorial/img/fr/tier-card.png)

<!-- section: credentialed -->
## Facultatif : examiner l'intérieur de vos ordinateurs

Une analyse normale examine vos ordinateurs de l'extérieur, comme le ferait un visiteur. Si vous
souhaitez qu'Axoltek se connecte et lise les mises à jour installées, les logiciels et les
paramètres de sécurité, utilisez la carte **Examiner l'intérieur de vos ordinateurs (contrôles authentifiés)**. Elle dispose de son propre guide en
cinq étapes : [Examiner l'intérieur de vos ordinateurs](credentialed-collection.md). Pour un
réseau domestique, vous pouvez l'ignorer.

<!-- section: ai -->
## Facultatif : explications par l'IA

La carte **03 · Synthèse IA & sessions CLI** peut ajouter au rapport des explications en langage simple.

- **Aucun** n'utilise aucune IA. Le rapport reste complet.
- **Ollama local** utilise un modèle d'IA privé sur votre propre ordinateur. Rien ne
  quitte votre ordinateur.
- Les choix dans le cloud (Anthropic Claude, Google Gemini, OpenAI ChatGPT) envoient les constats,
  comme les noms d'ordinateurs et les noms de comptes, à l'entreprise concernée. Ils ne fonctionnent
  qu'après avoir coché la case de consentement et appuyé sur **Approuver ce fournisseur pour la mission**. Votre
  clé API n'est jamais enregistrée.

La même carte contient le **Profil de vitesse d'analyse**. **Standard** est
recommandé. **Rapide** est plus rapide mais ignore certains contrôles.
**Approfondi** est le plus complet et le plus lent.

<!-- section: run -->
## Étape 3 : lancer l'évaluation

Appuyez sur **Lancer l'évaluation de sécurité**. Restez à proximité pendant l'exécution : Axoltek peut vous demander
d'approuver une étape plus risquée, et une demande à laquelle personne ne répond dans les 5 minutes
est ignorée sans danger.

- **Arrêt d'urgence** met fin immédiatement à l'exécution et ferme les programmes d'analyse. Il
  laisse aussi un indicateur STOP qui bloque les nouvelles exécutions jusqu'à ce que vous l'effaciez
  dans la carte Périmètre & mission.
- **Recommencer** supprime toutes les exécutions passées, les constats, les preuves et les
  paramètres. Ne l'utilisez que si vous voulez vraiment tout recommencer.

![Les boutons d'exécution et le profil de vitesse](../../../tools/axoltek/tutorial/img/fr/run-controls.png)

<!-- section: watch -->
## Étape 4 : suivre la progression

La carte **Séquenceur d'exécution & état en direct** affiche l'étape en cours, un chronomètre et un journal en direct.
À la fin de l'exécution, un résumé indique le nombre de constats, les actions bloquées par le garde
de sécurité et les éventuels avertissements.

![La carte d'état en direct pendant une exécution](../../../tools/axoltek/tutorial/img/fr/stepper-live.png)

<!-- section: adaptive-defence -->
## Facultatif : défense adaptative

Cochez **Défense adaptative (niveau 1, vérifications sûres automatiques)** juste au-dessus du bouton
de lancement pour que les assistants d'Axoltek donnent suite à ce que l'analyse a trouvé. Ils suivent des
règles fixes, sans IA, sauf si vous choisissez un modèle d'IA vérifié sur cet ordinateur dans la console
de défense (voir plus bas). D'eux-mêmes, ils ne lancent que des vérifications
sûres en lecture seule et écrivent des fichiers de plan ; tout ce qui est plus risqué est présenté
comme une recommandation sur laquelle une personne décide. L'option est désactivée par défaut et
n'est pas conservée pour l'exécution suivante.

Ouvrez l'onglet **03 · Console de défense (défense adaptative)** pour les suivre :

- **Ce qu'elle fait maintenant** est une liste en direct. Appuyez sur **Pourquoi ?** sur une ligne pour
  voir la raison et les preuves.
- **Fait et vérifié** liste les vérifications effectuées et ce qu'une seconde vérification a montré.
- **Traçabilité** indique si le journal d'activité est toujours intact.
- **Mettre en pause** laisse finir l'étape en cours et ne lance rien de nouveau ; **Reprendre**
  continue. Le bouton rouge **STOP** arrête aussitôt toute l'exécution, comme l'arrêt d'urgence.

Le rapport comporte une section **Défense adaptative** avec les mêmes étapes, tour par tour. Les
versions pour la direction, l'assureur et le régulateur omettent ce détail.

**Facultatif : un modèle d'IA local.** La carte **Réglages d'IA de la défense** du même onglet est
désactivée par défaut. Ouvrez d'abord **Vérifier un modèle d'IA**, choisissez un modèle déjà installé sur
cet ordinateur et appuyez sur **Vérifier ce modèle** (seules des données d'exemple inventées sont
utilisées et rien n'est téléchargé). Seul un modèle qui a réussi pour une tâche peut être choisi pour
cette tâche. L'IA ne fait alors que mettre dans l'ordre les étapes sûres d'Axoltek et écrire de courtes
notes en anglais ; chaque ligne de la liste en direct indique si c'est l'IA ou une règle fixe qui l'a
choisie. **L'IA écrit ses propres scripts de vérification** reste grisé à la vitesse Douce et, à la
vitesse Normale ou Rapide, ne fonctionne que tant que vous êtes devant l'application : si vous la fermez,
la masquez ou la laissez inactive 10 minutes, aucun script écrit par l'IA ne s'exécute.

![La console de défense avec la liste en direct](../../../tools/axoltek/tutorial/img/fr/defence-console.png)

Pour qu'un modèle qui réussit toutes les tâches active la défense adaptative par défaut sur cet ordinateur, cochez **Utiliser aussi ce contrôle comme contrôle de mise en service de l'IA sur cet ordinateur** avant d'appuyer sur **Vérifier ce modèle**. Tant que le propriétaire n'a pas configuré les clés, ce résultat est protégé par une somme de contrôle, pas par une signature.

![Réglages d'IA de la défense / Vérifier un modèle d'IA](../../../tools/axoltek/tutorial/img/fr/defence-ai-settings.png)

**Attend votre accord.** Les étapes plus risquées (niveau 2 et niveau 3) ne s'exécutent jamais seules : chacune
devient une carte dans la liste **Attend votre accord** du même onglet. Une carte indique ce qui va se passer,
pourquoi, ce qui se passe si vous refusez, comment annuler et qui doit approuver. Saisissez votre nom complet, puis
appuyez sur **Approuver**, **Passer** ou **Rejeter**. Une carte que personne ne décide à temps est passée et rien ne
s'exécute. Certaines cartes ne sont que des recommandations dans cette version et n'ont pas de bouton
**Approuver**. Une étape de niveau 3 nécessite deux personnes différentes : après l'avoir approuvée, appuyez sur
**Envoyer le lien au téléphone**. Un lien à usage unique part vers le téléphone de la seconde personne, qui
confirme avec son propre nom ; il n'est jamais affiché dans l'application. Sans seconde personne, l'étape reste une
recommandation. Les étapes approuvées s'exécutent pendant une exécution surveillée, ou quand vous appuyez sur
**Faire maintenant les étapes approuvées**. Seules les étapes de niveau 2 sont exécutées de cette façon. Les étapes de niveau 3 sont enregistrées comme approuvées ; seuls les plans de confinement sont exécutés, comme décrit plus bas sous **Confinement réel**.

![Cartes Attend votre accord](../../../tools/axoltek/tutorial/img/fr/defence-approvals.png)

**Politique de niveau 2 signée.** Si vous approuvez sans cesse la même vérification de niveau 2 à faible risque, la
carte **Politique de niveau 2 signée** vous permet de l'autoriser à l'avance. Choisissez ce qui peut se produire,
sur quels appareils, combien de fois et pendant combien de jours (30 au maximum), appuyez sur **Afficher en
langage simple** et lisez le résultat. Saisissez ensuite votre nom complet et la phrase secrète de votre clé
d'opérateur, puis appuyez sur **Signer et enregistrer la politique**. Même alors, rien de niveau 2 ne s'exécute
pendant que vous êtes absent de l'application, et **Retirer la politique** la désactive à tout moment.

![Politique de niveau 2 signée](../../../tools/axoltek/tutorial/img/fr/defence-policy-wizard.png)

**Prochains mouvements probables d'un attaquant.** Après une exécution avec la défense adaptative, la carte
**Prochains mouvements probables d'un attaquant** montre jusqu'à trois chemins qu'un attaquant pourrait le plus
probablement suivre à partir de ce que l'évaluation a trouvé. Chaque chemin porte la mention **Prévision** : il est
déduit des constats, ce n'est pas un fait survenu. Chacun montre ses étapes d'attaque, s'il est ouvert, en cours de
fermeture ou fermé, et ce qu'Axoltek fait pour y répondre. **Points faibles communs à plusieurs chemins** indique les
endroits où une seule correction ferme plus d'un chemin. **Couverture de chaque phase d'attaque** montre, pour chaque
étape d'une attaque, combien de détections, de mesures de durcissement et de leurres la couvrent ; une lacune
signifie que rien ne couvre encore cette étape.

![Prochains mouvements probables d'un attaquant et couverture des phases d'attaque](../../../tools/axoltek/tutorial/img/fr/defence-routes.png)

**Mode surveillance.** Le mode surveillance est désactivé par défaut. Pour l'utiliser, réglez **Défense
adaptative** sur **Par exécution et surveillance entre les exécutions** dans la carte **Mode surveillance**, puis
appuyez sur **Démarrer la surveillance** et confirmez. Tant que l'application est ouverte, il jette un coup d'œil
léger toutes les 15 minutes, contrôle une fois par jour les appareils du périmètre avec des contrôles sûrs en
lecture seule et transforme tout le reste en carte dans **Attend votre accord**. Il ne modifie jamais rien de
lui-même. L'étiquette **Surveillance active** montre son dernier signe de vie ; s'il ne répond plus, l'étiquette
l'indique et l'application l'arrête. **Arrêter la surveillance** l'arrête à tout moment, tout comme **STOP** et
l'arrêt d'urgence. Sous **Continuer à surveiller quand l'application est fermée**, saisissez votre nom complet,
appuyez sur **Créer la tâche Windows** et confirmez : la tâche n'effectue que des contrôles légers, sous votre
compte et sans mot de passe enregistré, et **Supprimer la tâche Windows** la retire. **Ce que la surveillance a
remarqué** liste les signes d'attaques automatisées. Un fichier de ralentissement suggéré pour un serveur web peut
être téléchargé pour relecture ; l'application ne l'applique jamais.

![La carte Mode surveillance](../../../tools/axoltek/tutorial/img/fr/defence-watch.png)

**Alertes et seconde personne.** Une étape Tier 3 nécessite une seconde personne qui confirme sur son propre
téléphone. Dans **Alertes et seconde personne**, saisissez votre nom complet et celui de la seconde personne,
appuyez sur **Enregistrer** pour chacune et appuyez sur **Afficher la configuration du téléphone** pour chaque personne et saisissez le serveur et le sujet privé affichés dans l'application gratuite ntfy sur le propre téléphone de cette personne. Par sécurité, le code de la seconde personne n'est affiché qu'une fois, juste après l'enregistrement : s'il faut reconfigurer son téléphone, appuyez sur **Créer un nouveau code** en sa présence. Il doit s'agir de deux personnes différentes. Renseignez l'**Adresse que les téléphones utilisent
pour joindre le service d'alertes**, puis appuyez sur **Démarrer le service d'alertes**. Il s'arrête à la fermeture
de l'application ou quand vous appuyez sur **Arrêter le service d'alertes** ; l'application ne le démarre jamais
d'elle-même.

![Alertes et seconde personne](../../../tools/axoltek/tutorial/img/fr/defence-alert-setup.png)

**Confinement réel.** Axoltek peut effectuer un petit ensemble fixe d'étapes de confinement dans vos propres systèmes, par
exemple désactiver un compte ou bloquer une adresse pendant une durée fixée. Préparez cela dans le même onglet :

1. Dans **Connecteurs de défense et coffre**, appuyez sur **Ajouter un connecteur**, remplissez le formulaire et appuyez sur **Enregistrer le connecteur**. Les secrets sont
   conservés chiffrés sur cet ordinateur et ne sont plus jamais affichés. **Tester la connexion** fait une seule vérification en lecture seule.
2. Dans **Ce que la défense active peut faire (périmètre)**, choisissez les types d'action et les adresses autorisés et appuyez sur **Enregistrer les autorisations du périmètre**.
3. Dans **Personnes approbatrices et leurs appareils**, appuyez sur **Enregistrer un appareil** pour chaque personne approbatrice. Le lien d'enregistrement va seulement à l'application du téléphone de cette personne ; cet ordinateur n'affiche qu'un code d'appairage à 6 chiffres. Sur son propre téléphone, la personne ouvre le lien, saisit le code d'appairage et son nom complet, puis ajoute la clé à une application d'authentification. Personne ne peut le faire pour quelqu'un d'autre depuis cet ordinateur. Gardez secret le code de configuration du canal d'alerte de chaque personne approbatrice : qui l'a pourrait aussi enregistrer le premier téléphone de cette personne.
4. Dans **Mode réel**, saisissez votre nom complet et LIVE, puis appuyez sur **Activer le mode réel**. Le changement est enregistré.
   **Désactiver le mode réel** agit tout de suite. Jusque-là, chaque plan produit seulement un rapport de simulation et ne change rien.

![Connecteurs de défense et coffre](../../../tools/axoltek/tutorial/img/fr/defence-connectors.png)

![Personnes approbatrices et leurs appareils](../../../tools/axoltek/tutorial/img/fr/defence-approver-devices.png)

![Mode réel](../../../tools/axoltek/tutorial/img/fr/defence-live-mode.png)

Quand une alerte correspond à un scénario fixe, un **Plan de confinement** apparaît, nommé d'après le type d'alerte. Les deux personnes approbatrices rejoignent la **Cellule de crise** avec le code de leur propre téléphone. La première appuie sur **Approuver avec le code de mon appareil** sur cet ordinateur ; puis **Envoyer le lien téléphone au deuxième approbateur** envoie un lien à usage unique sur le propre téléphone de la deuxième personne, qui y lit le plan et confirme avec son propre code. Une fois que deux personnes différentes ont approuvé sur deux téléphones différents, appuyez sur **Exécuter le plan approuvé**. **Ce qui s'est passé** montre chaque étape et sa vérification, et **Préparer l'annulation** crée un nouveau plan qui demande de nouveau deux approbations. L'IA n'approuve jamais et n'exécute jamais une étape.

![Cellule de crise](../../../tools/axoltek/tutorial/img/fr/defence-war-room.png)

![Ce qui s'est passé](../../../tools/axoltek/tutorial/img/fr/defence-timeline.png)

**Deux choses s'appellent « salle de crise ».** La carte **Cellule de crise** sous **Plan de confinement**
(plus haut) est la réunion elle-même : les deux personnes approbatrices la rejoignent avec le code de leur propre
téléphone et, tant qu'elle est ouverte, un plan peut s'exécuter. La carte **Cellule de crise** plus bas dans la
**Console de défense** est la **salle de crise en direct** : l'écran partagé d'un incident, où vous lisez les cartes,
échangez et décidez. Vous utilisez les deux : rejoindre la réunion, puis décider dans la salle de crise en direct.

**Trois boutons envoient quelque chose à un téléphone, et chacun a un seul rôle.**

* **Enregistrer un appareil** (Personnes approbatrices et leurs appareils) envoie une fois le lien d'enregistrement d'une personne, pour
  associer son téléphone.
* **Inviter la deuxième personne approbatrice par téléphone** / **Envoyer le lien téléphone au deuxième approbateur** (la réunion et le plan) invitent la deuxième personne à
  rejoindre et à confirmer ce plan.
* **Envoyer le lien de la cellule de crise vers un téléphone** (salle de crise en direct) permet à la deuxième personne de voir et d'utiliser la
  salle de crise en direct sur son téléphone ou sa tablette. Il ne fonctionne que sur son propre téléphone enregistré,
  seulement sur le même réseau, et cesse de fonctionner quand la salle est fermée.

**Utiliser la salle de crise en direct.**

1. Ouvrez l'onglet **Console de défense**. Dans **Cellule de crise**, laissez **Ouverts** sélectionné et
   saisissez votre nom complet.
2. Appuyez sur l'incident. Le volet s'ouvre avec toutes les cartes de cet incident.
3. Lisez la carte depuis le haut. La ligne de l'horloge compte les minutes **depuis** la première alerte et rappelle
   que les attaquants avancent souvent en 29 minutes environ. C'est un rappel, pas une minuterie : rien ne se passe
   tout seul quand ce temps est écoulé. Une deuxième ligne indique combien de temps la réunion reste ouverte sans
   activité.
4. Lisez **Ce qui se passe**, **En termes de tous les jours**, **Ce que fait Approuver**,
   **Risque si nous agissons maintenant**, **Risque si nous attendons** et **Peut-on annuler ?**.
5. Pour faire venir la deuxième personne approbatrice, choisissez-la sous **Envoyer le lien de la cellule de crise vers un téléphone** et appuyez
   sur le bouton.
6. Chaque personne appuie sur **Approuver** ou **Refuser** sur son propre appareil, avec le code de sa
   propre application d'authentification. Après le premier **Approuver**, la carte indique qu'une deuxième personne
   est attendue et les autres personnes approbatrices reçoivent un court avis (sans lien ni détail). Rien ne s'exécute
   tant qu'une deuxième personne différente, sur un deuxième appareil différent, n'a pas approuvé.
   **Refuser** arrête le plan et ne change rien.
7. Quand tout est terminé, saisissez votre nom complet, cochez la case et appuyez sur **Fermer la cellule de crise**. Les liens
   de téléphone cessent de fonctionner ; l'enregistrement est conservé.

![Cellule de crise : une carte en langage simple](../../../tools/axoltek/tutorial/img/fr/warroom-card.png)

![La ligne d'horloge en haut de la carte](../../../tools/axoltek/tutorial/img/fr/warroom-countdown.png)

![En termes de tous les jours](../../../tools/axoltek/tutorial/img/fr/warroom-analogy.png)

![Cellule de crise à la largeur d'un téléphone](../../../tools/axoltek/tutorial/img/fr/warroom-phone.png)

**Les types de cartes.**

* **Une étape de protection est proposée** : une carte avec **Approuver** et **Refuser**. Elle demande deux personnes.
* **À vérifier par une personne** (conseil) : une vérification a trouvé quelque chose qu'aucune étape automatique ne doit
  toucher, par exemple une passerelle réseau devenue muette. La carte affiche **Ce qui se passe maintenant**
  et ce qu'il faut regarder ; il n'y a rien à approuver.
* **À l'affût d'un second signe** : une seule source l'a vu pour l'instant. Axoltek continue de surveiller et ne propose une
  étape que lorsqu'une deuxième source indépendante concorde.
* **Reformulé par l'IA locale** : l'assistant d'IA a reformulé la carte avec des mots plus simples. Les faits, les étapes
  et les cibles sont les mêmes que dans la carte d'origine ; **Qu'a vu l'IA ?** montre exactement ce que l'IA a
  reçu.
* « L'historique de la cellule de crise a été modifié en dehors d'Axoltek. Les mises à jour sont arrêtées. Les approbations restent vérifiées séparément. » L'enregistrement de cet incident ne correspond plus à son sceau (comme un sceau
  déchiré sur une enveloppe). Fermez la salle de crise et demandez à la personne qui s'occupe de cet ordinateur de
  vérifier ce qui a changé.

**Vérifications d'alerte.** La carte **Vérifications d'alerte** présente neuf vérifications sous des noms simples, par
exemple « Connexion copiée utilisée deux fois » ou « Outils de prise en main à distance non approuvés », et le nombre de constats de chacune au cours des
dernières 24 heures. Appuyez sur **Vérifier maintenant** après avoir importé des journaux. Sous
**Sensibilité**, vous pouvez modifier les seuils, cocher les outils de prise de contrôle à distance que
votre équipe utilise vraiment (ils ne sont pas signalés), choisir quand les anciens secrets de connexion sont signalés
et importer votre propre liste de pilotes à risque. Saisissez votre nom complet, confirmez et appuyez sur
**Enregistrer les réglages des vérifications**. Les vérifications cherchent des schémas connus dans les journaux que vous leur avez fournis :
elles peuvent manquer des attaques et donner de fausses alertes, comme un détecteur de fumée qui ne sent pas tous les
feux et sonne parfois pour un toast.

**Contrôle de sécurité d'Axoltek.** Axoltek peut lui-même être une cible, comme la serrure d'un coffre-fort. La carte
**Contrôle de sécurité d'Axoltek** regarde comment Axoltek est installé sur cet ordinateur : à qui répondent le panneau de
contrôle et le serveur de modèles, le coffre des secrets de connexion, l'âge des secrets enregistrés et la présence de
deux personnes approbatrices et d'une suppléance prêtes. Chaque ligne affiche **Bon** (OK),
**À vérifier**, **Problème** ou **Non vérifié**, avec ce qu'il
faut faire. Appuyez sur **Vérifier de nouveau** après une modification.

**Assistant IA.** La carte **Assistant IA** indique quel modèle local convient à cet ordinateur (par exemple
« un ordinateur courant (petits modèles d'IA) ») et à votre politique d'IA, et pourquoi. Cochez **Utiliser l'assistant IA dans la cellule de crise**, choisissez
**Reformuler les cartes en termes plus simples** et **Répondre aux questions**, saisissez votre nom complet et appuyez sur **Enregistrer les réglages de l'assistant IA**.
L'assistant d'IA fonctionne sur cet ordinateur, explique et répond, et n'approuve ni n'exécute jamais rien. Une réponse
peut être fausse : elle est signalée et c'est vous qui décidez. Si une réponse contient un lien, une adresse
électronique, une demande de code ou de mot de passe ou un texte qui ressemble à une consigne, Axoltek affiche à la
place les faits bruts. Sans modèle installé, les cartes gardent leur texte intégré.

![Assistant IA](../../../tools/axoltek/tutorial/img/fr/warroom-ai-helper.png)

**Si quelque chose ne fonctionne pas.**

* *Le lien du téléphone ne s'ouvre pas* : le téléphone doit être sur le même réseau et être le téléphone enregistré
  de cette personne. Les liens cessent aussi de fonctionner à la fermeture de la salle, au retrait de la personne ou à
  leur expiration. Envoyez un nouveau lien.
* *Approuver est refusé* : le code de l'application d'authentification est peut-être ancien (attendez le suivant),
  ou vous êtes la même personne ou utilisez le même appareil que pour la première approbation. Une deuxième personne
  différente, sur un autre appareil, doit approuver.
* *La carte affiche longtemps « À l'affût d'un second signe »* : une seule source l'a vu. Importez d'autres journaux ou
  attendez une deuxième alerte ; si vous êtes sûr, vous pouvez aussi agir vous-même en dehors d'Axoltek.
* *L'assistant d'IA indique qu'aucun modèle n'est disponible* : installez le modèle proposé depuis la carte
  **Assistant IA**, ou continuez sans lui ; tout fonctionne avec le texte intégré.
* *La vérification de sécurité affiche un problème* : suivez la ligne en dessous, puis appuyez sur
  **Vérifier de nouveau**.

**Importer des journaux.** Dans **Importer des journaux**, choisissez un fichier journal exporté d'un pare-feu,
d'un serveur web, de Windows ou d'un service cloud, gardez **Détecter automatiquement** ou choisissez son type, puis
appuyez sur **Importer**. Les fichiers jusqu'à 64 Mo sont lus uniquement par les lecteurs fixes d'Axoltek : rien de
leur contenu n'est exécuté ni transmis à une IA comme consigne, et un fichier qui n'est pas un journal reconnu est
refusé. Le mode surveillance et la prochaine exécution examinent ce qui a été importé.

![Importer des journaux](../../../tools/axoltek/tutorial/img/fr/defence-log-import.png)

**Clé du catalogue de corrections.** Avant qu'Axoltek lance une correction sur cet ordinateur, vous, le
propriétaire, créez votre propre clé et signez la liste des corrections qu'il peut utiliser. D'ici là, la carte **Clé
du catalogue de corrections** indique qu'elle attend votre cérémonie de clé, et les corrections restent des plans, des
exports et des tickets. Cliquez sur **Étape 1 : lire la liste des corrections** et lisez chaque correction avec sa
commande, sa vérification avant et après et son étape d'annulation. Saisissez ensuite votre nom complet, tapez deux
fois une phrase secrète d'au moins 12 caractères, cochez que vous avez lu la liste et cliquez sur **Créer la clé et
signer la liste**. La carte affiche alors l'empreinte de votre clé. Conservez la phrase secrète en lieu sûr, par
exemple dans un gestionnaire de mots de passe : Axoltek ne l'enregistre pas. Si la liste change plus tard, relisez-la
et signez-la de nouveau. **Retirer la clé** arrête aussitôt toute correction.

![La carte Clé du catalogue de corrections](../../../tools/axoltek/tutorial/img/fr/defence-ceremony.png)

**Corrections exécutées.** Une correction de votre liste signée ne s'exécute que sur cet ordinateur, seulement
après accord dans **Attend votre accord** et seulement quand vous cliquez sur **Faire maintenant les étapes
approuvées**. **Corrections exécutées** affiche ensuite la vérification avant, la correction, la vérification après et,
en cas de problème, l'annulation, chacune avec son résultat, la personne qui a donné son accord et si la nouvelle
vérification a trouvé le problème corrigé. **Annuler cette correction** n'annule rien par lui-même : il crée une
nouvelle carte qui doit être approuvée comme la correction elle-même.

![Corrections exécutées](../../../tools/axoltek/tutorial/img/fr/defence-exec.png)

**Projets de réponse.** Quand deux alertes distinctes visent le même appareil, Axoltek prépare un dossier de
réponse pour les personnes qui le gèrent : un guide de confinement, un dossier pour les enquêteurs et les délais pour
signaler une violation. Il n'est remis que lorsque deux personnes différentes l'approuvent dans **Attend votre
accord**. Axoltek ne coupe jamais un appareil du réseau de lui-même.

![Projets de réponse](../../../tools/axoltek/tutorial/img/fr/defence-response.png)

**Leurres.** Axoltek peut proposer des leurres, par exemple un faux fichier ou un faux compte, près des chemins
qu'un attaquant prendrait le plus probablement. Un leurre n'est remis qu'après l'accord de deux personnes, et c'est
une personne qui le place : cliquez sur **Je l'ai placé** une fois que c'est fait. Chaque leurre a une date de fin, et
**Retirer** l'enlève de la liste.

![Leurres](../../../tools/axoltek/tutorial/img/fr/defence-decoys.png)

**Prouver que les détections se déclenchent.** **Lancer les attaques d'exemple** fait passer quelques attaques
inventées par les règles de détection d'Axoltek dans l'application et montre, pour chaque étape d'attaque, celles qui
ont été détectées, détectées en partie ou manquées. Rien n'est envoyé sur le réseau.

![Prouver que les détections se déclenchent](../../../tools/axoltek/tutorial/img/fr/defence-replay.png)

**Boîte de sécurité pour scripts.** L'aide de l'IA est désactivée par défaut. Si vous l'activez, les scripts que
l'IA écrit pour vérifier quelque chose ne s'exécutent que pendant que vous utilisez l'application. Dans cette version,
Axoltek ne peut pas enfermer les scripts écrits par l'IA dans une boîte imposée par le système d'exploitation : ils ne
s'exécutent donc toujours que pendant que vous utilisez l'application. **Vérifier la boîte de sécurité** montre
lesquelles de ces limites cet ordinateur peut imposer ; aujourd'hui la réponse est « Non disponible ici », et rien
n'est modifié sur cet ordinateur. **Autoriser les scripts de vérification de l'IA en mon absence** ne peut être coché
qu'après une vérification réussie ; dans cette version, cette option reste donc désactivée.

![Boîte de sécurité pour scripts](../../../tools/axoltek/tutorial/img/fr/defence-sandbox.png)

Le rapport montre aussi la boucle fermée : ce qui a été trouvé, approuvé, fait, vérifié de nouveau et ce qui reste
ouvert, les dossiers de réponse, les leurres, les attaques d'exemple détectées et l'état de ces protections. Chaque
version du rapport ne montre que des chiffres, sans nom ni adresse d'appareil.

Le rapport montre aussi les prochains mouvements probables d'un attaquant (sous forme de prévisions), la
couverture de chaque phase d'attaque, la rapidité de la réponse de la défense et ce que la surveillance a remarqué.
Les versions pour la direction, l'assureur et le régulateur ne nomment que les étapes d'attaque de chaque chemin,
sans noms ni adresses d'appareils.

**Confinement en direct : ce qui vous attend et ses limites.** Un plan de confinement n'apparaît que lorsque deux détecteurs différents de la liste des détecteurs du périmètre envoient, en 24 heures, des alertes signées du même type connu concernant le même compte, la même adresse ou le même appareil, ou lorsqu'un passage de surveillance de la défense adaptative trouve deux signaux indépendants. Une personne approuve sur cet ordinateur avec le code de son propre téléphone enregistré. Le plan affiche ensuite "En attente de la deuxième personne qui approuve" jusqu'à ce qu'une deuxième personne, différente, approuve sur son propre téléphone sur le même réseau. Après cinq codes erronés, les codes de cette personne sont suspendus pendant 15 minutes ; après dix, seul un code correct sur le propre téléphone de cette personne les débloque. Retirer un nom de connexion d'une personne qui approuve demande d'abord une confirmation, et le nom retiré compte encore pendant 30 jours. L'expiration et le retrait des blocages ainsi que la surveillance des contre-mesures ne fonctionnent que tant que le service d'alertes tourne sur cet ordinateur. Le coffre qui garde les secrets des connecteurs ne fonctionne que sous Windows. Si l'isolement d'un appareil n'est pas confirmé à temps, rien n'est annulé de lui-même et un nouveau plan avec la solution de repli réseau peut être approuvé.

Limites à connaître : deux personnes qui approuvent et s'entendent peuvent tout approuver dans le périmètre ; quelqu'un qui tient le téléphone déverrouillé d'une personne qui approuve peut approuver à sa place ; une étape déjà envoyée à un service distant s'y termine même après STOP ; les modifications du dossier de mission par le même utilisateur Windows sont détectées, pas empêchées ; et la surveillance ne voit que ce que chaque connecteur a le droit de lire.

<!-- section: reports -->
## Étape 5 : ouvrir vos rapports

Une fois l'exécution terminée, ouvrez la carte **04 · Livrables & hub exécutif**. Commencez par le
**Tableau de bord HTML interactif** et le **Plan de remédiation (Tier 1 & 2)**. La page
[Lire vos rapports](reports.md) explique chaque rapport.

![La carte Livrables après une exécution](../../../tools/axoltek/tutorial/img/fr/deliverables-card.png)

<!-- section: patch -->
## Vérifier les mises à jour de cet ordinateur

La carte **État des mises à jour et correctifs** vérifie si l'ordinateur que vous utilisez est à jour. Appuyez sur
**Vérifier l'état de mes correctifs maintenant**. Elle se contente de lire ; rien n'est installé ni modifié. Tout ce qui n'est
pas à jour est ajouté à votre rapport.

<!-- section: run-again -->
## Corriger, puis vérifier à nouveau

1. Ouvrez le **Plan de remédiation**. Il présente les corrections par ordre de priorité, avec des étapes en
   langage simple.
2. Effectuez les corrections, ou demandez à votre prestataire informatique de les effectuer.
3. Appuyez de nouveau sur **Lancer l'évaluation de sécurité**.
4. Ouvrez **Comparaison de référence & validation**. Vous y verrez comment comparer la nouvelle exécution avec la
   précédente.

<!-- section: stop -->
## Quand vous avez terminé

Fermez l'onglet du navigateur. Vos résultats restent dans le dossier de la mission sur votre
ordinateur jusqu'à ce que vous les supprimiez. Gardez ce dossier privé : il décrit votre réseau.
