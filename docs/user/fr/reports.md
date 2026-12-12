<!-- translation: lang=fr source=docs/user/en/reports.md source-sha256=8c11038bc3da status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Lire vos rapports

[Retour au sommaire du guide](index.md)

*Les captures d'écran sont en cours d'ajout. En attendant, les images de cette page peuvent ne pas s'afficher.*

<!-- section: where -->
## Où les trouver

Après une exécution, ouvrez la carte **04 · Livrables & hub exécutif**. La date du dernier rapport est
affichée en haut de la carte. Chaque bouton ouvre un rapport dans un nouvel onglet du navigateur.
Les fichiers se trouvent aussi dans le dossier `report` de la mission.

![La carte Livrables et ses boutons de rapport](../../../tools/axoltek/tutorial/img/fr/deliverables-card.png)

<!-- section: dashboard -->
## Tableau de bord HTML interactif

Commencez ici. Le tableau de bord propose une vue **Direction** pour les responsables et une
vue **Technique** pour le personnel informatique. Il montre :

- le niveau de maturité de votre sécurité, domaine par domaine, par rapport aux référentiels
  courants ;
- les constats les plus importants en premier, chacun sous la forme d'une carte indiquant sa
  gravité, ce qu'il signifie et comment le corriger ;
- un graphe d'attaque : comment un attaquant pourrait passer d'une faiblesse à la suivante.

<!-- section: technical -->
## Rapport technique Markdown

Le rapport écrit complet : chaque constat, la liste des appareils et des services trouvés, les
chemins d'attaque possibles et des règles de détection pour votre surveillance de sécurité. Il est
long. Remettez-le à la personne qui effectuera les corrections.

<!-- section: remediation -->
## Plan de remédiation

Le **Plan de remédiation (Tier 1 & 2)** présente les corrections par ordre de priorité. Chaque correction
est accompagnée d'étapes en langage simple. Certaines corrections proposent aussi une commande
assistée que vous vérifiez avant son exécution ; rien ne s'exécute sans votre approbation.

![Le plan de remédiation avec les corrections par ordre de priorité](../../../tools/axoltek/tutorial/img/fr/report-remediation.png)

<!-- section: badges -->
## Constats confirmés, probables et potentiels

Si vous avez utilisé des [contrôles authentifiés](credentialed-collection.md), les constats de
vulnérabilité portent un badge :

- **Confirmé (authentifié)** : Axoltek a lu les logiciels installés et un correctif manque.
  Corrigez ceux-ci en premier.
- **Probable (version authentifiée)** : Axoltek a lu la version installée, mais n'a pas pu en être
  certain.
- **Potentiel (bannière de version)** : une supposition faite depuis l'extérieur. Vérifiez-la, ou lancez
  un contrôle authentifié pour la confirmer.

Le résumé **Examiné de l'intérieur** vous indique combien d'ordinateurs ont été vérifiés, combien
il leur manque des mises à jour de sécurité, et combien d'avertissements antérieurs ont été écartés.

![Cartes de constats avec les badges confirmé et potentiel](../../../tools/axoltek/tutorial/img/fr/report-badges.png)

<!-- section: ruled-out -->
## Écartés par le contrôle authentifié

Cette partie du rapport présente les avertissements de l'analyse externe qu'un contrôle avec
connexion a démentis : l'éditeur les a déjà corrigés sur cet ordinateur. Pour chacun, elle indique
l'ordinateur, le numéro de vulnérabilité (CVE), ce que suggérait l'analyse externe, la version
installée, la version qui contient le correctif, ainsi que la source des données et sa date. Rien
n'est masqué ; les éléments sont seulement déplacés ici.

![Le tableau des avertissements écartés par un contrôle authentifié](../../../tools/axoltek/tutorial/img/fr/report-ruled-out.png)

<!-- section: frameworks -->
## Sections par référentiel

Si vous avez choisi des référentiels, le rapport contient une section pour chacun d'eux. Voir
[Référentiels dans le rapport](compliance-frameworks.md). N'oubliez pas : cette section montre le
lien entre les constats et chaque référentiel. Ce n'est pas une certification.

![Une section de référentiel dans le rapport](../../../tools/axoltek/tutorial/img/fr/report-framework.png)

<!-- section: audience -->
## Versions pour d'autres lecteurs

La carte **Défense contre les adversaires IA** contient **Versions du rapport par public**. Cochez les versions dont vous avez besoin et
appuyez sur **Générer les versions sélectionnées** :

- **Conseil d'administration** : un résumé d'une page ;
- **Régulateur / auditeur** : les faits que demande un auditeur ;
- **Assureur** : des réponses pour un questionnaire de cyberassurance ;
- **Administrateur informatique** : une liste de tâches pour le lundi matin.

Elles sont générées à partir du rapport existant : lancez donc d'abord une évaluation. Pour un
dossier complet destiné à un auditeur, voir
[Le dossier de preuves pour l'auditeur](auditor-evidence-pack.md).

![Les options des versions du rapport par public](../../../tools/axoltek/tutorial/img/fr/audience-versions.png)

<!-- section: language -->
## Langue du rapport

Le rapport utilise la langue sélectionnée en haut de la fenêtre au moment où vous avez lancé
l'exécution. Les titres, les libellés et les explications sont traduits. Les détails des constats
(titres, descriptions et étapes de correction) sont affichés en anglais, sauf pour certaines
vérifications standard qui disposent d'une traduction préparée, et le rapport l'indique près du
début. Le texte traduit l'est automatiquement : en cas de doute, c'est la formulation anglaise qui
fait foi. Pour obtenir le rapport dans une autre langue, choisissez cette langue et relancez
l'évaluation.

<!-- section: compare -->
## Comparer deux exécutions

Après avoir effectué des corrections, relancez l'évaluation et ouvrez **Comparaison de référence & validation**.
Vous y verrez comment comparer les deux exécutions : ce qui a été corrigé, ce qui est nouveau, et
quels ports ouverts ont changé.

<!-- section: sharing -->
## Partager les rapports en toute sécurité

- Les rapports décrivent les faiblesses de votre réseau. Ne les partagez qu'avec les personnes qui
  en ont besoin, par un canal sécurisé.
- Si vous avez utilisé un service d'IA dans le cloud, les constats ont été envoyés à l'entreprise
  concernée.
- Les résultats sont un instantané du jour de l'exécution. Ils ne constituent ni un avis juridique
  ni une certification.
