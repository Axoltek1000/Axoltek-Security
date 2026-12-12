<!-- translation: lang=fr source=docs/user/en/compliance-frameworks.md source-sha256=8cae0a8dfc37 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Référentiels dans le rapport

[Retour au sommaire du guide](index.md)

*Les captures d'écran sont en cours d'ajout. En attendant, les images de cette page peuvent ne pas s'afficher.*

<!-- section: what-it-is -->
## À quoi cela sert

De nombreuses organisations suivent un référentiel de sécurité ou de protection des données, comme
ISO 27001, SOC 2, PCI DSS ou une loi sur la protection des données. Un référentiel est une liste de
« mesures de sécurité » (contrôles) : des choses qu'une organisation devrait faire, comme maintenir
ses logiciels à jour.

Axoltek peut montrer le lien entre ses constats et les mesures de sécurité des référentiels que vous
choisissez. Par exemple, une mise à jour Windows manquante se rattache aux mesures relatives à la
gestion des vulnérabilités techniques. Cela vous aide à expliquer les résultats à un auditeur, à un
client ou à votre conseil d'administration.

<!-- section: not-certification -->
## Ce que cela ne signifie pas

Cette correspondance n'est **pas** une certification, un audit, une attestation ni un verdict de
conformité. Une analyse ne voit que des faits techniques. De nombreuses mesures de sécurité portent
sur des politiques, des formations, des contrats ou la sécurité physique, qu'une analyse ne peut pas
voir. Seul un auditeur accrédité peut certifier une organisation.

Dans Axoltek, les noms des mesures de sécurité sont de courtes descriptions rédigées avec nos
propres mots, à côté du numéro officiel de la mesure. Ce ne sont pas les textes officiels de la
norme. Pour lire le texte officiel, utilisez votre propre exemplaire de la norme.

<!-- section: choose -->
## Choisir les référentiels

1. Ouvrez la carte **04 · Livrables & hub exécutif**.
2. Repérez **Référentiels dans le rapport**. Sous **Référentiels à inclure**, cochez les référentiels dont vous avez
   besoin. Si vous avez choisi un profil d'organisation, certains référentiels sont déjà suggérés.
3. Appuyez sur **Enregistrer le choix des référentiels**. Le choix est enregistré dans le fichier de périmètre de la
   mission.
4. Lancez l'évaluation, ou générez de nouveau les rapports. Le rapport contient désormais une
   section pour chaque référentiel choisi.

Si la liste est vide, appuyez sur **Recharger la liste**.

![La liste des référentiels dans la carte Livrables](../../../tools/axoltek/tutorial/img/fr/frameworks-selector.png)

<!-- section: which -->
## Quels référentiels sont disponibles

La liste dans la fenêtre présente tous les référentiels connus de cette version. Elle comprend :

- **ISO/IEC 27001:2022** : les 93 mesures de l'annexe A, ainsi que des renvois vers les clauses de
  management 4 à 10 ;
- **SOC 2 Trust Services Criteria** : l'ensemble des 61 critères ;
- **PCI DSS v4.0.1** : les 12 exigences et leurs sous-exigences, pour les organisations qui
  acceptent les paiements par carte ;
- **les lois sur la protection des données** : par exemple le Privacy Act 2020 de Nouvelle-Zélande,
  le RGPD de l'UE et la loi mexicaine sur la protection des données (LFPDPPP) ;
- d'autres référentiels tels que le NIST Cybersecurity Framework 2.0, les CIS Controls et
  l'Essential Eight.

<!-- section: read-section -->
## Lire une section de référentiel

Chaque section de référentiel commence par **À lire d'abord**, qui explique les limites
de la correspondance. Ensuite, pour chaque mesure de sécurité, elle indique :

- le numéro de la mesure et notre courte description ;
- si l'analyse a trouvé des problèmes liés à cette mesure, et la gravité la plus élevée ;
- les constats et les contrôles qui sous-tendent ce résultat.

Seule une preuve directe issue d'un contrôle détermine l'état d'une mesure. Lorsque rien n'a été
contrôlé, le rapport l'indique au lieu de deviner.

<!-- section: outside-scan -->
## Mesures de sécurité hors du périmètre de l'analyse technique

La partie **Contrôles hors de l'analyse technique** présente les mesures qu'une analyse ne peut pas montrer,
comme la formation du personnel ou les contrats avec les fournisseurs. Votre organisation les
démontre au moyen de documents, d'enregistrements ou d'entretiens. Ce ne sont pas des
non-conformités ; elles nécessitent simplement d'autres preuves.

La partie **Points de cette liste de référence restant à vérifier** signale les références que nous devons encore confirmer par
rapport à la dernière version officielle, par exemple les modifications récentes d'une loi.

<!-- section: translations -->
## Langues

Les titres de section et les explications suivent la langue du rapport. Les numéros des mesures
restent inchangés. Dans cette version, nos courtes descriptions des mesures sont en anglais dans
toutes les langues ; des descriptions traduites sont prévues. En cas de divergence entre une
traduction et le texte anglais, c'est le texte anglais qui fait foi.
