<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> **Traduction assistée par machine.** Ce résumé est fourni pour votre confort. Le
> [`CONTRIBUTING.md`](../../../CONTRIBUTING.md) anglais fait foi. Les conditions de licence, du CLA et de marque ne
> s'appliquent qu'en anglais. Vous repérez une erreur ? Les corrections de locuteurs natifs sont les bienvenues :
> [comment proposer une correction](../TRANSLATING.md).

# Contribuer à Axoltek (résumé)

Ceci est un **résumé**, pas une traduction complète. Avant de contribuer, lisez le texte qui fait foi :
[`CONTRIBUTING.md`](../../../CONTRIBUTING.md) (anglais).

## Comment les contributions sont acceptées

Le dépôt officiel est géré par les mainteneurs d'Axoltek. Les règles de décision figurent dans
[`GOVERNANCE.md`](../../../GOVERNANCE.md).

- **Les pull requests sont les bienvenues, et seuls les mainteneurs les fusionnent**, à leur discrétion. Ils
  peuvent refuser ou fermer toute pull request sans avoir à se justifier.
- **Parlez-en d'abord pour les gros changements.** Pour une nouvelle fonction, une nouvelle dépendance, une
  modification d'une validation de sécurité ou tout changement important, ouvrez une issue ou une discussion
  avant d'écrire le code. Les petites corrections, la documentation et les traductions peuvent passer directement
  par une pull request.
- **Pas de fusion automatique.** Chaque fusion est la décision d'un mainteneur, après examen et une CI au vert.
- **Pas d'automatisation sans surveillance.** Les pull requests automatisées ou générées par un bot sont fermées
  sans examen : synchronisations de miroir ou de fork, refactorisations de masse, bots de dépendances autres que
  la configuration Dependabot du projet, et agents d'IA qui ouvrent des pull requests sans surveillance. Un
  travail assisté par IA, relu par une personne et soumis sous son propre nom, est accepté.
- **Les mainteneurs peuvent réécrire.** Ils peuvent modifier, regrouper, scinder ou recommiter un travail
  accepté. Votre crédit est conservé par une ligne `Co-authored-by:`.
- **Forks.** Vous pouvez forker le dépôt sous l'Apache License 2.0 (voir [`LICENSE`](../../../LICENSE)). Si vous
  distribuez ou publiez une version modifiée, elle doit porter son propre nom et retirer ou remplacer les médias de
  marque ([`TRADEMARKS.md`](../../../TRADEMARKS.md)). Aucun fork, miroir
  ou synchronisation n'est une source officielle d'Axoltek. Les modifications d'un fork ne reviennent que par une pull
  request normale et relue.

## Licence de votre contribution : Apache-2.0, CLA léger et signature DCO

Axoltek est publié sous l'Apache License 2.0 (`Apache-2.0`, voir [`LICENSE`](../../../LICENSE)) : chacun peut l'utiliser,
le modifier et le partager, y compris à des fins commerciales. Avant de commencer, lisez
[`DISCLAIMER.md`](../../../DISCLAIMER.md) (état du projet et limites connues). Chaque contribution exige deux choses :

1. **Contributor License Agreement (CLA), version 2.0.** Lisez [`CLA.md`](../../../CLA.md) (anglais uniquement, seul
   texte qui engage) ; il est court. Vous conservez le droit d'auteur sur votre travail et accordez à Axoltek une
   licence étendue et permanente, y compris le droit de concéder des sous-licences et de publier la contribution sous
   d'autres conditions dans de futures versions. Ce qui a été publié sous Apache-2.0 reste disponible sous
   Apache-2.0. Acceptez-le en cochant la case du CLA dans le modèle de pull request. Sans acceptation du CLA, une
   contribution ne peut pas être fusionnée.
2. **Signature DCO (Developer Certificate of Origin).** Chaque commit doit porter une ligne `Signed-off-by:` :

   ```
   git commit -s -m "Fix scope guard edge case"
   ```

   Utilisez un nom et une adresse e-mail que vous acceptez de rendre publics.

## Règles de sécurité, en bref

Axoltek est un outil de sécurité : chaque contribution doit respecter les invariants de sécurité et passer les
tests automatisés. En particulier :

- l'IA ne peut jamais autoriser, approuver ni exécuter une action ;
- les validations humaines (y compris l'approbation à deux personnes) ne doivent jamais être contournées ;
- en cas de doute, le système refuse ;
- les textes ne surestiment jamais ce que fait Axoltek : il « met en correspondance », « soutient » et aide à la
  « préparation », mais ne déclare jamais qu'une cible a passé un audit ou satisfait une norme.

Le détail de toutes ces règles se trouve dans [`CONTRIBUTING.md`](../../../CONTRIBUTING.md) (anglais), qui fait foi.

*Ce résumé ne constitue pas un avis juridique ; [`LICENSE`](../../../LICENSE) prévaut.*
