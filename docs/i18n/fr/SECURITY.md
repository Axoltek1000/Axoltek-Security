<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> **Traduction assistée par machine.** Ce résumé est fourni pour votre confort. Le
> [`SECURITY.md`](../../../SECURITY.md) anglais fait foi. Vous repérez une erreur ? Les corrections de locuteurs
> natifs sont les bienvenues : [comment proposer une correction](../TRANSLATING.md).

# Signaler une vulnérabilité (résumé)

Ceci est un **résumé**, pas une traduction complète. Le texte qui fait foi est
[`SECURITY.md`](../../../SECURITY.md) (anglais).

Si vous trouvez un problème de sécurité dans Axoltek (par exemple un contournement du contrôle de périmètre, une
faiblesse d'authentification dans l'interface graphique locale ou le service d'alertes, un moyen d'exécuter des
actions non autorisées, ou un contournement d'une validation de niveau 2 ou 3), merci de le signaler **en privé**,
jamais dans une issue publique.

## Comment signaler

- **De préférence :** le signalement privé de vulnérabilités de GitHub sur ce dépôt
  (onglet « Security » > « Report a vulnerability »).
- **E-mail :** `security@axoltek.net`.
- Indiquez le fichier concerné, la version ou le commit, les étapes pour reproduire et l'impact. Si vous le
  pouvez, proposez un correctif.
- N'incluez **pas** de données réelles de mission, d'identifiants ni de détails permettant d'identifier un
  client ; décrivez le problème avec des exemples fictifs ou masqués.
- Un fichier de contact lisible par machine, au format RFC 9116, se trouve dans
  [`docs/security.txt`](../../security.txt).

## Et ensuite (objectifs, pas garanties)

| Étape | Objectif |
|---|---|
| Accusé de réception de votre signalement | sous 5 jours ouvrés |
| Tri et gravité (CVSS v3.1) | sous 10 jours ouvrés |
| Correctif ou mesure d'atténuation publié | sous 90 jours, ou à une date convenue avec vous |
| Avis public | à la publication du correctif, via un GitHub Security Advisory (GHSA) ; un CVE est demandé via le CNA de GitHub lorsque le problème le justifie |

Si nous risquons de manquer un objectif, nous vous le dirons. Nous citons les
personnes ayant fait le signalement dans l'avis, sauf si vous nous demandez de ne pas le faire.

Seule la dernière version sur la branche par défaut reçoit des correctifs de sécurité. Le firmware de l'appareil
ne fait pas partie de ce dépôt et n'est pas couvert par cette politique.

## Sphère de sécurité (safe harbour)

Nous n'engagerons ni ne soutiendrons aucune action en justice contre vous pour une recherche de sécurité menée
de bonne foi qui :

- est effectuée sur **votre propre installation** d'Axoltek (votre propre ordinateur, laboratoire ou appareil) ;
- respecte cette politique et nous laisse un délai raisonnable pour corriger le problème avant toute divulgation ;
- évite les atteintes à la vie privée, la destruction de données et l'interruption de service.

Les conditions exactes et leurs limites figurent dans [`SECURITY.md`](../../../SECURITY.md) (anglais), qui fait foi.

*Ce résumé ne constitue pas un avis juridique ; [`LICENSE`](../../../LICENSE) prévaut.*
