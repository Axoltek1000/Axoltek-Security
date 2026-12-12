<!-- translation: lang=fr source=docs/user/en/auditor-evidence-pack.md source-sha256=11594c482f8e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Le dossier de preuves pour l'auditeur

[Retour au sommaire du guide](index.md)

*Les captures d'écran sont en cours d'ajout. En attendant, les images de cette page peuvent ne pas s'afficher.*

<!-- section: what-it-is -->
## De quoi s'agit-il

Le dossier de preuves pour l'auditeur est un fichier zip unique que vous pouvez remettre à un
auditeur, à un client ou à un assureur. Il contient :

- le périmètre et l'enregistrement de l'autorisation écrite ;
- la façon dont les contrôles ont été effectués, et leurs limites ;
- les constats, mis en correspondance avec les référentiels que vous avez choisis ;
- des fiches de préparation à compléter par vos soins ;
- une empreinte (SHA-256) de chaque fichier de preuve, afin que toute modification ultérieure puisse
  être détectée.

Le dossier permet de détecter les altérations (tamper-evident) : les modifications peuvent être
détectées, mais le dossier ne peut pas les empêcher. Ce n'est ni une opinion d'audit, ni une
certification, ni une déclaration d'applicabilité (Statement of Applicability).

<!-- section: before-you-build -->
## Avant de le générer

1. Lancez une évaluation, afin qu'il y ait un rapport à empaqueter.
2. Choisissez les référentiels qui intéressent votre auditeur dans **Référentiels dans le rapport**. Voir
   [Référentiels dans le rapport](compliance-frameworks.md).
3. Si vous avez utilisé des contrôles authentifiés, assurez-vous que l'enregistrement de
   l'autorisation écrite est complet.

<!-- section: build -->
## Générer le dossier

1. Ouvrez la carte **04 · Livrables & hub exécutif** et repérez **Dossier de preuves pour l'auditeur**.
2. Choisissez la **Langue du dossier**.
3. Décidez si vous cochez **Inclure les fichiers de preuves** (voir la section suivante). Cette option est
   désactivée par défaut.
4. Facultatif : cochez **Signer le dossier avec ma clé d'opérateur**. Si votre clé a une phrase secrète, saisissez-la dans
   **Phrase secrète de la clé de signature (uniquement si votre clé en a une)**.
5. Appuyez sur **Générer le dossier de preuves pour l'auditeur**. La génération peut prendre une minute.
6. Lorsque le dossier est prêt, la page affiche son nom de fichier, le nombre de fichiers et son
   empreinte SHA-256. Appuyez sur **Télécharger le dossier**.

Le dossier est aussi enregistré dans le dossier `report` de la mission, sous le nom
`auditor-evidence-pack.zip`.

![Les options du dossier de preuves pour l'auditeur dans la carte Livrables](../../../tools/axoltek/tutorial/img/fr/auditor-pack.png)

<!-- section: evidence-files -->
## Fichiers de preuve et données personnelles

Les fichiers de preuve bruts peuvent contenir des données personnelles : noms, adresses et noms de
comptes. Laissez **Inclure les fichiers de preuves** décoché, sauf si votre auditeur en a besoin et que vous
êtes autorisé à les partager. Si vous cochez cette case, la page vous demande de confirmer.

Sans les fichiers de preuve, le dossier présente tout de même chaque fichier avec son empreinte et
le résultat du contrôle d'intégrité : l'auditeur peut ainsi voir que les preuves existent et
qu'elles n'ont pas été modifiées.

<!-- section: inside -->
## Contenu du dossier

| Partie | À quoi elle sert |
|---|---|
| `README` | Ce que le dossier est et n'est pas, et quelle langue fait foi. |
| `00-pack-manifest.json` | Chaque fichier du dossier avec son empreinte SHA-256. |
| `01-scope-and-authorization` | Le périmètre et l'enregistrement de l'autorisation écrite. |
| `02-methodology` | La façon dont les contrôles ont été effectués et les sources de données utilisées. |
| `03-limitations.md` | Ce que l'évaluation n'a pas pu voir. |
| `04-control-evidence-matrix` | Chaque mesure de sécurité, son état, et les constats et preuves qui la sous-tendent. |
| `05-readiness` | Fiches de préparation par référentiel, avec des colonnes vides à compléter par vos soins. |
| `06-findings.csv` | Tous les constats, dans un tableur. |
| `07-evidence-verification.json` | Le résultat de la nouvelle vérification de chaque fichier de preuve. |
| `08-chain-of-custody` | Qui a généré le dossier et quand, et un tableau pour consigner chaque remise. |
| `09-attributions-and-notices.md` | Sources, licences et attributions. |

Les fiches de préparation ressemblent à une déclaration d'applicabilité, mais n'en sont pas une.
Savoir si une mesure de sécurité s'applique, pourquoi, et comment elle est mise en œuvre relève des
décisions de votre organisation.

<!-- section: signing -->
## Signature

La signature ajoute une signature numérique réalisée avec votre clé d'opérateur. Toute personne
disposant de votre clé publique peut alors vérifier que le dossier provient bien de vous et qu'il
n'a pas été modifié. Sans signature, l'empreinte SHA-256 affichée après la génération permet tout de
même à vous et à votre auditeur de comparer les copies.

<!-- section: hand-over -->
## Remettre le dossier

1. Envoyez l'empreinte affichée après la génération à votre auditeur par un autre canal que le
   dossier, par exemple par téléphone ou dans un message distinct.
2. Envoyez le dossier par un canal sécurisé. Il décrit les faiblesses de votre réseau.
3. Remplissez une ligne du tableau des remises dans l'enregistrement de la chaîne de traçabilité
   chaque fois que le dossier change de mains.

<!-- section: limits -->
## Limites

- Le dossier montre ce qu'Axoltek a contrôlé, aux dates du contrôle. Il ne montre rien de ce qui
  n'a pas été contrôlé.
- Les titres et les noms de colonnes suivent la langue choisie. Les numéros des mesures de sécurité,
  les attributions et la mention de licence restent en anglais. C'est la version anglaise qui fait
  foi.
- Les cellules des tableurs sont protégées contre les formules, afin que les fichiers s'ouvrent sans
  danger dans Excel et dans les programmes similaires.
