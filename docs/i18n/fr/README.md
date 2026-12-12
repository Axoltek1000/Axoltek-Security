<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> **Traduction automatique.** Cette page est fournie pour votre confort et n'a pas encore été relue par des
> locuteurs natifs. La version anglaise du [README](../../../README.md) fait foi. Les conditions de licence, du CLA et de
> marque ne s'appliquent qu'en anglais. Vous repérez une erreur ? Les corrections sont les bienvenues :
> [comment proposer une correction](../TRANSLATING.md).

<p align="center">
  <a href="../../../README.md">English</a> ·
  <a href="../es/README.md">Español</a> ·
  <strong>Français</strong> ·
  <a href="../de/README.md">Deutsch</a> ·
  <a href="../it/README.md">Italiano</a> ·
  <a href="../pt/README.md">Português</a> ·
  <a href="../ja/README.md">日本語</a> ·
  <a href="../ko/README.md">한국어</a> ·
  <a href="../zh-Hans/README.md">简体中文</a> ·
  <a href="../zh-Hant/README.md">繁體中文</a>
</p>

<p align="center">
  <img src="../../assets/brand/hero-banner.webp" alt="L'emblème axolotl d'Axoltek brille au centre d'un bouclier protecteur, relié par des lignes de circuit à un serveur, un ordinateur portable, un routeur, un téléphone, une tablette et une enceinte connectée, tandis que des éclats rouges se brisent au bord du bouclier" width="100%">
</p>

# Axoltek

<p align="center">Le repérer. Le contenir, avec des personnes aux commandes. Annuler ce qui peut l'être.</p>

<p align="center">🌐 <a href="https://www.axoltek.net">www.axoltek.net</a></p>

Axoltek est une plateforme de sécurité locale pour les réseaux, les ordinateurs et les comptes cloud que vous
possédez ou que vous êtes autorisé à évaluer. Elle vérifie votre posture de sécurité, surveille les schémas
d'attaque connus et, quand quelque chose semble anormal, demande l'accord de deux personnes avant toute action à
fort impact. Elle fonctionne sur votre propre ordinateur, s'explique en langage simple et conserve un registre
de ce qui a été décidé et fait, conçu pour que les modifications soient détectables.

<p align="center">Local d'abord · Humain dans la boucle (HITL) · Approbation à deux personnes · 10 langues · Apache-2.0</p>

> [!IMPORTANT]
> **État du projet : édition communautaire en préversion.** Axoltek n'a pas encore été utilisé en production ni à
> des fins commerciales, et n'a pas encore fait l'objet d'un audit de sécurité indépendant ni d'un test d'intrusion.
> Essayez-le d'abord dans un laboratoire ou un autre environnement non critique, et utilisez-le en complément de vos
> outils de sécurité existants, pas à leur place. Les actions réelles restent en simulation tant que vous ne les
> activez pas, et en approuver une relève de votre décision. Avant de vous fier à Axoltek, lisez
> [`DISCLAIMER.md`](../../../DISCLAIMER.md) (en anglais), y compris ses [limites connues](../../../DISCLAIMER.md#known-limitations).

<p align="center">
  <a href="../../assets/brand/teaser.mp4"><img src="../../assets/brand/teaser-preview.webp" alt="Aperçu animé de la vidéo de présentation d'Axoltek. Sélectionnez-le pour ouvrir la vidéo de 10 secondes." width="720"></a>
  <br>
  <sub>Vidéo de présentation de 10 secondes (sans son)</sub>
</p>

## Voir un exemple de rapport

<p align="center">
  <a href="../../samples/axoltek-sample-posture-report.html"><img src="../../samples/sample-report-preview.webp" alt="Haut d'un exemple de rapport de sécurité Axoltek : chiffres clés, comme un score de risque de 81 sur 100 et le nombre de constats élevés et moyens, et un graphique en anneau des constats par gravité" width="720"></a>
</p>

Voici à quoi ressemble un rapport Axoltek terminé. Il a été produit à partir d'une organisation fictive : tous les noms, adresses et constats qu'il contient sont inventés. Il présente des chiffres clés et des graphiques pour la direction, une carte du monde des services exposés à Internet, la façon dont un attaquant pourrait enchaîner les problèmes, une feuille de route des corrections et tout le détail technique.

- [Ouvrir l'exemple de rapport (HTML)](../../samples/axoltek-sample-posture-report.html) (en anglais). GitHub affiche les fichiers HTML sous forme de code : téléchargez le fichier et ouvrez-le dans votre navigateur.
- [Télécharger l'exemple de rapport en PDF](../../samples/axoltek-sample-posture-report.pdf) (environ 2 Mo, en anglais).

---

## Pourquoi Axoltek

L'axolotl fait repousser ce qu'il perd. Axoltek repose sur la même idée : un problème est repéré, il n'est contenu
que si des personnes l'approuvent, et la plupart des changements peuvent être annulés ; la carte indique quand ce
n'est pas possible. Le logiciel surveille et s'occupe de la paperasse. Les personnes prennent les décisions.

Pour le détail de chaque fonction, commande et règle de sécurité, lisez le [guide complet](../../GUIDE.md) (en
anglais), [`QUICKSTART.md`](../../../QUICKSTART.md) (en anglais) et les guides d'utilisation de
[`docs/user/`](../../user/README.md).

## Fonctions clés

<p align="center">
  <img src="../../assets/brand/capabilities-grid.webp" alt="Neuf vignettes illustrées, chacune avec la mascotte axolotl : un cerveau d'IA lumineux dans un petit ordinateur en forme de maison ; deux mains tournant deux clés en même temps ; un téléphone, une enceinte connectée et une montre sous un dôme sur un réseau domestique ; un balayage radar qui trouve un point rouge sur une carte du réseau ; une menace enfermée dans un cube de verre ; l'axolotl qui régénère son bras ; une chaîne de blocs de verre scellés ; une main qui tend vers un coffre au trésor servant de leurre ; et des bulles de dialogue de toutes les couleurs" width="100%">
</p>

| | | |
|---|---|---|
| **1. Une IA locale adaptée à votre matériel.** L'application lit la mémoire et le matériel graphique de cet ordinateur et propose une taille de modèle ouvert qui convient, dans le respect de votre politique d'IA. | **2. Des personnes approuvent.** Les actions à fort impact exigent deux personnes différentes et nommées, chacune sur son propre appareil enregistré. | **3. Approuver depuis votre téléphone ou votre tablette.** Chaque approbateur enregistre son propre téléphone ou sa propre tablette grâce à un lien à usage unique envoyé sur son propre canal d'alerte. Les actions réelles exigent aussi un code de l'application d'authentification de ce téléphone. Le téléphone utilise son navigateur, une application d'authentification et une application d'alerte comme ntfy : aucune application Axoltek à installer. |
| **4. Détection en direct.** Neuf contrôles d'alerte (D1-D9) examinent les journaux importés et les alertes entrantes à la recherche de schémas d'attaque connus. | **5. Confinement.** Des plans construits par le code agissent via des connecteurs comme Microsoft Entra ID, Microsoft Defender, AWS IAM, Active Directory, OPNsense et les pare-feu des machines. Simulation par défaut. Pour l'instant, le mode réel nécessite Windows, où fonctionne le coffre à secrets des connecteurs. | **6. Annuler et restaurer.** Les étapes qui peuvent être annulées ont leur propre annulation, et la carte indique clairement quand une étape ne peut pas l'être. Chaque blocage a une heure de fin. Un retour en arrière est un nouveau plan que deux personnes approuvent. |
| **7. Registre à détection d'altération.** Les fils d'incident, les exécutions et les journaux d'audit sont chaînés par hachage et scellés sur cet ordinateur. Quand un enregistrement ne correspond plus à son sceau, la cellule de crise arrête les mises à jour et le signale. Cela détecte les modifications ; cela ne peut pas empêcher une personne disposant du même compte sur l'ordinateur de les faire. | **8. Leurres et pièges.** Axoltek suggère où un leurre repérerait tôt un intrus. Deux personnes l'approuvent et une personne le met en place. | **9. Langage simple, 10 langues.** Les cartes sont accompagnées d'une aide en mots simples. L'application, ses textes d'aide et l'habillage des rapports existent en 10 langues. |

## Comment fonctionne la cellule de crise

<p align="center">
  <img src="../../assets/brand/war-room-story.webp" alt="Quatre panneaux : l'axolotl repère une alerte rouge sur une carte du réseau affichée sur un écran de bureau ; une personne pèse trois choix représentés par un bouclier, un cadenas et une flèche d'annulation ; une seconde personne approuve sur une tablette depuis le canapé ; les deux personnes regardent la menace enfermée dans un hexagone, à côté d'une chaîne de blocs d'enregistrement scellés" width="100%">
</p>

1. **Signal.** Un contrôle d'alerte repère un schéma d'attaque connu dans les journaux ou les alertes qu'il a reçus.
   Il ne propose un confinement que si deux sources indépendantes concordent ; sinon, il surveille ou donne des
   conseils.
2. **Proposition.** Axoltek ouvre un incident et affiche une carte de décision en mots simples : ce qui se passe, ce
   que ferait l'approbation, le risque d'agir et celui d'attendre, et si l'action peut être annulée. Le plan est
   construit par le code à partir d'une table fixe. L'IA locale facultative peut reformuler la carte, mais elle ne
   choisit jamais l'action.
3. **Seconde approbation.** La première personne approuve sur son appareil. Rien ne s'exécute tant qu'une seconde
   personne, différente, n'a pas approuvé sur un second appareil, différent, comme son propre téléphone ou sa propre
   tablette enregistrés.
4. **Exécuter et vérifier.** Chaque étape est vérifiée avant et après son exécution. Si une étape échoue, sa propre
   annulation s'exécute une fois (si elle existe et peut s'exécuter seule sans risque) et la carte revient aux
   personnes. Tout est écrit dans le registre chaîné par hachage.

## Ce qu'il fait bien

- **Analyse de posture et rapports.** Découverte en lecture seule dans 12 domaines, du réseau et de l'identité au
  cloud et aux services d'IA, avec des niveaux plus stricts soumis à approbation humaine. Rapports en HTML (sombre
  ou clair), impression en PDF et Markdown.
- **Contrôles authentifiés.** Avec un compte que vous fournissez et une autorisation écrite enregistrée, il lit les
  logiciels installés, les mises à jour et les réglages des ordinateurs Windows (WinRM) et Linux (OpenSSH), sans
  rien modifier.
- **Correspondance des vulnérabilités hors ligne.** Téléchargez une fois les données de vulnérabilités (Microsoft,
  OSV.dev, endoflife.date), puis faites la correspondance sur votre propre ordinateur, pour qu'un résultat puisse
  indiquer Confirmé au lieu de Potentiel.
- **Remédiation guidée.** Des conseils de correction pour chaque résultat, un catalogue de commandes signé et des
  exports à relire avant exécution. Rien ne s'applique tout seul : exécuter un correctif reste sur le chemin
  approuvé par des personnes.
- **Correspondance avec les référentiels et dossiers de preuves.** Les résultats sont mis en correspondance avec
  des référentiels comme ISO/IEC 27001, SOC 2, PCI DSS, NIST CSF 2.0 et CIS Controls v8, et un dossier de preuves
  pour l'auditeur rassemble les éléments. Cela soutient votre travail de préparation ; ce n'est pas un audit.
- **Données prêtes pour le hors ligne.** Les catalogues de menaces et les données de vulnérabilités téléchargées
  continuent de fonctionner sans connexion à internet.
- **Interface graphique d'abord.** Après le démarrage, l'usage normal ne demande ni modification de fichiers, ni
  variables d'environnement, ni console.
- **Confidentialité.** Aucune télémétrie n'est envoyée au projet. L'IA dans le cloud est désactivée par défaut.

## Sécurité dès la conception

- **L'IA n'autorise jamais.** L'IA peut suggérer ou reformuler. Elle ne peut ni accorder un périmètre, ni
  approuver, ni exécuter quoi que ce soit.
- **Contrôles humains.** Les vérifications intrusives exigent l'approbation d'une personne nommée ; le niveau le
  plus strict et le confinement réel exigent deux personnes différentes.
- **Échec en mode fermé.** Un réglage ou un enregistrement manquant, illisible ou altéré signifie « non » : le mode
  réel revient à la simulation, et un enregistrement qui ne correspond plus à son sceau arrête les mises à jour de
  la cellule de crise.
- **Une seule action automatique, très limitée.** Seulement si vous l'activez : quand quelqu'un utilise un leurre
  enregistré, Axoltek peut désactiver ce leurre et bloquer brièvement l'adresse externe qui l'a utilisé. Toute
  autre action attend les personnes.
- **Aucune télémétrie.** Axoltek n'envoie rien au projet. En dehors des systèmes que vous analysez et des
  connecteurs que vous configurez, les données ne quittent votre ordinateur que par des canaux que vous activez :
  l'IA dans le cloud (désactivée par défaut), vos propres canaux d'alerte (par exemple ntfy) et les téléchargements
  de renseignement sur les menaces, de données de vulnérabilités et de modèles d'IA.
- **Politique de sécurité du contenu (CSP) stricte.** L'application et les rapports ne chargent aucun script,
  police ou CDN externe.
- **Arrêt d'urgence.** Un bouton interrompt une exécution et refuse les nouvelles jusqu'à ce qu'une personne le
  réinitialise.

Comment signaler une vulnérabilité : [`SECURITY.md`](SECURITY.md) (résumé en français) et
[`SECURITY.md`](../../../SECURITY.md) (version anglaise, qui fait foi).

## Démarrage rapide

N'utilisez Axoltek que sur des systèmes qui vous appartiennent ou que vous avez l'autorisation écrite d'évaluer.

Il vous faut Python 3.11 ou une version plus récente. Voir [`INSTALL.md`](../../../INSTALL.md) pour la
configuration initiale, à faire une seule fois.

**Windows :** double-cliquez sur `easy-gui.bat`.

**macOS / Linux :**

```bash
bash easy-gui.sh
```

L'application s'ouvre dans votre navigateur via un lien de connexion privé à usage unique. Tout le reste (périmètre,
approbateurs, fenêtre de test, approbations) se fait dans l'application. Les téléphones et les tablettes accèdent à
Axoltek à une adresse que vous configurez dans l'application. Par défaut, le service d'alerte n'écoute que sur cet
ordinateur ; lisez les [limites connues](../../../DISCLAIMER.md#known-limitations) avant de le rendre accessible depuis un téléphone.

L'analyse de posture et les rapports fonctionnent sous Windows, macOS et Linux. Pour l'instant, le confinement réel
nécessite Windows, car le coffre à secrets des connecteurs ne fonctionne que sous Windows.

- Installer et vérifier les outils : [`INSTALL.md`](../../../INSTALL.md)
- Votre première évaluation, pas à pas : [`QUICKSTART.md`](../../../QUICKSTART.md)
- Guides d'utilisation en langage simple : [`docs/user/`](../../user/README.md)
- Le guide complet (architecture, modèles de périmètre, modèle de sécurité, utilisation en console ; en anglais) : [`docs/GUIDE.md`](../../GUIDE.md)

## Conformité

Axoltek aide votre organisation à rassembler des preuves et à repérer les écarts en vue de votre propre audit. Il
met les résultats en correspondance avec les mesures des référentiels et regroupe les preuves pour un auditeur. Ce
n'est ni une opinion d'audit, ni une attestation, ni une certification, et son utilisation ne rend personne conforme
à une norme. La position honnête, référentiel par référentiel (en anglais) :
[`docs/COMPLIANCE-AND-CERTIFICATIONS.md`](../../COMPLIANCE-AND-CERTIFICATIONS.md).

## Licences en bref

Le code, la documentation et les données propres à Axoltek sont publiés sous
l'[Apache License 2.0](../../../LICENSE) (`Apache-2.0`).

| Sujet | Ce qui s'applique |
|---|---|
| Utiliser, modifier et partager le code | Autorisé pour tout usage, y compris commercial, gratuitement, sous l'[Apache License 2.0](../../../LICENSE) |
| Quand vous partagez des copies ou des versions modifiées | Joignez [`LICENSE`](../../../LICENSE), conservez les mentions de droit d'auteur, de brevets, de marques et d'attribution ainsi que le fichier [`NOTICE`](../../../NOTICE), et signalez les fichiers que vous avez modifiés |
| Le nom, le logo et la mascotte Axoltek | Réservés : ce sont des marques d'Axoltek, et tous les droits sur celles-ci sont réservés. L'Apache License n'accorde aucun droit de les utiliser (section 6), sauf pour décrire l'origine de l'œuvre et reproduire le fichier `NOTICE`. Voir [`TRADEMARKS.md`](../../../TRADEMARKS.md) |
| Médias de marque (bannière, illustrations, vidéo de présentation, fichiers du logo) | Réservés (tous droits réservés) : [`LICENSES/LicenseRef-Axoltek-Brand-Assets.txt`](../../../LICENSES/LicenseRef-Axoltek-Brand-Assets.txt). Vous pouvez les montrer sans modification dans une copie non modifiée de ce dépôt, ou dans des actualités, critiques, contenus pédagogiques ou travaux de recherche, et vous pouvez montrer et partager le logo tel qu'Axoltek non modifié l'affiche dans l'application et dans ses rapports. Pour tout autre usage, écrivez à `brand@axoltek.net` |
| Composants et données de tiers | Chacun conserve sa propre licence : [`THIRD-PARTY-NOTICES.md`](../../../THIRD-PARTY-NOTICES.md) |
| Micrologiciel de l'appareil portable Axoltek | Absent de ce dépôt et non couvert par l'Apache License 2.0 : il est propriétaire et non publié |

Axoltek est fourni « en l'état » (« AS IS »), sans garantie, conformément aux sections 7 et 8 de la licence ; voir
[`DISCLAIMER.md`](../../../DISCLAIMER.md). Pour toute question sur un usage en entreprise, le support ou un partenariat,
voir [`SUPPORT.md`](../../../SUPPORT.md) (`licensing@axoltek.net`).

*Ce résumé n'est pas un avis juridique ; le texte anglais de [`LICENSE`](../../../LICENSE) prévaut.*

## Contribuer

Les contributions sont les bienvenues, et le dépôt officiel est géré par les mainteneurs d'Axoltek.

- Seuls les mainteneurs fusionnent les pull requests, à leur discrétion ; ils peuvent refuser ou fermer n'importe
  quelle pull request.
- Ouvrez d'abord une issue pour une nouvelle fonction, une nouvelle dépendance, un changement d'un contrôle de
  sécurité ou tout autre changement important. Les petites corrections, la documentation et les traductions peuvent
  aller directement en pull request.
- Les contributions sont acceptées sous l'Apache License 2.0 et un
  [Contributor License Agreement](../../../CLA.md) (CLA, version 2.0) court et léger : vous conservez le droit d'auteur
  sur votre travail et accordez à Axoltek une licence étendue pour l'utiliser, y compris dans de futures versions.
  Acceptez-le en cochant la case du modèle de pull request. Chaque commit doit aussi porter une ligne DCO
  `Signed-off-by:`.
- Les pull requests automatisées ou sans supervision (synchronisations de miroirs, refactorisations par des bots,
  agents d'IA sans supervision) sont fermées sans examen. Les mises à jour Dependabot du projet lui-même sont la
  seule exception.
- Vous pouvez forker le dépôt sous l'Apache License 2.0. Si vous distribuez ou publiez une
  version modifiée, elle doit porter son propre nom et retirer ou remplacer les médias de marque. Aucun fork, miroir ou synchronisation n'est une source officielle d'Axoltek, et les modifications ne
  reviennent que par une pull request normale et relue.

Toute aide sur les [limites connues](../../../DISCLAIMER.md#known-limitations) est particulièrement bienvenue.

Lisez le résumé en français [`CONTRIBUTING.md`](CONTRIBUTING.md) et, en anglais,
[`CONTRIBUTING.md`](../../../CONTRIBUTING.md), [`GOVERNANCE.md`](../../../GOVERNANCE.md) et le
[`CODE_OF_CONDUCT.md`](../../../CODE_OF_CONDUCT.md). Questions et aide : [`SUPPORT.md`](../../../SUPPORT.md).

## Sécurité

Signalez les vulnérabilités en privé, via le signalement privé de vulnérabilités de GitHub ou à
`security@axoltek.net`, jamais dans une issue publique. Détails et délais de réponse : [`SECURITY.md`](SECURITY.md)
(résumé) et [`SECURITY.md`](../../../SECURITY.md) (anglais).

## Traductions

Le texte anglais fait foi. Les neuf autres langues sont des traductions automatiques qui n'ont pas encore été relues
par des locuteurs natifs ; les corrections sont les bienvenues. Seules les versions anglaises de
[`LICENSE`](../../../LICENSE), [`NOTICE`](../../../NOTICE), [`CLA.md`](../../../CLA.md), [`TRADEMARKS.md`](../../../TRADEMARKS.md),
[`DISCLAIMER.md`](../../../DISCLAIMER.md) et des textes de licence de [`LICENSES/`](../../../LICENSES/) font foi ; les résumés traduits sont fournis pour votre confort et, en cas de divergence, le texte anglais prévaut.
Comment aider : [`TRANSLATING.md`](../TRANSLATING.md).

## Marques

Axoltek(TM), le logo et la mascotte axolotl sont des marques non déposées d'Axoltek. L'Apache License 2.0 n'accorde
aucun droit sur les marques. Vous pouvez forker ce dépôt ; si vous distribuez une version modifiée, signalez les
fichiers modifiés, donnez-lui un nom différent qui ne prête pas à confusion, retirez ou remplacez les médias de marque
et conservez le fichier [`NOTICE`](../../../NOTICE). Les autres noms de produits sont des marques de leurs propriétaires,
cités uniquement pour indiquer avec quoi Axoltek fonctionne ; aucune affiliation ni approbation n'est sous-entendue.
Voir [`TRADEMARKS.md`](../../../TRADEMARKS.md).

---

<p align="center"><sub>© 2026 Axoltek (axoltek.net) et contributeurs · <a href="https://www.axoltek.net">www.axoltek.net</a> · Sous licence <a href="../../../LICENSE">Apache License 2.0</a>. Fourni « en l'état » (« AS IS »), sans garantie ; voir <a href="../../../DISCLAIMER.md">DISCLAIMER.md</a>. Rien ici ne constitue un avis juridique.</sub></p>
