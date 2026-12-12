<!-- translation: lang=fr source=plugins/purple-team/skills/phishing-and-social-engineering-readiness/SKILL.md source-sha256=4bca49188b2b status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Préparation à l'hameçonnage et à l'ingénierie sociale

L'hameçonnage est le premier vecteur d'accès initial dans la réalité ; la couche humaine doit donc être mesurée comme toute autre mesure de sécurité. Cette compétence mène des simulations d'hameçonnage autorisées et des mesures de sensibilisation pour comprendre comment les gens réagissent (combien cliquent, combien signalent, à quelle vitesse) et en tirer une meilleure formation et de meilleurs processus, en considérant le personnel comme la défense de l'organisation et non comme sa cible.

**Prérequis :** le périmètre est validé ; la population ciblée, les exclusions et les validations sont consignées dans `engagement/scope.md` ; vous travaillez sous `safety-ruleset`. Concevoir des campagnes et analyser des résultats agrégés est une étape préparatoire. **Envoyer quoi que ce soit à de vrais collaborateurs relève du Tier 2** : approbation explicite avant le lancement, avec validation de la direction, des RH et de la communication (et information des représentants du personnel le cas échéant). Les pages d'atterrissage ne doivent jamais capter de vrais mots de passe : ne collectez que l'événement de clic ou de soumission, ne stockez jamais d'identifiants (interdit). Aucun ciblage punitif de personnes nommées ; restituez uniquement en agrégé.

## Concevoir la campagne de façon éthique

- Obtenez d'abord les validations : le sponsor de la direction, les RH et la communication interne doivent approuver le périmètre, le calendrier et les messages ; informez les représentants du personnel le cas échéant.
- Concevez des scénarios d'une difficulté réaliste, liés à des menaces réelles, et évitez les leurres blessants (licenciements, primes, deuil, santé) qui abîment la confiance et le bien-être.
- Convenez dès le départ du plan de bien-être : aucune humiliation, résultats gardés confidentiels, et un message clair indiquant que l'exercice mesure le système, pas la valeur des personnes.

## Mener des simulations autorisées en toute sécurité

- Outil exécuté par l'équipe : Gophish pour l'envoi de campagnes autorisées et le suivi des événements. Notez l'outil, sa version et le scénario utilisé.
- Les pages d'atterrissage ne captent que l'événement comportemental (visite de page, clic sur le lien, « aurait soumis ») et ne doivent accepter, transmettre ni stocker aucun identifiant réel. Effacez et jetez tout ce qui est saisi dans un champ.
- Formez immédiatement : après un clic, redirigez vers une courte page pédagogique et bienveillante plutôt que vers une impasse.

## Mesurer et former, sans sanctionner

- Mesurez le taux de clic, le taux de signalement (l'indicateur le plus important : les gens utilisent-ils le bouton de signalement ?), le taux de soumission simulée d'identifiants et le délai de signalement.
- Restituez au niveau des équipes ou en agrégé ; ne classez et ne nommez jamais d'individus. Servez-vous des résultats pour cibler la sensibilisation, ajuster le processus de signalement et justifier des mesures techniques (MFA, filtrage des e-mails), et non pour sanctionner qui que ce soit.

## Consigner les constats

Écrivez chaque constat dans `engagement/findings/` selon le schéma `risk-scoring` : quoi, où (population agrégée et tranches par service, aucune personne nommée), preuve (taux de clic, de signalement et de soumission, délai de signalement, jamais d'identifiants captés), impact métier (probabilité d'accès initial), remédiation (sensibilisation, adoption du bouton de signalement, MFA et filtrage des e-mails) et références (NIST CSF 2.0 Protéger, sensibilisation et formation ; CIS Control 14 « Security Awareness and Skills Training » ; sécurité du personnel NZISM ; NZ PSR).

## Exécuter avec Axoltek

Méthodologie uniquement, sans automatisation intégrée. Axoltek n'envoie pas, ne suit pas et ne note pas de campagnes d'hameçonnage, et ne propose aucune tâche Tier 2 pour cette compétence.

Ce qu'il propose :

- La carte **« Outils de sécurité »** (libellé `gui.card_tools`, aide `tools` ; lancez le tableau de bord avec `tools/easy-run.ps1 -Gui`) peut installer Gophish. Il est proposé avec un avertissement d'usage autorisé. Mener une campagne reste une étape Tier 2 réalisée par l'équipe, avec les validations décrites plus haut.
- Consignez à la main les résultats de la campagne sous forme de constats agrégés dans `engagement/findings/` (aucun nom, aucun identifiant capté). Reconstruisez ensuite le rapport avec `./tools/build-report.ps1 -EngagementDir ./engagement` ; les rapports générés se trouvent dans `report/`.
- Pour vérifier que la protection contre l'usurpation d'e-mails fonctionne (SPF, DKIM, DMARC), ce qui réduit le risque qu'un vrai hameçonnage aboutisse, utilisez `email-and-domain-security`. La tâche Tier 2 d'Axoltek `T2-EMAIL-SPOOFCHECK-01` relève de cette compétence.

**Comment vérifier le résultat :** le rapport affiche vos constats agrégés exactement tels que vous les avez consignés. Axoltek ne vérifie pas les chiffres des campagnes ; indiquez donc leur origine (outil, version, dates de campagne) dans le champ de preuve.

## Garde-fous

- N'envoyez rien à de vrais collaborateurs sans approbation Tier 2 et validation de la direction, des RH et de la communication ; respectez les exclusions et le calendrier convenus.
- Ne captez, ne transmettez et ne stockez jamais de vrais identifiants : consignez uniquement l'événement ; aucun leurre blessant ou trompeur qui nuise au bien-être.
- Aucune restitution punitive ou individuelle ; uniquement de l'agrégé. Consignez chaque campagne dans `activity-log.md` ; faites remonter toute étape incertaine via `engagement-orchestrator`.

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_tools` | Security Tools | Outils de sécurité |
<!-- labels:end -->
