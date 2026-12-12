<!-- translation: lang=fr source=plugins/cloud-assessment/skills/email-and-domain-security/SKILL.md source-sha256=37324d2552a8 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Sécurité de la messagerie et des domaines

Des attaquants usurpent l'identité d'organismes publics pour hameçonner le public et d'autres
administrations : un domaine que n'importe qui peut usurper est donc un risque direct pour les
citoyens et les partenaires. Cette compétence évalue la posture d'authentification de la
messagerie et l'hygiène des domaines de l'organisation elle-même, au moyen de recherches DNS et
d'enregistrements vérifiables de l'extérieur : aucun e-mail n'est envoyé et rien n'est usurpé.

**Prérequis :** périmètre validé, domaines et services d'envoi d'e-mails du périmètre listés
dans `engagement/scope.md`, et travail sous `safety-ruleset`. Lire les enregistrements DNS
publics et analyser les stratégies publiées (SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC, BIMI)
est non intrusif et relève du Tier 1 (lecture seule, autonome). Envoyer des e-mails de test,
usurper une identité ou mener tout test de type hameçonnage contre des tiers ou du personnel
relève au mieux du Tier 2 et sort du cadre de cette compétence : coordonnez-le séparément.
N'usurpez jamais et ne testez jamais des domaines qui ne vous appartiennent pas (interdit à tous
les tiers).

## Évaluer l'authentification de la messagerie (SPF, DKIM, DMARC)

- **SPF.** Présent, syntaxiquement valide et se terminant par un échec strict ou souple, jamais
  `+all`. Vérifiez que l'enregistrement ne dépasse pas la limite de 10 recherches DNS et que tous
  les expéditeurs légitimes sont pris en compte.
- **DKIM.** Signature configurée pour chaque service d'envoi, avec une longueur de clé suffisante
  (RSA 2048 bits de préférence à 1024) et des clés renouvelées plutôt qu'anciennes.
- **DMARC.** Le cœur de la lutte contre l'usurpation. Évaluez honnêtement la stratégie et poussez
  à la progression : `p=none` ne fait que surveiller, l'objectif est l'application avec
  `p=quarantine` puis `p=reject`. Confirmez que les rapports agrégés et détaillés `rua`/`ruf`
  sont configurés et suivis, et que l'alignement SPF/DKIM est respecté.

## Évaluer le transport et l'hygiène des domaines

- **MTA-STS + TLS-RPT.** Stratégie MTA-STS présente et appliquée pour exiger TLS sur le courrier
  entrant, avec TLS-RPT pour que les échecs de remise soient signalés.
- **DNSSEC.** Zones signées pour que la résolution ne puisse pas être falsifiée facilement ;
  vérifiez que la chaîne de confiance est valide.
- **BIMI (facultatif).** Si des indicateurs de marque sont utilisés, confirmez qu'ils reposent
  sur un domaine où DMARC est appliqué : BIMI sans application n'a aucun sens.
- **Vigilance sur les domaines sosies / typosquatting.** Notez si l'organisation surveille
  l'enregistrement de domaines sosies et homoglyphes qui pourraient usurper son identité.
  Vigilance passive uniquement : ne sondez pas les domaines tiers et n'interagissez pas avec
  eux.

## Outillage

Utilisé par l'équipe, à titre d'exemple et non intrusif : `dig` / `nslookup` pour les recherches
d'enregistrements, les modèles DNS et e-mail de `nuclei` pour des vérifications de posture
reproductibles, et des analyseurs publics DMARC/SPF/MX. Consignez l'outil et sa version. Ces
outils lisent des enregistrements publiés ; ils n'envoient pas d'e-mail, n'usurpent rien et ne
testent pas de tiers.

## Consigner les constats

Écrivez chacun dans `engagement/findings/` selon le schéma de `risk-scoring` : quoi, où
(domaine masqué), preuve (l'enregistrement DNS publié ou la sortie de l'analyseur, jamais la
sortie d'un envoi d'e-mail), impact métier (l'identité de l'organisation peut être usurpée pour
hameçonner des citoyens ou du personnel), correction (par exemple resserrer SPF, ajouter DKIM,
faire progresser DMARC jusqu'à reject) et références aux référentiels : messagerie du NZISM ;
NZ PSR ; CIS Control 9 (Email and Web Browser Protections) ; NIST CSF 2.0 Protect. Dédupliquez
par cause racine et marquez les éléments non vérifiés comme `candidate` (plausibles).

## Garde-fous

- Non intrusif par défaut : lisez uniquement le DNS et les enregistrements publics. Pas d'envoi
  d'e-mails de test, pas d'usurpation et pas de tests de type hameçonnage contre le personnel ou
  des tiers dans cette compétence.
- Ne sondez jamais, n'enregistrez jamais et n'interagissez jamais avec des domaines sosies ou
  tiers : notez seulement la vigilance. Ne soumettez aucune donnée à un point d'accès découvert.
- Consignez les recherches effectuées dans `activity-log.md`, et traitez tout élément sensible
  selon `safety-ruleset` (masquez-le, ne le collez jamais).
- Prolonge `external-exposure-and-ddos-resilience` (qui aborde aussi la posture de messagerie au
  périmètre) ; notez via `risk-scoring`, comparez via `maturity-benchmark` et rendez compte à
  `engagement-orchestrator`.

## L'exécuter avec Axoltek

Axoltek exécute automatiquement la partie DNS de cette compétence à chaque évaluation, au
**Tier 1** (recherches DNS publiques en lecture seule ; aucun e-mail n'est envoyé et rien n'est
usurpé).

**Ce qui est vérifié.** Pour chaque domaine de `inScopeDomains` dans `scope.json` : MX, SPF
(découpé en éléments, suit `redirect=`, signale `+all`, `?all`, les enregistrements neutres et
multiples), DMARC (stratégie, `pct` inférieur à 100 comme application partielle, stratégie de
sous-domaine `sp=`), DKIM sur une liste fixe de sélecteurs courants (`selector1`, `selector2`,
`s1`, `s2`, `google`, `default`, `k1`, `mail`, `mandrill`, `smtp`, `dkim`), l'enregistrement TXT
MTA-STS, et DNSSEC (DNSKEY dans la zone **et** enregistrement DS dans la zone parente).

**Non automatisé (à faire à la main, comme ci-dessus).** TLS-RPT, le fichier de stratégie
MTA-STS en HTTPS, BIMI, la longueur des clés DKIM, DKIM sur des sélecteurs personnalisés, le
comportement SMTP STARTTLS et de relais ouvert, et la vigilance sur les domaines sosies.
« DKIM not detected » peut simplement signifier que le domaine utilise un sélecteur hors de la
liste : confirmez auprès de l'administrateur de messagerie avant de le signaler comme manquant.

**Dans l'interface graphique.** Ouvrez l'interface graphique (`easy-gui.bat` sous Windows,
`./easy-gui.sh` sous Linux/macOS).

1. Dans **01 · Périmètre & mission** (`gui.card_scope`, help id `scope`), choisissez la mission.
   Ses domaines proviennent de `inScopeDomains` dans `scope.json` (définis par un préréglage de
   périmètre ou en modifiant le fichier). Le résumé d'exécution les liste sous
   **Domaines publics (e-mail/DNS)** (`js.kv_domains`).
2. Cliquez sur **Lancer l'évaluation de sécurité** (`gui.btn_run`). La vérification de la
   messagerie s'exécute pendant la phase « Expanded Posture Discovery ».
3. Facultatif, Tier 2 : dans **02 · Niveau d'exécution & gouvernance** (`gui.card_tier`, help id
   `tier` ; approbation des tâches, help id `tier.tasks`), approuvez la tâche
   `T2-EMAIL-SPOOFCHECK-01`. Elle revérifie l'application de DMARC et de SPF à partir des mêmes
   preuves DNS et consigne un résultat de validation. Elle n'envoie **pas** d'e-mail et ne teste
   **pas** STARTTLS ni le relais ouvert ; son résumé le précise.
4. Lisez les résultats dans **04 · Livrables & hub exécutif** (`gui.card_deliverables`, help id
   `deliverables`). Rattachez-les aux référentiels avec **Référentiels dans le rapport**
   (`wiz.fw_title`, help id `frameworks`).

**En ligne de commande.** Exécutez depuis le dossier `tools`.

| Tâche | Commande |
|---|---|
| Exécution guidée complète (inclut la vérification de la messagerie) | `./easy-run.ps1 -Tier 1` |
| Découverte étendue seule (messagerie, plus les autres modules de posture du périmètre) | `./Invoke-ExpandedDiscovery.ps1 -ScopePath <engagement>/scope.json -EngagementDir <engagement>` |
| Validation DMARC/SPF Tier 2 | `./easy-run.ps1 -Tier 2 -NonInteractive -AdminName "<approver>" -ApproveTasks "T2-EMAIL-SPOOFCHECK-01"` |
| Régénérer le rapport | `./build-report.ps1 -EngagementDir <engagement>` |

**Où se trouvent les résultats** (dans le dossier de la mission) :

- `assets/email-domain-posture.json` : un enregistrement par domaine évalué.
- `assets/email-domain-unassessed.json` : domaines dont la recherche SPF ou DMARC a **échoué**.
  Ils sont « non évalués », jamais réussis, et le rapport les liste comme lacune de couverture.
- `findings/F-NNNN.md` : constats comme un DMARC absent ou en simple surveillance et un SPF
  permissif, écrits par `ConvertTo-Findings.ps1`.
- `assets/tier23-validation-results.json` : le résultat de `T2-EMAIL-SPOOFCHECK-01`, s'il a été
  exécuté.
- `report/posture-report.html` : le rapport généré.

**Comment vérifier.** Ouvrez `assets/email-domain-posture.json` et comparez `spfRecord` et
`dmarcRecord` d'un domaine avec un `nslookup -type=TXT _dmarc.<domain>` manuel. Consultez
`assets/email-domain-unassessed.json` avant d'affirmer qu'un domaine est sain. Les recherches
utilisent `Resolve-DnsName` de Windows ; sous Linux ou macOS, attendez-vous à ce que les
domaines se retrouvent dans le fichier « unassessed », et faites les vérifications à la main
avec `dig`.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers
et noms de compétences restent en anglais. Le fichier `SKILL.md` en anglais fait foi.

## Libellés de l'interface graphique

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Périmètre & mission |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Périmètre & mission |
| `js.kv_domains` | Public Domains (Email/DNS) | Domaines publics (e-mail/DNS) |
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Niveau d'exécution & gouvernance |
| `help.tier.title` | 02 · Execution Tier | 02 · Niveau d'exécution |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Approbation des tâches Tier 2 / Tier 3 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
| `wiz.fw_title` | Frameworks in the report | Référentiels dans le rapport |
| `help.frameworks.title` | Frameworks in the report | Référentiels dans le rapport |
<!-- labels:end -->
